//! Pending OS updates on a host (read-only).
//!
//! Reads what the host's package manager already knows and reports how many
//! updates wait, how many of them fix security problems (where the manager can
//! tell), and how old the package index is. It never refreshes an index, never
//! installs anything and never asks for root: each manager runs from a fixed
//! absolute path with a fixed argv, no shell, an empty environment with
//! `LANG=C`, a timeout and a cap on its output.
//!
//! In a container the host's packages are invisible unless its package
//! database is mounted read-only under [`HOST_ROOT`]. A Debian-family host is
//! then read as files (dpkg status and apt lists), since the image has no
//! package manager; other hosts say plainly that they cannot be read from there.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// Where a container finds the host's package database, mounted read-only.
pub const HOST_ROOT: &str = "/host";
/// Longest one package-manager command may run.
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// Most bytes read from one command's output; more is an error, never a partial count.
pub const MAX_OUTPUT: usize = 8 * 1024 * 1024;
/// Packages listed by name in a snapshot (counts cover all of them).
pub const MAX_PACKAGES: usize = 200;
/// Most bytes of apt lists read in file mode.
const MAX_LIST_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// What a check found. Sent by agents in their poll (when the server lists the
/// `updates` feature) and stored by the server, one per host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// `ok`, `no_index`, `unsupported`, `container` or `error`.
    pub state: String,
    /// `apt`, `dnf`, `yum`, `zypper`, `apk`, `pacman`, `xbps`, or empty.
    #[serde(default)]
    pub manager: String,
    /// How it was read: `command` or `files`.
    #[serde(default)]
    pub source: String,
    /// The host's service manager as seen from the checker: `systemd`, `openrc`, `none` or `container`.
    #[serde(default)]
    pub host: String,
    /// The OS name from os-release, if known.
    #[serde(default)]
    pub os: String,
    /// Seconds since the package index was last refreshed, when known.
    #[serde(default)]
    pub index_age_secs: Option<u64>,
    /// True when that age is only guessed from index file times (apt keeps a
    /// mirror's own date on files that did not change), so it never warns.
    #[serde(default)]
    pub index_guessed: bool,
    /// Updates waiting.
    #[serde(default)]
    pub pending: u32,
    /// Security updates among them; None when this manager cannot tell.
    #[serde(default)]
    pub security: Option<u32>,
    /// Up to [`MAX_PACKAGES`], security first.
    #[serde(default)]
    pub packages: Vec<Pkg>,
    /// Why it cannot tell, or what went wrong, in one sentence.
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pkg {
    pub name: String,
    /// Installed version, when the manager says.
    #[serde(default)]
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub security: bool,
}

pub const OK: &str = "ok";
pub const NO_INDEX: &str = "no_index";
pub const UNSUPPORTED: &str = "unsupported";
pub const CONTAINER: &str = "container";
pub const ERROR: &str = "error";

fn clip(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

impl Snapshot {
    fn new(state: &str, message: impl Into<String>) -> Self {
        Self {
            state: state.to_owned(),
            message: message.into(),
            ..Self::default()
        }
    }

    /// Bounded and cleaned, as the server stores it: agents are trusted to look, not to fill the database.
    pub fn cleaned(mut self) -> Self {
        if ![OK, NO_INDEX, UNSUPPORTED, CONTAINER, ERROR].contains(&self.state.as_str()) {
            self.state = ERROR.to_owned();
        }
        self.manager = clip(&self.manager, 16);
        self.source = clip(&self.source, 16);
        self.host = clip(&self.host, 16);
        self.os = clip(&self.os, 96);
        self.message = clip(&self.message, 300);
        self.packages.truncate(MAX_PACKAGES);
        for p in &mut self.packages {
            p.name = clip(&p.name, 128);
            p.from = clip(&p.from, 96);
            p.to = clip(&p.to, 96);
        }
        if let Some(s) = self.security {
            self.security = Some(s.min(self.pending));
        }
        self
    }

    /// Fill the counts from a package list, security first, and keep the first [`MAX_PACKAGES`].
    fn with_packages(mut self, mut list: Vec<Pkg>, security: Option<u32>) -> Self {
        list.sort_by(|a, b| b.security.cmp(&a.security).then(a.name.cmp(&b.name)));
        list.dedup_by(|a, b| a.name == b.name);
        self.pending = u32::try_from(list.len()).unwrap_or(u32::MAX);
        self.security = security.map(|s| s.min(self.pending));
        list.truncate(MAX_PACKAGES);
        self.packages = list;
        self
    }
}

// ---- what is on this host ----

/// A package manager Palisade can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Apt,
    Dnf,
    Yum,
    Zypper,
    Apk,
    Pacman,
    Xbps,
}

/// A package index folder: (folder under the root, how deep to look, file name test).
type IndexDir = (&'static str, usize, fn(&str) -> bool);

impl Manager {
    pub fn name(self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Yum => "yum",
            Self::Zypper => "zypper",
            Self::Apk => "apk",
            Self::Pacman => "pacman",
            Self::Xbps => "xbps",
        }
    }

    /// The binary and the database that say this manager runs the host, in the order tried.
    fn markers(self) -> (&'static [&'static str], &'static [&'static str]) {
        match self {
            Self::Apt => (&["apt-get"], &["var/lib/dpkg/status"]),
            Self::Dnf => (&["dnf5", "dnf"], &["var/lib/rpm", "usr/lib/sysimage/rpm"]),
            Self::Yum => (&["yum"], &["var/lib/rpm", "usr/lib/sysimage/rpm"]),
            Self::Zypper => (&["zypper"], &["var/lib/rpm", "usr/lib/sysimage/rpm"]),
            Self::Apk => (&["apk"], &["lib/apk/db/installed"]),
            Self::Pacman => (&["pacman"], &["var/lib/pacman/local"]),
            Self::Xbps => (&["xbps-install"], &["var/db/xbps"]),
        }
    }

    /// Package index files, relative to the root: (folder, how deep to look, file name test).
    fn index(self) -> &'static [IndexDir] {
        fn release(n: &str) -> bool {
            n.ends_with("Release") || n.ends_with("_Packages")
        }
        fn repomd(n: &str) -> bool {
            n == "repomd.xml"
        }
        fn apkindex(n: &str) -> bool {
            n.starts_with("APKINDEX.")
        }
        fn db(n: &str) -> bool {
            n.ends_with(".db")
        }
        fn repodata(n: &str) -> bool {
            n.ends_with("-repodata")
        }
        match self {
            Self::Apt => &[("var/lib/apt/lists", 1, release)],
            Self::Dnf => &[
                ("var/cache/dnf", 3, repomd),
                ("var/cache/libdnf5", 3, repomd),
            ],
            Self::Yum => &[("var/cache/yum", 5, repomd)],
            Self::Zypper => &[("var/cache/zypp/raw", 3, repomd)],
            Self::Apk => &[
                ("var/cache/apk", 1, apkindex),
                ("etc/apk/cache", 1, apkindex),
            ],
            Self::Pacman => &[("var/lib/pacman/sync", 1, db)],
            Self::Xbps => &[("var/db/xbps", 2, repodata)],
        }
    }

    const ALL: [Self; 7] = [
        Self::Apt,
        Self::Dnf,
        Self::Yum,
        Self::Zypper,
        Self::Apk,
        Self::Pacman,
        Self::Xbps,
    ];
}

/// Folders a package manager binary is looked for in; never `PATH`.
const BIN_DIRS: [&str; 4] = ["usr/bin", "bin", "usr/sbin", "sbin"];

/// The first of `names` that exists as a file under `root`'s binary folders.
fn find_bin(root: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().find_map(|n| {
        BIN_DIRS
            .iter()
            .map(|d| root.join(d).join(n))
            .find(|p| p.is_file())
    })
}

fn has_db(root: &Path, dbs: &[&str]) -> bool {
    dbs.iter().any(|d| root.join(d).exists())
}

/// The manager whose binary and database are both present, if any.
pub fn detect(root: &Path) -> Option<(Manager, PathBuf)> {
    Manager::ALL.iter().find_map(|m| {
        let (bins, dbs) = m.markers();
        if !has_db(root, dbs) {
            return None;
        }
        find_bin(root, bins).map(|b| (*m, b))
    })
}

/// The manager whose database is present, binary or not (for a mounted host root).
pub fn detect_db(root: &Path) -> Option<Manager> {
    Manager::ALL
        .iter()
        .find(|m| has_db(root, m.markers().1))
        .copied()
}

/// True when this process runs in a container (Docker, Podman, Kubernetes, systemd-nspawn).
pub fn in_container() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if std::env::var_os("container").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    std::fs::read_to_string("/proc/1/cgroup").is_ok_and(|c| {
        ["docker", "kubepods", "containerd", "libpod", "lxc"]
            .iter()
            .any(|w| c.contains(w))
    })
}

/// The host's service manager, as `palisade agent install` sees it.
fn service_manager(root: &Path) -> &'static str {
    if root.join("run/systemd/system").is_dir() {
        "systemd"
    } else if root.join("run/openrc").is_dir() || root.join("sbin/openrc-run").exists() {
        "openrc"
    } else {
        "none"
    }
}

/// PRETTY_NAME from os-release under `root`.
fn os_name(root: &Path) -> String {
    for p in ["etc/os-release", "usr/lib/os-release"] {
        if let Ok(t) = std::fs::read_to_string(root.join(p)) {
            for l in t.lines() {
                if let Some(v) = l.strip_prefix("PRETTY_NAME=") {
                    return clip(v.trim().trim_matches('"'), 96);
                }
            }
        }
    }
    String::new()
}

/// True for an openSUSE Tumbleweed host, which has no security patches to count.
fn rolling_suse(root: &Path) -> bool {
    std::fs::read_to_string(root.join("etc/os-release")).is_ok_and(|t| {
        t.lines().any(|l| {
            l.trim() == "ID=\"opensuse-tumbleweed\"" || l.trim() == "ID=opensuse-tumbleweed"
        })
    })
}

/// Touched by the `--refresh-updates` job after each successful refresh: root
/// writes it, the agent only reads its time.
pub const REFRESH_STAMP: &str = "/var/lib/palisade/updates-refreshed";

/// How the index age was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexSource {
    /// A refresh stamp or folder time that changes on every refresh.
    Refreshed,
    /// Only index file times, which may keep a mirror's date: a guess.
    Guessed,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// When the package index was last refreshed, if anything says so: the newest of
/// Palisade's own refresh stamp and, for apt, its periodic stamps and the lists
/// folder times (apt changes them on each update), so a stamp left behind by a
/// job that no longer runs never hides a newer refresh. Other managers add their
/// index files. apt's Release and Packages file times keep a mirror's own date,
/// so they are only a last resort, a guess.
pub fn index_time(root: &Path, m: Manager) -> Option<(SystemTime, IndexSource)> {
    let files = index_files(root, m);
    let mut sure = vec![mtime(&root.join(REFRESH_STAMP.trim_start_matches('/')))];
    if m == Manager::Apt {
        // apt's hook stamp, and apt-daily's own after a successful update.
        for f in ["update-success-stamp", "update-stamp"] {
            sure.push(mtime(&root.join("var/lib/apt/periodic").join(f)));
        }
        // Only once apt has fetched something: an empty lists folder is no index.
        if files.is_some() {
            let lists = root.join("var/lib/apt/lists");
            sure.push(mtime(&lists.join("partial")));
            sure.push(mtime(&lists));
        }
    } else {
        sure.push(files);
    }
    match sure.into_iter().flatten().max() {
        Some(t) => Some((t, IndexSource::Refreshed)),
        None => files.map(|t| (t, IndexSource::Guessed)),
    }
}

/// Newest modification time among the manager's index files, if any.
fn index_files(root: &Path, m: Manager) -> Option<SystemTime> {
    fn walk(
        dir: &Path,
        depth: usize,
        test: fn(&str) -> bool,
        best: &mut Option<SystemTime>,
        seen: &mut usize,
    ) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            *seen += 1;
            if *seen > 20_000 {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            let name = e.file_name();
            let name = name.to_string_lossy();
            if ft.is_dir() && depth > 1 && name != "partial" {
                walk(&e.path(), depth - 1, test, best, seen);
            } else if ft.is_file()
                && test(&name)
                && let Ok(t) = e.metadata().and_then(|m| m.modified())
                && best.is_none_or(|b| t > b)
            {
                *best = Some(t);
            }
        }
    }
    let mut best = None;
    let mut seen = 0;
    for (dir, depth, test) in m.index() {
        walk(&root.join(dir), *depth, *test, &mut best, &mut seen);
    }
    best
}

/// Fill the snapshot's index age from [`index_time`].
fn set_index(s: &mut Snapshot, index: Option<(SystemTime, IndexSource)>) {
    s.index_age_secs = index.map(|(t, _)| age_secs(t));
    s.index_guessed = matches!(index, Some((_, IndexSource::Guessed)));
}

fn age_secs(t: SystemTime) -> u64 {
    SystemTime::now()
        .duration_since(t)
        .map_or(0, |d| d.as_secs())
}

// ---- running a package manager ----

/// What a command printed, cut at `cap` bytes, and how it ended.
#[derive(Debug)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// The package manager's process group (Linux), killed as a whole when it is
/// dropped: on a timeout, when the check is cancelled, and for helpers it left
/// running after it exited.
struct Group(Option<u32>);

impl Group {
    fn kill(&mut self) {
        let Some(pid) = self.0.take() else { return };
        #[cfg(target_os = "linux")]
        // Never 0 or 1: kill(0) and kill(-1) reach far more than this group.
        if let Some(pid) = i32::try_from(pid)
            .ok()
            .filter(|p| *p > 1)
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Start `cmd` from a short-lived thread whose ambient capabilities are cleared
/// first (capabilities are per thread, and a child inherits its parent thread's):
/// a relay agent's `CAP_DAC_READ_SEARCH` never reaches the package manager. Only
/// the ambient set is touched: `capset` is in the units' forbidden `@privileged`
/// system calls, and with `NoNewPrivileges` and no ambient set a child gets no
/// capabilities anyway. Fails closed if they cannot be cleared.
#[cfg(target_os = "linux")]
async fn spawn(mut cmd: tokio::process::Command) -> std::io::Result<tokio::process::Child> {
    let rt = tokio::runtime::Handle::current();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("palisade-updates".into())
        .spawn(move || {
            let _rt = rt.enter();
            let r = match rustix::thread::clear_ambient_capability_set() {
                // EINVAL: a kernel before 4.3, which has no ambient capabilities.
                Ok(()) | Err(rustix::io::Errno::INVAL) => cmd.spawn(),
                Err(e) => Err(std::io::Error::other(format!(
                    "could not drop capabilities first: {e}"
                ))),
            };
            // The check was cancelled meanwhile: stop what was started.
            if let Err(Ok(child)) = tx.send(r) {
                drop(Group(child.id()));
            }
        })?;
    rx.await
        .map_err(|_| std::io::Error::other("the starting thread stopped"))?
}

#[cfg(not(target_os = "linux"))]
async fn spawn(mut cmd: tokio::process::Command) -> std::io::Result<tokio::process::Child> {
    cmd.spawn()
}

/// Run `bin` with `args`: no shell, empty environment but `LANG=C` and a fixed `PATH`,
/// no input, from `/`, killed after `timeout`. Output over `cap` bytes is an error.
/// On Linux it runs in its own process group with no ambient capabilities, as the
/// first process the kernel kills when memory runs out (the agent unit's MemoryMax),
/// and the whole group is killed when it times out or the check is dropped.
pub async fn run(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
    cap: usize,
) -> Result<Output, String> {
    use tokio::io::AsyncReadExt;
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    cmd.process_group(0);
    let name = bin
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut child = spawn(cmd)
        .await
        .map_err(|e| format!("could not start {name}: {e}"))?;
    // Declared after `child`, so it is dropped (and the group killed) first.
    let mut group = Group(child.id());
    #[cfg(target_os = "linux")]
    if let Some(pid) = child.id() {
        // Raising it needs no privilege; if it fails, the check still runs.
        let _ = std::fs::write(format!("/proc/{pid}/oom_score_adj"), "1000");
    }
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(format!("could not read {name}'s output"));
    };
    // stderr: keep 64 KiB, then keep draining so a chatty command never blocks on a
    // full pipe; never longer than the command may run.
    let errs = tokio::spawn(async move {
        let mut e = Vec::new();
        let _ = tokio::time::timeout(timeout, async {
            let mut head = err.take(64 * 1024);
            let _ = head.read_to_end(&mut e).await;
            let _ = tokio::io::copy(&mut head.into_inner(), &mut tokio::io::sink()).await;
        })
        .await;
        e
    });
    let work = async {
        let mut o = Vec::new();
        let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
        out.take(limit)
            .read_to_end(&mut o)
            .await
            .map_err(|e| e.to_string())?;
        if o.len() > cap {
            return Err(format!("{name} printed more than {} KiB", cap / 1024));
        }
        let status = child.wait().await.map_err(|e| e.to_string())?;
        // Helpers it left behind would hold stderr open.
        group.kill();
        let e = tokio::time::timeout(Duration::from_secs(5), errs)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        Ok(Output {
            code: status.code(),
            stdout: String::from_utf8_lossy(&o).into_owned(),
            stderr: String::from_utf8_lossy(&e).into_owned(),
        })
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(r) => r,
        Err(_) => Err(format!(
            "{name} did not finish within {} s",
            timeout.as_secs()
        )),
    }
}

/// The first useful line of a command's error output, for the snapshot's message.
fn first_error(o: &Output) -> String {
    let line = o
        .stderr
        .lines()
        .chain(o.stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    clip(line, 200)
}

/// Run one manager command; Err with a message unless it ended with one of `codes`.
async fn run_ok(bin: &Path, args: &[&str], codes: &[i32]) -> Result<Output, String> {
    let o = run(bin, args, TIMEOUT, MAX_OUTPUT).await?;
    match o.code {
        Some(c) if codes.contains(&c) => Ok(o),
        Some(c) => Err(format!("exit {c}: {}", first_error(&o))),
        None => Err("stopped by a signal".into()),
    }
}

// ---- output parsers (pure, tested with captured samples) ----

/// `apt-get -s dist-upgrade`: `Inst name [old] (new origin, origin [arch])`; new packages have no `[old]`.
pub fn parse_apt(out: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in out.lines() {
        let Some(rest) = l.strip_prefix("Inst ") else {
            continue;
        };
        let mut it = rest.splitn(2, ' ');
        let (Some(name), Some(rest)) = (it.next(), it.next()) else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after) = rest.strip_prefix('[') else {
            continue; // a new package pulled in, not an update
        };
        let Some((from, rest)) = after.split_once(']') else {
            continue;
        };
        let Some(open) = rest.find('(') else { continue };
        let inner = &rest[open + 1..];
        let inner = inner.split(')').next().unwrap_or(inner);
        let to = inner.split_whitespace().next().unwrap_or("");
        let origins = inner.to_ascii_lowercase();
        v.push(Pkg {
            name: name.to_owned(),
            from: from.to_owned(),
            to: to.to_owned(),
            security: origins.contains("-security") || origins.contains("debian-security"),
        });
    }
    v
}

/// `name.arch` without the architecture.
fn strip_arch(s: &str) -> &str {
    s.rsplit_once('.').map_or(s, |(n, _)| n)
}

/// `dnf`/`yum check-update`: `name.arch  version  repo`, long names wrapped onto two lines.
pub fn parse_dnf(out: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    let mut held: Option<String> = None;
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if l.starts_with("Obsoleting") || l.starts_with("Security:") {
            break;
        }
        match t.as_slice() {
            [name] if name.contains('.') && !name.ends_with(':') => held = Some((*name).to_owned()),
            [ver, _repo] if held.is_some() => {
                let name = held.take().unwrap_or_default();
                v.push(Pkg {
                    name: strip_arch(&name).to_owned(),
                    from: String::new(),
                    to: (*ver).to_owned(),
                    security: false,
                });
            }
            [name, ver, _repo]
                if name.contains('.') && ver.chars().next().is_some_and(|c| c.is_ascii_digit()) =>
            {
                held = None;
                v.push(Pkg {
                    name: strip_arch(name).to_owned(),
                    from: String::new(),
                    to: (*ver).to_owned(),
                    security: false,
                });
            }
            _ => held = None,
        }
    }
    v
}

/// The package name from a NEVRA (`openssl-libs-1:3.1.1-4.fc39.x86_64`).
fn nevra_name(s: &str) -> Option<&str> {
    let s = strip_arch(s);
    let (rest, _release) = s.rsplit_once('-')?;
    let (name, _version) = rest.rsplit_once('-')?;
    (!name.is_empty()).then_some(name)
}

/// `updateinfo list --security` from dnf 4, dnf 5 (`advisory list`) and yum: the packages named.
pub fn parse_dnf_security(out: &str) -> HashSet<String> {
    let mut v = HashSet::new();
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        let nevra = match t.as_slice() {
            // dnf 4 and yum: `ID Severity/Sec. NEVRA`.
            [_, kind, nevra, ..] if kind.ends_with("/Sec.") => *nevra,
            // dnf 5: `ID security Severity NEVRA Issued`.
            [_, kind, _sev, nevra, ..] if kind.eq_ignore_ascii_case("security") => *nevra,
            // Advisories without a severity: `ID security NEVRA`.
            [_, kind, nevra] if kind.eq_ignore_ascii_case("security") => *nevra,
            _ => continue,
        };
        if let Some(n) = nevra_name(nevra) {
            v.insert(n.to_owned());
        }
    }
    v
}

/// Cells of a `|` table row, trimmed.
fn cells(l: &str) -> Vec<&str> {
    l.split('|').map(str::trim).collect()
}

/// `zypper list-updates`: rows `v | repo | name | current | available | arch`.
pub fn parse_zypper(out: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in out.lines() {
        let c = cells(l);
        if c.len() >= 6 && c[0] == "v" {
            v.push(Pkg {
                name: c[2].to_owned(),
                from: c[3].to_owned(),
                to: c[4].to_owned(),
                security: false,
            });
        }
    }
    v
}

/// `zypper list-patches --category security`: security patches still needed.
pub fn parse_zypper_patches(out: &str) -> u32 {
    let mut cat = None;
    let mut status = None;
    let mut n = 0u32;
    for l in out.lines() {
        let c = cells(l);
        if c.len() < 3 {
            continue;
        }
        if cat.is_none() {
            cat = c.iter().position(|x| x.eq_ignore_ascii_case("category"));
            status = c.iter().position(|x| x.eq_ignore_ascii_case("status"));
            continue;
        }
        let (Some(ci), Some(si)) = (cat, status) else {
            continue;
        };
        if c.get(ci)
            .is_some_and(|x| x.eq_ignore_ascii_case("security"))
            && c.get(si).is_some_and(|x| x.eq_ignore_ascii_case("needed"))
        {
            n += 1;
        }
    }
    n
}

/// Split Alpine's `name-1.2.3-r4` into (`name`, `1.2.3-r4`).
fn apk_split(s: &str) -> Option<(&str, &str)> {
    let (rest, rel) = s.rsplit_once('-')?;
    if !rel.starts_with('r') {
        return None;
    }
    let (name, ver) = rest.rsplit_once('-')?;
    (!ver.is_empty()).then_some((name, &s[name.len() + 1..]))
}

/// `apk version -l '<'`: `name-1.2-r3  < 1.2-r5`.
pub fn parse_apk(out: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if let [installed, "<", to, ..] = t.as_slice()
            && let Some((name, from)) = apk_split(installed)
        {
            v.push(Pkg {
                name: name.to_owned(),
                from: from.to_owned(),
                to: (*to).to_owned(),
                security: false,
            });
        }
    }
    v
}

/// `pacman -Qu`: `name old -> new`; packages pacman ignores are left out.
pub fn parse_pacman(out: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if let [name, from, "->", to] = t.as_slice() {
            v.push(Pkg {
                name: (*name).to_owned(),
                from: (*from).to_owned(),
                to: (*to).to_owned(),
                security: false,
            });
        }
    }
    v
}

/// `xbps-install -un`: `name-1.2_3 update arch repo size size`.
pub fn parse_xbps(out: &str) -> Vec<Pkg> {
    let mut v = Vec::new();
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.len() >= 2
            && t[1] == "update"
            && let Some((name, to)) = t[0].rsplit_once('-')
        {
            v.push(Pkg {
                name: name.to_owned(),
                from: String::new(),
                to: to.to_owned(),
                security: false,
            });
        }
    }
    v
}

// ---- apt as files (a Debian-family host seen from a container) ----

/// dpkg's version order (`dpkg --compare-versions`): epoch, upstream, revision.
pub fn deb_cmp(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if e.bytes().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, v),
        };
        let (up, rev) = rest.rsplit_once('-').unwrap_or((rest, ""));
        (epoch, up, rev)
    }
    fn order(c: Option<u8>) -> i32 {
        match c {
            None => 0,
            Some(b'~') => -1,
            Some(c) if c.is_ascii_digit() => 0,
            Some(c) if c.is_ascii_alphabetic() => i32::from(c),
            Some(c) => i32::from(c) + 256,
        }
    }
    fn part(a: &str, b: &str) -> Ordering {
        let (a, b) = (a.as_bytes(), b.as_bytes());
        let (mut i, mut j) = (0, 0);
        while i < a.len() || j < b.len() {
            // Non-digit runs, char by char.
            while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit())
            {
                let ac = order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
                let bc = order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
                if ac != bc {
                    return ac.cmp(&bc);
                }
                if i < a.len() && !a[i].is_ascii_digit() {
                    i += 1;
                }
                if j < b.len() && !b[j].is_ascii_digit() {
                    j += 1;
                }
            }
            // Digit runs, by value.
            while i < a.len() && a[i] == b'0' {
                i += 1;
            }
            while j < b.len() && b[j] == b'0' {
                j += 1;
            }
            let si = i;
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            let sj = j;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let (da, db) = (&a[si..i], &b[sj..j]);
            let c = da.len().cmp(&db.len()).then_with(|| da.cmp(db));
            if c != Ordering::Equal {
                return c;
            }
        }
        Ordering::Equal
    }
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb)
        .then_with(|| part(ua, ub))
        .then_with(|| part(ra, rb))
}

/// One stanza's fields we care about.
#[derive(Default)]
struct Stanza {
    package: String,
    arch: String,
    version: String,
    status: String,
}

/// Read deb822 stanzas (dpkg status, apt Packages lists), calling `f` for each.
fn stanzas(r: impl BufRead, mut f: impl FnMut(&Stanza)) -> std::io::Result<()> {
    let mut s = Stanza::default();
    for line in r.split(b'\n') {
        let line = line?;
        if line.is_empty() || line == b"\r" {
            if !s.package.is_empty() {
                f(&s);
            }
            s = Stanza::default();
            continue;
        }
        if line.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
            continue;
        }
        let Ok(l) = std::str::from_utf8(&line) else {
            continue;
        };
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            match k {
                "Package" => s.package = v.to_owned(),
                "Architecture" => s.arch = v.to_owned(),
                "Version" => s.version = v.to_owned(),
                "Status" => s.status = v.to_owned(),
                _ => {}
            }
        }
    }
    if !s.package.is_empty() {
        f(&s);
    }
    Ok(())
}

/// A list apt does not upgrade from by default (backports, experimental, proposed).
fn not_automatic(name: &str) -> bool {
    ["-backports_", "_experimental_", "-proposed_", "_rc-buggy_"]
        .iter()
        .any(|w| name.contains(w))
}

/// Pending updates from `var/lib/dpkg/status` and `var/lib/apt/lists/*_Packages` under `root`,
/// without apt itself. Pinning other than backports, experimental and proposed is not known here.
pub fn apt_from_files(root: &Path) -> Result<Vec<Pkg>, String> {
    let status = root.join("var/lib/dpkg/status");
    let f = std::fs::File::open(&status)
        .map_err(|e| format!("cannot read {}: {e}", status.display()))?;
    let mut installed: HashMap<(String, String), String> = HashMap::new();
    stanzas(std::io::BufReader::new(f), |s| {
        // Held packages are not upgraded either.
        if s.status == "install ok installed" {
            installed.insert((s.package.clone(), s.arch.clone()), s.version.clone());
        }
    })
    .map_err(|e| format!("cannot read dpkg status: {e}"))?;
    let lists = root.join("var/lib/apt/lists");
    let rd =
        std::fs::read_dir(&lists).map_err(|e| format!("cannot read {}: {e}", lists.display()))?;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut compressed = 0;
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.ends_with("_Packages") && !not_automatic(&n) {
            files.push(e.path());
        } else if n.contains("_Packages.") {
            compressed += 1;
        }
    }
    if files.is_empty() {
        return Err(if compressed > 0 {
            "apt keeps its lists compressed here (Acquire::GzipIndexes), which Palisade does not read".into()
        } else {
            "no apt lists".into()
        });
    }
    files.sort();
    // Best candidate per (name, arch): any list, and security lists only.
    let mut best: HashMap<(String, String), (String, bool)> = HashMap::new();
    let mut total: u64 = 0;
    for p in files {
        let sec = p
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains("security"));
        let f = std::fs::File::open(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        total += f.metadata().map_or(0, |m| m.len());
        if total > MAX_LIST_BYTES {
            return Err("the apt lists are larger than Palisade reads".into());
        }
        stanzas(std::io::BufReader::with_capacity(64 * 1024, f), |s| {
            let key = (s.package.clone(), s.arch.clone());
            let Some(have) = installed.get(&key) else {
                return;
            };
            if deb_cmp(&s.version, have) != Ordering::Greater {
                return;
            }
            match best.get_mut(&key) {
                Some((v, is_sec)) => match deb_cmp(&s.version, v) {
                    Ordering::Greater => {
                        *v = s.version.clone();
                        *is_sec = sec;
                    }
                    Ordering::Equal if sec => *is_sec = true,
                    _ => {}
                },
                None => {
                    best.insert(key, (s.version.clone(), sec));
                }
            }
        })
        .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    }
    Ok(best
        .into_iter()
        .map(|((name, arch), (to, security))| Pkg {
            from: installed
                .get(&(name.clone(), arch))
                .cloned()
                .unwrap_or_default(),
            name,
            to,
            security,
        })
        .collect())
}

// ---- the check ----

/// Check the host this process runs on (or, in a container, the one mounted under [`HOST_ROOT`]).
pub async fn check() -> Snapshot {
    if in_container() {
        check_mounted(Path::new(HOST_ROOT)).await
    } else {
        check_root(Path::new("/")).await
    }
}

/// From a container: only a Debian-family host's files can be read.
pub async fn check_mounted(root: &Path) -> Snapshot {
    let mut s = match detect_db(root) {
        Some(Manager::Apt) => {
            let r = root.to_path_buf();
            let index = index_time(root, Manager::Apt);
            let mut s = match tokio::time::timeout(
                TIMEOUT,
                tokio::task::spawn_blocking(move || apt_from_files(&r)),
            )
            .await
            {
                Ok(Ok(Ok(list))) => Snapshot::new(OK, "").with_packages(
                    list.clone(),
                    Some(
                        u32::try_from(list.iter().filter(|p| p.security).count())
                            .unwrap_or(u32::MAX),
                    ),
                ),
                Ok(Ok(Err(e))) if index.is_none() => Snapshot::new(
                    NO_INDEX,
                    format!(
                        "{e}: the host has never run apt update, or its /var/lib/apt/lists is not mounted"
                    ),
                ),
                Ok(Ok(Err(e))) => Snapshot::new(ERROR, e),
                Ok(Err(_)) => Snapshot::new(ERROR, "the check stopped unexpectedly"),
                Err(_) => Snapshot::new(
                    ERROR,
                    format!(
                        "reading the apt lists took longer than {} s",
                        TIMEOUT.as_secs()
                    ),
                ),
            };
            s.manager = "apt".into();
            s.source = "files".into();
            set_index(&mut s, index);
            s
        }
        Some(m) => {
            let mut s = Snapshot::new(
                UNSUPPORTED,
                format!(
                    "This host uses {}, which cannot be read from inside a container. Install the agent on the host itself (palisade agent install) to see its updates.",
                    m.name()
                ),
            );
            s.manager = m.name().into();
            s
        }
        None => Snapshot::new(
            CONTAINER,
            format!(
                "Runs in a container and cannot see the host's packages. For a Debian, Ubuntu or Raspberry Pi OS host, mount its /var/lib/dpkg and /var/lib/apt/lists read-only under {HOST_ROOT}."
            ),
        ),
    };
    s.host = CONTAINER.into();
    s.os = os_name(root);
    s
}

/// True when this process runs as root (Linux: the effective uid in /proc/self/status).
pub fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|t| {
        t.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().nth(1).map(|u| u == "0"))
            .unwrap_or(false)
    })
}

/// On the host itself: run its package manager, read-only and never as root.
pub async fn check_root(root: &Path) -> Snapshot {
    check_root_as(root, is_root()).await
}

async fn check_root_as(root: &Path, root_user: bool) -> Snapshot {
    if root_user {
        return as_root(root).await;
    }
    let mut s = match detect(root) {
        None => Snapshot::new(
            UNSUPPORTED,
            "No supported package manager here (apt, dnf, yum, zypper, apk, pacman or xbps).",
        ),
        Some((m, bin)) => {
            let index = index_time(root, m);
            let mut s = if index.is_none() {
                Snapshot::new(
                    NO_INDEX,
                    "No package index on this host yet, so pending updates are not known. Refresh it once (for example apt update), or install the agent with --refresh-updates.",
                )
            } else {
                match by_command(root, m, &bin).await {
                    Ok(s) => s,
                    Err(e) => Snapshot::new(ERROR, format!("{}: {e}", m.name())),
                }
            };
            s.manager = m.name().into();
            s.source = "command".into();
            set_index(&mut s, index);
            s
        }
    };
    s.host = service_manager(root).into();
    s.os = os_name(root);
    s
}

/// Running as root: no package manager is started. apt's files can still be read.
async fn as_root(root: &Path) -> Snapshot {
    let mut s = if detect_db(root) == Some(Manager::Apt) {
        let mut s = check_mounted(root).await;
        s.host = service_manager(root).into();
        s
    } else {
        let mut s = Snapshot::new(
            UNSUPPORTED,
            "Runs as root, and Palisade never starts a package manager as root. Run it as an unprivileged user (palisade agent install does) to see pending updates.",
        );
        s.manager = detect_db(root)
            .map(|m| m.name().to_owned())
            .unwrap_or_default();
        s.host = service_manager(root).into();
        s.os = os_name(root);
        s
    };
    if s.state == CONTAINER {
        s.state = UNSUPPORTED.into();
    }
    s
}

/// Count with the manager's own read-only commands.
async fn by_command(root: &Path, m: Manager, bin: &Path) -> Result<Snapshot, String> {
    let ok = Snapshot::new(OK, "");
    Ok(match m {
        Manager::Apt => {
            let o = run_ok(
                bin,
                &["-s", "-q", "-o", "Debug::NoLocking=true", "dist-upgrade"],
                &[0],
            )
            .await?;
            let list = parse_apt(&o.stdout);
            let sec = list.iter().filter(|p| p.security).count();
            ok.with_packages(list, Some(u32::try_from(sec).unwrap_or(u32::MAX)))
        }
        Manager::Dnf | Manager::Yum => {
            // 100 means "updates available"; -C reads the system cache and never refreshes it.
            let o = run_ok(bin, &["-q", "-C", "check-update"], &[0, 100]).await?;
            let mut list = parse_dnf(&o.stdout);
            let args: &[&str] = if m == Manager::Yum {
                &["-q", "-C", "updateinfo", "list", "security"]
            } else {
                &["-q", "-C", "updateinfo", "list", "--security"]
            };
            let sec = match run_ok(bin, args, &[0]).await {
                Ok(o) => {
                    let names = parse_dnf_security(&o.stdout);
                    for p in &mut list {
                        p.security = names.contains(&p.name);
                    }
                    Some(
                        u32::try_from(list.iter().filter(|p| p.security).count())
                            .unwrap_or(u32::MAX),
                    )
                }
                Err(_) => None,
            };
            ok.with_packages(list, sec)
        }
        Manager::Zypper => {
            let base = ["--non-interactive", "--no-refresh", "--quiet"];
            let lu: Vec<&str> = base.iter().copied().chain(["list-updates"]).collect();
            let o = run_ok(bin, &lu, &[0, 100, 101, 106]).await?;
            let list = parse_zypper(&o.stdout);
            let sec = if rolling_suse(root) {
                None
            } else {
                let lp: Vec<&str> = base
                    .iter()
                    .copied()
                    .chain(["list-patches", "--category", "security"])
                    .collect();
                run_ok(bin, &lp, &[0, 100, 101, 106])
                    .await
                    .ok()
                    .map(|o| parse_zypper_patches(&o.stdout))
            };
            let mut s = ok.with_packages(list, None);
            // zypper counts security patches, not packages; a patch may cover several.
            s.security = sec;
            s
        }
        Manager::Apk => {
            let o = run_ok(bin, &["version", "-l", "<"], &[0]).await?;
            ok.with_packages(parse_apk(&o.stdout), None)
        }
        Manager::Pacman => {
            // 1 with no output: nothing to upgrade.
            let o = run_ok(bin, &["-Qu"], &[0, 1]).await?;
            if o.code == Some(1) && !o.stdout.trim().is_empty() {
                return Err(first_error(&o));
            }
            ok.with_packages(parse_pacman(&o.stdout), None)
        }
        Manager::Xbps => {
            let o = run_ok(bin, &["-u", "-n"], &[0]).await?;
            ok.with_packages(parse_xbps(&o.stdout), None)
        }
    })
}

/// How often the check runs, or None when UPDATES_CHECK_MINUTES is 0.
pub fn interval(cfg: &crate::config::Config) -> Option<Duration> {
    (cfg.updates_check_minutes > 0).then(|| Duration::from_secs(cfg.updates_check_minutes * 60))
}

/// The server's own host: check now and then every UPDATES_CHECK_MINUTES, storing each result.
pub fn spawn_local(st: std::sync::Arc<crate::app::AppState>) {
    tokio::spawn(async move {
        // Let start-up settle first.
        tokio::time::sleep(Duration::from_secs(30)).await;
        let mut from = tokio::time::Instant::now();
        // The first check is due at once, unless the check is off.
        crate::settings::sleep_since(&st, from, |c| interval(c).map(|_| Duration::ZERO)).await;
        loop {
            let s = check().await;
            log(&s, None);
            if let Err(e) = st
                .db
                .store_updates(None, &s.cleaned(), crate::db::now_ms())
                .await
            {
                tracing::warn!(error = %e, "could not store this host's pending updates");
            }
            from = tokio::time::Instant::now();
            crate::settings::sleep_since(&st, from, interval).await;
        }
    });
}

/// One line per check, so the log has it too.
pub fn log(s: &Snapshot, agent: Option<&str>) {
    let host = agent.unwrap_or("this server");
    match s.state.as_str() {
        OK => {
            tracing::info!(event = "updates.checked", host, manager = %s.manager, pending = s.pending, security = ?s.security, index_age_secs = ?s.index_age_secs, "pending updates checked")
        }
        ERROR => {
            tracing::warn!(event = "updates.failed", host, manager = %s.manager, reason = %s.message, "could not check pending updates")
        }
        _ => {
            tracing::debug!(event = "updates.unknown", host, state = %s.state, reason = %s.message, "pending updates not known here")
        }
    }
}

#[cfg(test)]
mod tests;
