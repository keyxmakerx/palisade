//! `host-setup`: install the fixed host-check and firewall units from inside the image,
//! so a host needs no checkout. It runs once as root with the host's / mounted; the
//! Palisade containers themselves stay unprivileged.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use crate::config::HostSetup;

const LIBEXEC: &str = "usr/local/libexec/palisade";
const UNITS: &str = "etc/systemd/system";
const POLKIT: &str = "etc/polkit-1/rules.d/50-palisade-host-checks.rules";
const SYSUSERS: &str = "etc/sysusers.d/palisade.conf";
const FIREWALL_DIR: &str = "var/lib/palisade/firewall";
const TIMER_DIR: &str = "var/lib/palisade/timers";
const REPORT_DIR: &str = "var/log/palisade";
/// The shared folders belong to palisade, group root. The units run as root without
/// CAP_DAC_OVERRIDE, so root can answer there only through the group's write bit.
pub const SHARED_DIR_MODE: u32 = 0o770;

macro_rules! ex {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("../../../examples/host-checks/", $name)),
        )
    };
}

const SCRIPTS: [(&str, &str); 16] = [
    ex!("aide-lib"),
    ex!("aide-init"),
    ex!("mirror-facts"),
    ex!("drift-check"),
    ex!("aide-check"),
    ex!("rkhunter-check"),
    ex!("packages-check"),
    ex!("aide-accept"),
    ex!("aide-updates"),
    ex!("aide-accept-updates"),
    ex!("firewall-lib"),
    ex!("timer-set"),
    ex!("firewall-snapshot"),
    ex!("firewall-apply"),
    ex!("firewall-remove"),
    ex!("firewall-ban"),
];

const UNIT_FILES: [(&str, &str); 17] = [
    ex!("palisade-mirror-facts.service"),
    ex!("palisade-drift-check.service"),
    ex!("palisade-drift-check.timer"),
    ex!("palisade-packages-check.service"),
    ex!("palisade-packages-check.timer"),
    ex!("palisade-timer-set.service"),
    ex!("palisade-aide-check.service"),
    ex!("palisade-aide-check.timer"),
    ex!("palisade-aide-accept.service"),
    ex!("palisade-aide-accept-updates.service"),
    ex!("palisade-rkhunter-check.service"),
    ex!("palisade-rkhunter-check.timer"),
    ex!("palisade-rkhunter-propupd.service"),
    ex!("palisade-firewall-snapshot.service"),
    ex!("palisade-firewall-apply.service"),
    ex!("palisade-firewall-remove.service"),
    ex!("palisade-firewall-ban.service"),
];

/// The AppArmor profile for containers that mount the system bus, and its name.
const APPARMOR: &str = include_str!("../../../examples/host-checks/palisade-container");
const APPARMOR_FILE: &str = "etc/apparmor.d/palisade-container";
pub const APPARMOR_NAME: &str = "palisade-container";

const RULES: &str = include_str!("../../../examples/host-checks/50-palisade-host-checks.rules");

/// Every file this installs, relative to the host's /, with its mode.
fn files(uid: u32) -> Vec<(PathBuf, String, u32)> {
    let mut v: Vec<(PathBuf, String, u32)> = SCRIPTS
        .iter()
        .map(|(n, c)| (Path::new(LIBEXEC).join(n), (*c).to_owned(), 0o755))
        .collect();
    for (n, c) in UNIT_FILES {
        v.push((Path::new(UNITS).join(n), c.to_owned(), 0o644));
    }
    v.push((PathBuf::from(POLKIT), RULES.to_owned(), 0o644));
    v.push((
        PathBuf::from(SYSUSERS),
        format!("# Palisade's containers run as this uid; its polkit rule names this user.\nu palisade {uid} \"palisade\" - /usr/sbin/nologin\n"),
        0o644,
    ));
    v
}

/// Who holds a name or uid in the host's passwd.
fn passwd(root: &Path, uid: u32) -> (Option<u32>, Option<String>) {
    let text = std::fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
    let mut palisade = None;
    let mut holder = None;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 3 {
            continue;
        }
        let Ok(u) = f[2].parse::<u32>() else {
            continue;
        };
        if f[0] == "palisade" {
            palisade = Some(u);
        }
        if u == uid {
            holder = Some(f[0].to_owned());
        }
    }
    (palisade, holder)
}

/// A plain file that already is what `write` would make of it, owner and mode included.
fn same(dest: &Path, body: &str, mode: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = (rustix::process::geteuid(), rustix::process::getegid());
    dest.symlink_metadata().is_ok_and(|m| {
        m.is_file()
            && m.mode() & 0o7777 == mode
            && (m.uid(), m.gid()) == (me.0.as_raw(), me.1.as_raw())
    }) && std::fs::read(dest).is_ok_and(|b| b == body.as_bytes())
}

/// False when the file was left alone: a file written again for nothing shows as changed in AIDE.
fn write(root: &Path, rel: &Path, body: &str, mode: u32) -> anyhow::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let dest = root.join(rel);
    if same(&dest, body, mode) {
        return Ok(false);
    }
    let parent = dest.parent().context("no parent")?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.palisade-tmp",
        rel.file_name().and_then(|n| n.to_str()).unwrap_or("f")
    ));
    std::fs::write(&tmp, body).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, &dest).with_context(|| format!("install {}", dest.display()))?;
    println!("  /{}", rel.display());
    Ok(true)
}

fn check_root(h: &HostSetup) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
        != 0
    {
        bail!(
            "run as root: docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host … host-setup"
        );
    }
    if !h.root.join("etc/os-release").is_file() || !h.root.join("run/systemd/system").is_dir() {
        bail!(
            "{} is not a systemd host's /, or SELinux keeps this container from it; mount it with -v /:{}, \
             and where Docker uses SELinux labels add --security-opt label=disable after docker run",
            h.root.display(),
            h.root.display()
        );
    }
    if h.uid == 0 {
        bail!("--uid must not be 0");
    }
    Ok(())
}

/// systemd refuses a second Subscribe on one connection; the first still counts.
fn already_subscribed(e: &str) -> bool {
    e.contains("org.freedesktop.systemd1.AlreadySubscribed")
}

/// Adds the palisade user from our own sysusers file. Not systemd-sysusers.service:
/// its ConditionNeedsUpdate=/etc skips it on a running host, and the job still says done.
fn add_user() -> Vec<Vec<String>> {
    vec![vec![
        "/usr/bin/systemd-sysusers".into(),
        format!("/{SYSUSERS}"),
    ]]
}

/// Why the system bus did not answer, with what to do on a host whose AppArmor refused.
fn bus_refused(e: &str) -> anyhow::Error {
    if e.contains("AppArmor") {
        anyhow::anyhow!(
            "this host's AppArmor keeps the container off the system bus, so nothing was changed; \
             add --security-opt apparmor=unconfined after docker run"
        )
    } else {
        anyhow::anyhow!(
            "cannot reach systemd over the host's system bus, so nothing was changed: {e}. \
             Where Docker uses SELinux labels, add --security-opt label=disable after docker run"
        )
    }
}

pub async fn run(h: &HostSetup) -> anyhow::Result<()> {
    check_root(h)?;
    let bus = format!(
        "unix:path={}",
        h.root.join("run/dbus/system_bus_socket").display()
    );
    // Before anything is written or removed, so a host is never left half done.
    imp::reach(&bus).await?;
    legacy::clean(&h.root, &bus, h.remove_legacy_firewall).await?;
    if h.remove {
        return remove(h, &bus).await;
    }
    if let Some(cmds) = legacy::rename_commands(&h.root, h.uid)? {
        let res = imp::run_on_host(
            &bus,
            "palisade-host-setup-rename",
            "Palisade host-setup: rename clamv to palisade",
            &cmds,
        )
        .await?;
        if res != "done" {
            bail!(
                "could not rename the host user clamv to palisade (usermod/groupmod: {res}); \
                 usermod refuses while processes run as that user, so stop Palisade's containers \
                 on this host and run host-setup again (journalctl -u palisade-host-setup-rename shows why)"
            );
        }
        println!(
            "Renamed the host user clamv to palisade with usermod, as the polkit rule now names it."
        );
    }
    let (palisade, holder) = passwd(&h.root, h.uid);
    match (palisade, holder.as_deref()) {
        (Some(u), _) if u != h.uid => bail!(
            "the host already has a palisade user with uid {u}; pass --uid {u} and run Palisade's containers with --user {u}"
        ),
        (None, Some(other)) => bail!(
            "uid {} belongs to {other} on this host; pick another with --uid and run Palisade's containers as that uid",
            h.uid
        ),
        _ => {}
    }
    if let Err(why) = polkit_ok(&h.root) {
        bail!(
            "{why}. Managed units need polkit 0.106 or newer (JavaScript rules), so nothing was installed. \
             Palisade still reads AIDE and rkhunter reports you mount into it."
        );
    }
    println!("Installing into {}:", h.root.display());
    let mut kept = 0;
    for (rel, body, mode) in files(h.uid) {
        if !write(&h.root, &rel, &body, mode)? {
            kept += 1;
        }
    }
    if kept > 0 {
        println!("  {kept} files were already up to date and were left alone");
    }
    std::fs::create_dir_all(h.root.join("var/log/aide"))?;
    // Root's units write reports here; root-owned so Palisade cannot plant a link in it.
    std::fs::create_dir_all(h.root.join(REPORT_DIR))?;
    for d in [FIREWALL_DIR, TIMER_DIR] {
        use std::os::unix::fs::PermissionsExt;
        let p = h.root.join(d);
        std::fs::create_dir_all(&p)?;
        std::os::unix::fs::chown(&p, Some(h.uid), Some(0))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(SHARED_DIR_MODE))?;
        println!("  /{d} (owned by palisade, {SHARED_DIR_MODE:04o})");
    }
    for t in ["aide", "rkhunter"] {
        std::fs::create_dir_all(
            h.root
                .join(UNITS)
                .join(format!("palisade-{t}-check.timer.d")),
        )?;
    }
    imp::reload(&bus).await?;
    if palisade.is_none() {
        let res = imp::run_on_host(
            &bus,
            "palisade-host-setup-user",
            "Palisade host-setup: add the palisade user",
            &add_user(),
        )
        .await?;
        if res != "done" || passwd(&h.root, h.uid).0 != Some(h.uid) {
            bail!(
                "systemd-sysusers did not add the palisade user ({res}; journalctl -u palisade-host-setup-user shows why); \
                 add it by hand with uid {} and run host-setup again",
                h.uid
            );
        }
        println!("Added the palisade user with systemd-sysusers.");
    }
    let opt = apparmor(&h.root, &bus).await;
    println!(
        "Done. Mount /run/dbus/system_bus_socket (read-only), /{FIREWALL_DIR} and /{TIMER_DIR} (read-write) into Palisade and its agents, with apparmor={opt} under security_opt (the commented lines in the compose files), then recreate the container."
    );
    for n in notes(&h.root) {
        println!("Note: {n}");
    }
    Ok(())
}

/// Whether this host can use the profile: AppArmor is on, its parser is here, and its service
/// loads /etc/apparmor.d at boot. Docker refuses to start a container whose profile is not
/// loaded, so one that would be gone after a reboot must not be offered.
fn apparmor_usable(root: &Path) -> Result<String, &'static str> {
    if !std::fs::read_to_string(root.join("sys/module/apparmor/parameters/enabled"))
        .is_ok_and(|v| v.trim() == "Y")
    {
        return Err("AppArmor is not in use on this host");
    }
    let parser = host_tool(root, "apparmor_parser").ok_or("this host has no apparmor_parser")?;
    let wanted = |dir: &str| {
        std::fs::read_dir(root.join(dir)).is_ok_and(|d| {
            d.flatten().any(|e| {
                e.file_name().to_string_lossy().ends_with(".target.wants")
                    && e.path().join("apparmor.service").symlink_metadata().is_ok()
            })
        })
    };
    if !wanted(UNITS) && !wanted("usr/lib/systemd/system") && !wanted("lib/systemd/system") {
        return Err("apparmor.service is not enabled, so nothing would load the profile at boot");
    }
    let off = Path::new("etc/apparmor.d/disable").join(APPARMOR_NAME);
    if root.join(off).symlink_metadata().is_ok() {
        return Err("the profile is switched off in /etc/apparmor.d/disable");
    }
    Ok(parser)
}

/// Install and load the profile where the host can use it. Says which value the containers'
/// `apparmor=` option takes; without the profile they need `unconfined`, as before.
async fn apparmor(root: &Path, bus: &str) -> &'static str {
    const NO: &str = "unconfined";
    let parser = match apparmor_usable(root) {
        Ok(p) => p,
        Err(why) => {
            println!("No AppArmor profile was installed: {why}.");
            return NO;
        }
    };
    let file = Path::new(APPARMOR_FILE);
    let before = std::fs::read_to_string(root.join(file)).ok();
    let why = match write(root, file, APPARMOR, 0o644) {
        Ok(_) => {
            let load = vec![parser, "--replace".into(), format!("/{APPARMOR_FILE}")];
            let what = "Palisade host-setup: load the AppArmor profile";
            match imp::run_on_host(bus, "palisade-host-setup-apparmor", what, &[load]).await {
                Ok(r) if r == "done" => {
                    println!("Loaded the AppArmor profile {APPARMOR_NAME}.");
                    return APPARMOR_NAME;
                }
                Ok(r) => format!("{r}; see journalctl -u palisade-host-setup-apparmor"),
                Err(e) => format!("{e:#}"),
            }
        }
        Err(e) => format!("{e:#}"),
    };
    println!("Could not load the AppArmor profile {APPARMOR_NAME} ({why}).");
    // The one a container may use already stays loaded, and must still be there after a reboot.
    match before {
        Some(old) => {
            let _ = write(root, file, &old, 0o644);
            APPARMOR_NAME
        }
        None => {
            let _ = std::fs::remove_file(root.join(file));
            NO
        }
    }
}

/// Whether a process on the host runs under the profile.
fn apparmor_used(root: &Path) -> bool {
    std::fs::read_dir(root.join("proc")).is_ok_and(|d| {
        d.flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
            })
            .any(|e| {
                std::fs::read_to_string(e.path().join("attr/current"))
                    .is_ok_and(|l| l.split_whitespace().next() == Some(APPARMOR_NAME))
            })
    })
}

/// Unload and delete the profile, unless a container still runs under it: that one could not
/// be started again.
async fn remove_apparmor(root: &Path, bus: &str) {
    let file = root.join(APPARMOR_FILE);
    if !file.is_file() {
        return;
    }
    if apparmor_used(root) {
        println!(
            "Kept /{APPARMOR_FILE}: a running container uses it (apparmor={APPARMOR_NAME} in its compose file) and could not start without it. Take that line out, recreate the container and run this again."
        );
        return;
    }
    if let Some(parser) = host_tool(root, "apparmor_parser") {
        let unload = vec![parser, "--remove".into(), format!("/{APPARMOR_FILE}")];
        let what = "Palisade host-setup: unload the AppArmor profile";
        // Not loaded is as good; what is left of it ends with the next reboot.
        let _ = imp::run_on_host(bus, "palisade-host-setup-apparmor", what, &[unload]).await;
    }
    match std::fs::remove_file(&file) {
        Ok(()) => println!("  /{APPARMOR_FILE}"),
        Err(e) => println!("  could not remove /{APPARMOR_FILE}: {e}"),
    }
}

/// The first of `tool` in the host's usual sbin/bin folders, as a host path.
fn host_tool(root: &Path, tool: &str) -> Option<String> {
    ["usr/sbin", "sbin", "usr/bin", "bin"]
        .iter()
        .map(|d| format!("{d}/{tool}"))
        .find(|rel| {
            root.join(rel)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() || m.file_type().is_symlink())
        })
        .map(|rel| format!("/{rel}"))
}

/// polkit's version from dpkg where there is one, else whether rules.d exists.
fn polkit_ok(root: &Path) -> Result<(), String> {
    if let Ok(status) = std::fs::read_to_string(root.join("var/lib/dpkg/status")) {
        let mut found = None;
        for stanza in status.split("\n\n") {
            let field = |k: &str| {
                stanza
                    .lines()
                    .find_map(|l| l.strip_prefix(k))
                    .map(str::trim)
            };
            if matches!(field("Package:"), Some("polkitd" | "policykit-1"))
                && field("Status:").is_some_and(|s| s.ends_with(" installed"))
                && let Some(v) = field("Version:")
            {
                found = Some(v.to_owned());
                if field("Package:") == Some("polkitd") {
                    break;
                }
            }
        }
        if let Some(v) = found {
            return if polkit_version_ok(&v) {
                Ok(())
            } else {
                Err(format!("this host has polkit {v}"))
            };
        }
    }
    if root.join("usr/share/polkit-1/rules.d").is_dir()
        || root.join("etc/polkit-1/rules.d").is_dir()
    {
        Ok(())
    } else {
        Err("polkit with rules.d support was not found on this host".into())
    }
}

/// True for 0.106 and later, including the newer single-number versions (121, 122, ...).
fn polkit_version_ok(v: &str) -> bool {
    let v = v.split(':').next_back().unwrap_or(v);
    let mut parts = v.split(['.', '-', '+', '~']);
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    major > 0 || minor >= 106
}

/// What the host still lacks for the units to be of use. Paths are checked without
/// following links, since the host's absolute symlinks point outside its mount here.
fn notes(root: &Path) -> Vec<String> {
    let has = |rel: &[&str]| rel.iter().any(|r| root.join(r).symlink_metadata().is_ok());
    let mut v = Vec::new();
    if !has(&["usr/bin/aide", "usr/sbin/aide"]) {
        v.push(
            "aide is missing; install AIDE and initialise its database to use the AIDE units."
                .to_owned(),
        );
    }
    if !has(&["usr/bin/rkhunter"]) {
        v.push(
            "/usr/bin/rkhunter is missing; install rkhunter to use the rkhunter units.".to_owned(),
        );
    }
    if has(&["usr/bin/rkhunter"])
        && !has(&[
            "usr/bin/unhide",
            "usr/sbin/unhide",
            "usr/sbin/unhide-linux",
            "sbin/unhide",
        ])
    {
        v.push(
            "unhide is missing; install it and turn on rkhunter's hidden_procs test to find processes hidden from ps."
                .to_owned(),
        );
    }
    if !has(&["usr/sbin/nft", "usr/bin/nft", "sbin/nft"]) {
        v.push(
            "nft is missing; install nftables for the Firewall page to read and apply rules."
                .to_owned(),
        );
    }
    v
}

/// Every timer host-setup installs.
fn timers() -> Vec<&'static str> {
    UNIT_FILES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| n.ends_with(".timer"))
        .collect()
}

async fn remove(h: &HostSetup, bus: &str) -> anyhow::Result<()> {
    imp::stop_timers(bus, &timers()).await;
    // Keep the removal unit and its scripts unless it really ran, so it can be run again.
    let firewall = if h.root.join(UNITS).join(FIREWALL_REMOVE).is_file() {
        let res = imp::start_and_wait(bus, FIREWALL_REMOVE).await;
        match &res {
            Ok(r) if r == "done" => {
                println!("Ran {FIREWALL_REMOVE}: Palisade's firewall rules are gone.")
            }
            Ok(r) => println!(
                "{FIREWALL_REMOVE} ended with \"{r}\"; Palisade's firewall rules may still be in place."
            ),
            Err(e) => println!("Could not run {FIREWALL_REMOVE}: {e:#}"),
        }
        res.is_ok_and(|r| r == "done")
    } else {
        true
    };
    println!("Removing from {}:", h.root.display());
    let keep = |rel: &Path| !firewall && FIREWALL_REMOVE_FILES.iter().any(|f| rel.ends_with(f));
    for (rel, _, _) in files(h.uid) {
        if keep(&rel) {
            println!(
                "  kept /{} (the firewall removal did not succeed)",
                rel.display()
            );
            continue;
        }
        match std::fs::remove_file(h.root.join(&rel)) {
            Ok(()) => println!("  /{}", rel.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("remove /{}", rel.display())),
        }
    }
    for t in ["aide", "rkhunter"] {
        let _ = std::fs::remove_file(
            h.root
                .join(UNITS)
                .join(format!("palisade-{t}-check.timer.d/palisade-time.conf")),
        );
    }
    remove_apparmor(&h.root, bus).await;
    // What `systemctl enable` made for the timers.
    for t in timers() {
        let _ = std::fs::remove_file(h.root.join(UNITS).join("timers.target.wants").join(t));
    }
    imp::reload(bus).await?;
    if !firewall {
        bail!(
            "{FIREWALL_REMOVE} did not succeed, so it and its scripts stay; see journalctl -u {FIREWALL_REMOVE}, fix it and run host-setup --remove again"
        );
    }
    println!(
        "Done. The palisade user, /var/lib/palisade and the AIDE and rkhunter packages stay; remove them by hand if you want."
    );
    Ok(())
}

const FIREWALL_REMOVE: &str = "palisade-firewall-remove.service";
/// The unit that takes the firewall rules away and the scripts it runs.
const FIREWALL_REMOVE_FILES: [&str; 3] = [FIREWALL_REMOVE, "firewall-remove", "firewall-lib"];

/// What host-setup installed before the project was renamed to Palisade
/// (commit 72c95c8). Hosts set up then keep `clamv-*` units, the old polkit rule
/// and possibly the `inet clamv` firewall table; an upgrade takes the units away.
/// Only files that still carry one of the old project's exact header lines are touched.
mod legacy {
    use std::path::{Path, PathBuf};

    use anyhow::{Context, bail};

    const UNITS: &str = "etc/systemd/system";
    const LIBEXEC: &str = "usr/local/libexec/clamv";
    const POLKIT: &str = "etc/polkit-1/rules.d/50-clamv-host-checks.rules";
    const SYSUSERS: &str = "etc/sysusers.d/clamv.conf";
    pub const TIMERS: [&str; 2] = ["clamv-aide-check.timer", "clamv-rkhunter-check.timer"];
    pub const FIREWALL_REMOVE: &str = "clamv-firewall-remove.service";
    const UNIT_FILES: [&str; 10] = [
        "clamv-timer-set.service",
        "clamv-aide-check.service",
        "clamv-aide-check.timer",
        "clamv-aide-accept.service",
        "clamv-rkhunter-check.service",
        "clamv-rkhunter-check.timer",
        "clamv-rkhunter-propupd.service",
        "clamv-firewall-snapshot.service",
        "clamv-firewall-apply.service",
        "clamv-firewall-remove.service",
    ];
    /// Each old script with the header lines its versions carried (second line).
    const SCRIPTS: [(&str, &[&str]); 6] = [
        (
            "aide-accept",
            &[
                "# Rebuild AIDE's database and make it the baseline; handles plain and gzipped databases.",
            ],
        ),
        (
            "firewall-lib",
            &[
                "# Shared by clamv's firewall units: write a checked plan through nftables, ufw or firewalld.",
            ],
        ),
        (
            "timer-set",
            &[
                "# Set when clamv's daily AIDE and rkhunter timers fire, from the times clamv asked for.",
            ],
        ),
        (
            "firewall-snapshot",
            &["# Write what this host's firewall looks like, for clamv to read; changes nothing."],
        ),
        (
            "firewall-apply",
            &[
                "# Load clamv's checked plan through nftables, ufw or firewalld; refuse anything else; roll back unless clamv confirms.",
                "# Load clamv's own nftables table from plan.nft; refuse anything else; roll back unless clamv confirms.",
            ],
        ),
        (
            "firewall-remove",
            &[
                "# Remove what clamv wrote to this host's firewall (its nft table, its ufw and firewalld rules), and nothing else.",
                "# Remove clamv's own nftables table, and nothing else.",
            ],
        ),
    ];
    const POLKIT_HEADERS: [&str; 2] = [
        "// clamv may start its own host-check and firewall units and switch their timers, nothing else.",
        "// clamv may start its own host-check units and switch their timers, nothing else.",
    ];
    const SYSUSERS_HEADER: &str =
        "# clamv-webui's containers run as this uid; its polkit rule names this user.";
    /// The user its sysusers file made: `u clamv <uid> "clamv-webui" - /usr/sbin/nologin`.
    const GECOS: &str = "clamv-webui";
    /// What the old firewall removal needs, kept until it has run: the unit and its two scripts.
    const FIREWALL_FILES: [&str; 3] = [
        "etc/systemd/system/clamv-firewall-remove.service",
        "usr/local/libexec/clamv/firewall-remove",
        "usr/local/libexec/clamv/firewall-lib",
    ];

    /// A regular file (not a link) one of whose first three lines passes `is_header`.
    fn ours(p: &Path, is_header: impl Fn(&str) -> bool) -> bool {
        if !p.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return false;
        }
        std::fs::read_to_string(p).is_ok_and(|t| t.lines().take(3).any(|l| is_header(l.trim_end())))
    }

    /// The old files present on this host, each checked to be the old project's own.
    pub fn files(root: &Path) -> Vec<PathBuf> {
        let mut v = Vec::new();
        for u in UNIT_FILES {
            let rel = Path::new(UNITS).join(u);
            // Every old unit's first line was `# clamv: …` (install.sh checks `^# clamv:`).
            if ours(&root.join(&rel), |l| l.starts_with("# clamv: ")) {
                v.push(rel);
            }
        }
        for t in ["aide", "rkhunter"] {
            let rel = Path::new(UNITS).join(format!("clamv-{t}-check.timer.d/clamv-time.conf"));
            if ours(&root.join(&rel), |l| l == "[Timer]") {
                v.push(rel);
            }
        }
        // `systemctl enable` links; only links to the old timers themselves.
        for t in TIMERS {
            let rel = Path::new(UNITS).join("timers.target.wants").join(t);
            if std::fs::read_link(root.join(&rel))
                .is_ok_and(|to| to.file_name().is_some_and(|n| n == t))
            {
                v.push(rel);
            }
        }
        for (s, headers) in SCRIPTS {
            let rel = Path::new(LIBEXEC).join(s);
            if ours(&root.join(&rel), |l| headers.contains(&l)) {
                v.push(rel);
            }
        }
        if ours(&root.join(POLKIT), |l| POLKIT_HEADERS.contains(&l)) {
            v.push(PathBuf::from(POLKIT));
        }
        if ours(&root.join(SYSUSERS), |l| l == SYSUSERS_HEADER) {
            v.push(PathBuf::from(SYSUSERS));
        }
        v
    }

    /// Whether the old firewall removal unit and its scripts are all here.
    fn can_remove_firewall(found: &[PathBuf]) -> bool {
        FIREWALL_FILES
            .iter()
            .all(|f| found.iter().any(|p| p == Path::new(f)))
    }

    /// Stop the old timers and delete the old files. The old firewall rules (the
    /// `inet clamv` table, ufw rules commented "clamv", recorded firewalld rules)
    /// stay, with the old unit that removes them, unless `remove_firewall` asks
    /// for them to go: removing them silently would open ports the old plan closed.
    /// Does nothing on hosts that never had them, so it is safe to run every time.
    pub async fn clean(root: &Path, bus: &str, remove_firewall: bool) -> anyhow::Result<()> {
        let found = files(root);
        if found.is_empty() {
            if remove_firewall {
                println!(
                    "--remove-legacy-firewall: the old {FIREWALL_REMOVE} is not on this host, so nothing was removed; if an old inet clamv table is still loaded, remove it with: nft delete table inet clamv"
                );
            }
            return Ok(());
        }
        println!("Removing what host-setup installed before the rename to Palisade:");
        super::imp::stop_timers(bus, &TIMERS).await;
        let result = if remove_firewall && can_remove_firewall(&found) {
            Some(
                super::imp::start_and_wait(bus, FIREWALL_REMOVE)
                    .await
                    .map_err(|e| format!("{e:#}")),
            )
        } else {
            None
        };
        let done = finish(root, &found, remove_firewall, result);
        super::imp::reload(bus).await?;
        done
    }

    /// Delete the old files, keeping the firewall removal unit and its scripts
    /// unless its run (`result`, the systemd job result) succeeded.
    pub fn finish(
        root: &Path,
        found: &[PathBuf],
        remove_firewall: bool,
        result: Option<Result<String, String>>,
    ) -> anyhow::Result<()> {
        let removed = matches!(&result, Some(Ok(r)) if r == "done");
        let keep = |p: &PathBuf| !removed && FIREWALL_FILES.iter().any(|f| p == Path::new(f));
        for rel in found.iter().filter(|p| !keep(p)) {
            match std::fs::remove_file(root.join(rel)) {
                Ok(()) => println!("  /{}", rel.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("remove /{}", rel.display())),
            }
        }
        // Empty folders it made; anything else in them stays.
        for d in [
            format!("{UNITS}/clamv-aide-check.timer.d"),
            format!("{UNITS}/clamv-rkhunter-check.timer.d"),
            LIBEXEC.to_owned(),
        ] {
            let _ = std::fs::remove_dir(root.join(d));
        }
        let kept = found.iter().any(keep);
        match result {
            Some(Ok(r)) if r == "done" => println!(
                "  ran {FIREWALL_REMOVE}: the old inet clamv table and the old project's ufw and firewalld rules are gone; apply your plan again from the Firewall page if you used one"
            ),
            Some(Ok(r)) => bail!(
                "{FIREWALL_REMOVE} ended with \"{r}\", so the old firewall rules may still be in place; it and its scripts were kept: see journalctl -u {FIREWALL_REMOVE}, then run host-setup --remove-legacy-firewall again"
            ),
            Some(Err(e)) => bail!(
                "could not run {FIREWALL_REMOVE} ({e}), so the old firewall rules are still in place; it and its scripts were kept: run host-setup --remove-legacy-firewall again"
            ),
            None if kept => println!(
                "Kept the old firewall rules (nft table inet clamv, ufw rules commented clamv, firewalld rules listed in /var/lib/clamv/firewall) and {FIREWALL_REMOVE}, so no port opens on upgrade. To remove them: run host-setup again with --remove-legacy-firewall."
            ),
            None if remove_firewall => println!(
                "--remove-legacy-firewall: the old {FIREWALL_REMOVE} or its scripts are missing, so nothing was removed; if an old inet clamv table is still loaded, remove it with: nft delete table inet clamv"
            ),
            None => {}
        }
        if root.join("var/lib/clamv").exists() {
            println!(
                "Note: /var/lib/clamv holds the old snapshots and timer choices{}; remove it by hand once you no longer need it.",
                if kept {
                    " and the record of the old firewall rules"
                } else {
                    ""
                }
            );
        }
        Ok(())
    }

    /// The host commands that rename the old `clamv` system user (and its primary
    /// group) to `palisade`, keeping the uid, so files it owns keep working. They
    /// run on the host itself (usermod/groupmod take the passwd lock, keep SELinux
    /// labels and update member lists). Only the user the old sysusers file made
    /// (comment clamv-webui, uid `uid`) is renamed, and only when no `palisade`
    /// user or group exists. Nothing is edited here.
    pub fn rename_commands(root: &Path, uid: u32) -> anyhow::Result<Option<Vec<Vec<String>>>> {
        let etc = root.join("etc");
        let passwd = std::fs::read_to_string(etc.join("passwd")).unwrap_or_default();
        let group = std::fs::read_to_string(etc.join("group")).unwrap_or_default();
        let name = |l: &str| l.split(':').next().unwrap_or("").to_owned();
        if passwd
            .lines()
            .chain(group.lines())
            .any(|l| name(l) == "palisade")
        {
            return Ok(None);
        }
        let Some(gid) = passwd.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 7 && f[0] == "clamv" && f[2] == uid.to_string() && f[4] == GECOS)
                .then(|| f[3].to_owned())
        }) else {
            return Ok(None);
        };
        let tool = |t: &str| {
            super::host_tool(root, t).with_context(|| {
                format!(
                    "the host user clamv (uid {uid}) must become palisade, but {t} is not on this host; \
                     run usermod -l palisade clamv and groupmod -n palisade clamv on the host, then host-setup again"
                )
            })
        };
        let mut cmds = vec![vec![
            tool("usermod")?,
            "-l".into(),
            "palisade".into(),
            "clamv".into(),
        ]];
        let group_is_users = group.lines().any(|l| {
            let f: Vec<&str> = l.split(':').collect();
            f.len() >= 3 && f[0] == "clamv" && f[2] == gid
        });
        if group_is_users {
            cmds.push(vec![
                tool("groupmod")?,
                "-n".into(),
                "palisade".into(),
                "clamv".into(),
            ]);
        }
        Ok(Some(cmds))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::pin::Pin;
    use std::time::Duration;

    use anyhow::Context;
    use futures_core::Stream;
    use zbus::{OwnedObjectPath, Variant};

    const DEST: &str = "org.freedesktop.systemd1";
    const PATH: &str = "/org/freedesktop/systemd1";
    const MANAGER: &str = "org.freedesktop.systemd1.Manager";
    /// How long a unit may take before host-setup stops waiting for it.
    const JOB_WAIT: Duration = Duration::from_secs(120);

    async fn connect(bus: &str) -> anyhow::Result<zbus::Connection> {
        Ok(zbus::connection::Builder::address(bus).build().await?)
    }

    /// Whether the host's bus lets this container in.
    pub async fn reach(bus: &str) -> anyhow::Result<()> {
        match connect(bus).await {
            Ok(_) => Ok(()),
            Err(e) => Err(super::bus_refused(&format!("{e:#}"))),
        }
    }

    /// Call a Manager method that queues a job and wait for its result
    /// (done, failed, timeout, canceled, dependency, skipped).
    async fn job<B>(c: &zbus::Connection, method: &str, body: &B) -> anyhow::Result<String>
    where
        B: serde::Serialize + zbus::DynamicType,
    {
        // Listen before asking, so a quick job cannot end unseen.
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(DEST)
            .interface(MANAGER)
            .member("JobRemoved")
            .path(PATH)
            .build()?;
        let mut stream = zbus::MessageStream::for_match_rule(rule, c, None).await?;
        match c
            .call_method(Some(DEST), PATH, Some(MANAGER), "Subscribe", &())
            .await
        {
            Err(e) if !super::already_subscribed(&e.to_string()) => {
                return Err(e).context("subscribe to systemd");
            }
            _ => {}
        }
        let reply = c
            .call_method(Some(DEST), PATH, Some(MANAGER), method, body)
            .await
            .with_context(|| format!("systemd {method}"))?;
        let ours: OwnedObjectPath = reply.body().deserialize()?;
        let wait = async {
            while let Some(m) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await
            {
                let Ok(m) = m else { continue };
                let Ok((_, path, _, result)) = m
                    .body()
                    .deserialize::<(u32, OwnedObjectPath, String, String)>()
                else {
                    continue;
                };
                if path == ours {
                    return Ok(result);
                }
            }
            anyhow::bail!("the system bus closed before systemd answered")
        };
        tokio::time::timeout(JOB_WAIT, wait)
            .await
            .context("systemd did not finish the job in 120 s")?
    }

    /// Start one unit and wait for its job result.
    pub async fn start_and_wait(bus: &str, unit: &str) -> anyhow::Result<String> {
        let c = connect(bus).await?;
        job(&c, "StartUnit", &(unit, "replace")).await
    }

    /// Run fixed commands one after another on the host as a transient oneshot
    /// unit (like systemd-run), so they see the host's own files, locks and
    /// SELinux policy; the result is the job's.
    pub async fn run_on_host(
        bus: &str,
        name: &str,
        what: &str,
        cmds: &[Vec<String>],
    ) -> anyhow::Result<String> {
        let c = connect(bus).await?;
        job(&c, "StartTransientUnit", &transient(name, what, cmds)).await
    }

    type Props<'a> = Vec<(&'static str, Variant<'a>)>;

    /// StartTransientUnit's arguments: name, mode, properties, aux units.
    pub fn transient(
        name: &str,
        what: &str,
        cmds: &[Vec<String>],
    ) -> (
        String,
        &'static str,
        Props<'static>,
        Vec<(&'static str, Props<'static>)>,
    ) {
        let exec: Vec<(String, Vec<String>, bool)> = cmds
            .iter()
            .map(|argv| (argv[0].clone(), argv.clone(), false))
            .collect();
        let props = vec![
            ("Description", Variant::from(what.to_string())),
            ("Type", Variant::new("oneshot")),
            ("ExecStart", Variant::from(exec)),
            ("CollectMode", Variant::new("inactive-or-failed")),
        ];
        (format!("{name}.service"), "fail", props, Vec::new())
    }

    /// Reload systemd.
    pub async fn reload(bus: &str) -> anyhow::Result<()> {
        let c = connect(bus).await?;
        c.call_method(Some(DEST), PATH, Some(MANAGER), "Reload", &())
            .await?;
        println!("Reloaded systemd.");
        Ok(())
    }

    /// Stop and disable timers; a failure is shown, the files go anyway.
    pub async fn stop_timers(bus: &str, timers: &[&str]) {
        let c = match connect(bus).await {
            Ok(c) => c,
            Err(e) => {
                println!(
                    "  could not reach systemd to stop {}: {e:#}",
                    timers.join(", ")
                );
                return;
            }
        };
        for t in timers {
            match job(&c, "StopUnit", &(*t, "replace")).await {
                Ok(r) if r == "done" => {}
                Ok(r) => println!("  stopping {t} ended with \"{r}\""),
                Err(e) if format!("{e:#}").contains("NoSuchUnit") => {}
                Err(e) => println!("  could not stop {t}: {e:#}"),
            }
            match c
                .call_method(
                    Some(DEST),
                    PATH,
                    Some(MANAGER),
                    "DisableUnitFiles",
                    &(vec![*t], false),
                )
                .await
            {
                Ok(_) => {}
                Err(e) if e.to_string().contains("NoSuchUnit") => {} // removed before
                Err(e) => println!("  could not disable {t}: {e}"),
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub async fn reach(_: &str) -> anyhow::Result<()> {
        anyhow::bail!("host-setup is Linux only")
    }

    pub async fn reload(_: &str) -> anyhow::Result<()> {
        anyhow::bail!("host-setup is Linux only")
    }

    pub async fn start_and_wait(_: &str, _: &str) -> anyhow::Result<String> {
        anyhow::bail!("host-setup is Linux only")
    }

    pub async fn run_on_host(
        _: &str,
        _: &str,
        _: &str,
        _: &[Vec<String>],
    ) -> anyhow::Result<String> {
        anyhow::bail!("host-setup is Linux only")
    }

    pub async fn stop_timers(_: &str, _: &[&str]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_every_unit_the_allow_list_names() {
        let f = files(10001);
        for a in crate::hostchecks::ACTIONS {
            assert!(
                f.iter().any(|(p, _, _)| p.ends_with(a.unit)),
                "{} is not installed",
                a.unit
            );
        }
        assert!(
            f.iter()
                .any(|(p, b, _)| p.ends_with("palisade.conf") && b.contains("u palisade 10001 "))
        );
    }

    #[test]
    fn root_can_answer_in_the_shared_folders_without_dac_override() {
        for (name, unit) in UNIT_FILES {
            let shared = [FIREWALL_DIR, TIMER_DIR]
                .iter()
                .any(|d| unit.contains(&format!("ReadWritePaths=/{d}")));
            if shared && !unit.contains("CAP_DAC_OVERRIDE") {
                assert_eq!(SHARED_DIR_MODE & 0o070, 0o070, "{name} could not write");
            }
        }
        assert_eq!(SHARED_DIR_MODE & 0o007, 0, "nobody else may look in");
        let script = include_str!("../../../examples/host-checks/install.sh");
        for (name, _) in SCRIPTS {
            assert!(script.contains(&format!(" {name}")), "{name}");
        }
        assert!(script.contains(&format!(
            "install -d -m {SHARED_DIR_MODE:04o} -o palisade -g root /{FIREWALL_DIR} /{TIMER_DIR}\n"
        )));
    }

    #[test]
    fn the_user_is_added_without_the_unit_systemd_skips() {
        // systemd-sysusers.service has ConditionNeedsUpdate=/etc: "done" without running.
        assert_eq!(
            add_user(),
            [["/usr/bin/systemd-sysusers", "/etc/sysusers.d/palisade.conf"]]
        );
    }

    #[test]
    fn a_second_subscribe_on_one_connection_is_fine() {
        assert!(already_subscribed(
            "org.freedesktop.systemd1.AlreadySubscribed: Client is already subscribed."
        ));
        assert!(!already_subscribed(
            "org.freedesktop.DBus.Error.AccessDenied: Permission denied"
        ));
    }

    #[test]
    fn a_bus_closed_by_apparmor_says_what_to_add() {
        // As dbus-daemon answers a container under docker-default on Ubuntu 24.04.
        let e = bus_refused(
            "org.freedesktop.DBus.Error.AccessDenied: An AppArmor policy prevents this sender from sending this message to this recipient",
        );
        assert!(e.to_string().contains("--security-opt apparmor=unconfined"));
        assert!(!bus_refused("no such file").to_string().contains("apparmor"));
    }

    /// Docker won't start a container whose profile is not loaded, so it must also be back
    /// after a reboot before a compose file may name it.
    #[test]
    fn the_profile_is_offered_only_where_it_stays() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-aa-{}", crate::db::new_id()));
        let put = |f: &str, body: &str| {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, body).expect("write");
        };
        put("etc/os-release", "");
        assert!(apparmor_usable(&d).is_err(), "no AppArmor");
        put("sys/module/apparmor/parameters/enabled", "N\n");
        put("usr/sbin/apparmor_parser", "");
        put(
            "etc/systemd/system/sysinit.target.wants/apparmor.service",
            "",
        );
        assert!(apparmor_usable(&d).is_err(), "off");
        put("sys/module/apparmor/parameters/enabled", "Y\n");
        assert_eq!(
            apparmor_usable(&d).as_deref(),
            Ok("/usr/sbin/apparmor_parser")
        );
        let wants = d.join("etc/systemd/system/sysinit.target.wants/apparmor.service");
        std::fs::remove_file(&wants).expect("rm");
        assert!(apparmor_usable(&d).is_err(), "gone after a reboot");
        put(
            "etc/systemd/system/sysinit.target.wants/apparmor.service",
            "",
        );
        put("etc/apparmor.d/disable/palisade-container", "");
        assert!(apparmor_usable(&d).is_err(), "the admin switched it off");

        assert!(!apparmor_used(&d));
        put("proc/12/attr/current", "docker-default (enforce)\n");
        put("proc/self/attr/current", "palisade-container (enforce)\n");
        assert!(!apparmor_used(&d), "processes only");
        put("proc/13/attr/current", "palisade-container (enforce)\n");
        assert!(apparmor_used(&d));
        std::fs::remove_dir_all(&d).expect("clean");
    }

    /// The profile names itself where its rules point at its own processes, and starts only
    /// Palisade (and Docker's own init, with `init: true`).
    #[test]
    fn the_profile_starts_palisade_only() {
        assert!(APPARMOR.contains(&format!("\nprofile {APPARMOR_NAME} flags=(")));
        assert!(crate::hostchecks::APPARMOR_OPT.contains(&format!("apparmor={APPARMOR_NAME} ")));
        let exec: Vec<&str> = APPARMOR
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with('/') && l.ends_with("x,"))
            .collect();
        assert_eq!(
            exec,
            [
                "/app/palisade mrix,",
                "/{usr/,}{s,}bin/docker-init mrix,",
                "/dev/init mrix,"
            ]
        );
        // Every call hostchecks.rs makes.
        for m in ["StartUnit", "StopUnit", "LoadUnit"] {
            assert!(APPARMOR.contains(m), "{m}");
        }
        let mut rules = APPARMOR.lines().map(str::trim);
        assert!(!rules.any(|l| l.starts_with("capability sys_") || l.starts_with("mount")));
    }

    #[test]
    fn notes_name_what_the_host_lacks() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-notes-{}", std::process::id()));
        std::fs::create_dir_all(d.join("usr/bin")).expect("usr/bin");
        assert_eq!(notes(&d).len(), 3);
        std::fs::create_dir_all(d.join("usr/sbin")).expect("usr/sbin");
        for f in ["usr/bin/aide", "usr/bin/rkhunter", "usr/sbin/nft"] {
            std::fs::write(d.join(f), "").expect("tool");
        }
        assert_eq!(notes(&d).len(), 1, "rkhunter without unhide");
        std::fs::write(d.join("usr/sbin/unhide"), "").expect("tool");
        assert!(notes(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn polkit_must_take_javascript_rules() {
        for (v, ok) in [
            ("0.105-31+deb11u1", false),
            ("0.106-1", true),
            ("0.120-3", true),
            ("122-3", true),
            ("1:0.105-1", false),
        ] {
            assert_eq!(polkit_version_ok(v), ok, "{v}");
        }
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-polkit-{}", std::process::id()));
        std::fs::create_dir_all(d.join("var/lib/dpkg")).expect("dpkg");
        assert!(polkit_ok(&d).is_err());
        std::fs::write(
            d.join("var/lib/dpkg/status"),
            "Package: bash\nStatus: install ok installed\nVersion: 5.2\n\nPackage: policykit-1\nStatus: install ok installed\nVersion: 0.105-31\n",
        )
        .expect("status");
        assert!(polkit_ok(&d).expect_err("old").contains("0.105"));
        std::fs::write(
            d.join("var/lib/dpkg/status"),
            "Package: polkitd\nStatus: install ok installed\nVersion: 122-3\n",
        )
        .expect("status");
        assert!(polkit_ok(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn tmp_root(tag: &str) -> PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-{tag}-{}", crate::db::new_id()));
        std::fs::create_dir_all(d.join("etc/systemd/system/timers.target.wants")).expect("dirs");
        d
    }

    #[test]
    fn writes_only_what_differs() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = tmp_root("write");
        let rel = Path::new("etc/systemd/system/x.service");
        let f = d.join(rel);
        let put = |body: &str| write(&d, rel, body, 0o644).expect("write");
        assert!(put("one"));
        let inode = f.metadata().expect("meta").ino();
        assert!(!put("one"), "the same file is left alone");
        assert_eq!(f.metadata().expect("meta").ino(), inode);
        assert!(put("two"), "other contents");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        assert!(put("two"), "another mode");
        assert_eq!(f.metadata().expect("meta").mode() & 0o7777, 0o644);
        // A link to a file with the right contents is still replaced.
        std::fs::rename(&f, d.join("elsewhere")).expect("move");
        std::os::unix::fs::symlink(d.join("elsewhere"), &f).expect("link");
        assert!(put("two"), "a link");
        assert!(f.symlink_metadata().expect("meta").is_file());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transient_unit_matches_systemds_signature() {
        use zbus::DynamicType;
        let cmds = vec![vec![
            "/usr/sbin/usermod".to_owned(),
            "-l".into(),
            "palisade".into(),
            "clamv".into(),
        ]];
        let body = imp::transient("x", "what", &cmds);
        assert_eq!(body.signature().to_string(), "(ssa(sv)a(sa(sv)))");
        let exec = &body
            .2
            .iter()
            .find(|(k, _)| *k == "ExecStart")
            .expect("exec")
            .1;
        assert_eq!(exec.value_signature().to_string(), "a(sasb)");
    }

    fn put(d: &Path, rel: &str, body: &str) {
        let p = d.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("dir");
        std::fs::write(p, body).expect("write");
    }

    #[test]
    fn finds_only_the_old_projects_own_files() {
        let d = tmp_root("legacy");
        assert!(
            legacy::files(&d).is_empty(),
            "a clean host has nothing to do"
        );
        put(
            &d,
            "etc/systemd/system/clamv-aide-check.timer",
            "# clamv: daily AIDE check; clamv turns it on or off, clamv sets its time with a drop-in.\n[Timer]\n",
        );
        put(
            &d,
            "etc/systemd/system/clamv-firewall-remove.service",
            "# clamv: remove only what clamv wrote to the firewall; one fixed script, no traffic.\n[Service]\n",
        );
        // Someone else's unit that happens to share a name is left alone, even when it says clamv.
        put(
            &d,
            "etc/systemd/system/clamv-timer-set.service",
            "# my own unit, not clamv's\n[Service]\n",
        );
        put(
            &d,
            "etc/systemd/system/clamv-aide-check.timer.d/clamv-time.conf",
            "[Timer]\nOnCalendar=\n",
        );
        put(
            &d,
            "usr/local/libexec/clamv/firewall-remove",
            "#!/bin/sh\n# Remove what clamv wrote to this host's firewall (its nft table, its ufw and firewalld rules), and nothing else.\n",
        );
        put(
            &d,
            "usr/local/libexec/clamv/timer-set",
            "#!/bin/sh\n# my clamv timer helper\n",
        );
        put(
            &d,
            "etc/polkit-1/rules.d/50-clamv-host-checks.rules",
            "// clamv may start its own host-check and firewall units and switch their timers, nothing else.\n",
        );
        put(
            &d,
            "etc/sysusers.d/clamv.conf",
            "# clamv-webui's containers run as this uid; its polkit rule names this user.\nu clamv 10001 \"clamv-webui\" - /usr/sbin/nologin\n",
        );
        std::os::unix::fs::symlink(
            "/etc/systemd/system/clamv-aide-check.timer",
            d.join("etc/systemd/system/timers.target.wants/clamv-aide-check.timer"),
        )
        .expect("link");
        let mut got: Vec<String> = legacy::files(&d)
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                "etc/polkit-1/rules.d/50-clamv-host-checks.rules",
                "etc/systemd/system/clamv-aide-check.timer",
                "etc/systemd/system/clamv-aide-check.timer.d/clamv-time.conf",
                "etc/systemd/system/clamv-firewall-remove.service",
                "etc/systemd/system/timers.target.wants/clamv-aide-check.timer",
                "etc/sysusers.d/clamv.conf",
                "usr/local/libexec/clamv/firewall-remove",
            ]
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An old host with the firewall removal unit, its scripts and one timer.
    fn old_host(tag: &str) -> PathBuf {
        let d = tmp_root(tag);
        put(
            &d,
            "etc/systemd/system/clamv-firewall-remove.service",
            "# clamv: remove only what clamv wrote to the firewall; one fixed script, no traffic.\n",
        );
        put(
            &d,
            "etc/systemd/system/clamv-aide-check.timer",
            "# clamv: daily AIDE check; clamv turns it on or off, clamv sets its time with a drop-in.\n",
        );
        put(
            &d,
            "usr/local/libexec/clamv/firewall-remove",
            "#!/bin/sh\n# Remove what clamv wrote to this host's firewall (its nft table, its ufw and firewalld rules), and nothing else.\n",
        );
        put(
            &d,
            "usr/local/libexec/clamv/firewall-lib",
            "# Shared by clamv's firewall units: write a checked plan through nftables, ufw or firewalld.\n",
        );
        d
    }

    #[test]
    fn upgrade_keeps_the_old_firewall_rules_unless_asked() {
        let removal = [
            "etc/systemd/system/clamv-firewall-remove.service",
            "usr/local/libexec/clamv/firewall-remove",
            "usr/local/libexec/clamv/firewall-lib",
        ];
        // Default: the timer goes, the removal unit and its scripts stay (nothing ran).
        let d = old_host("keep-fw");
        let found = legacy::files(&d);
        assert_eq!(found.len(), 4);
        legacy::finish(&d, &found, false, None).expect("finish");
        assert!(!d.join("etc/systemd/system/clamv-aide-check.timer").exists());
        for f in removal {
            assert!(d.join(f).is_file(), "{f} must stay");
        }
        // A later run still finds them, so --remove-legacy-firewall works then.
        assert_eq!(legacy::files(&d).len(), 3);
        let _ = std::fs::remove_dir_all(&d);

        // Asked, but the unit failed or could not run: report it and keep the scripts.
        for res in [Err("no bus".to_owned()), Ok("failed".to_owned())] {
            let d = old_host("fail-fw");
            let found = legacy::files(&d);
            let e = legacy::finish(&d, &found, true, Some(res)).expect_err("must fail");
            assert!(e.to_string().contains("kept"), "{e}");
            for f in removal {
                assert!(d.join(f).is_file(), "{f} must stay after a failed removal");
            }
            assert!(!d.join("etc/systemd/system/clamv-aide-check.timer").exists());
            let _ = std::fs::remove_dir_all(&d);
        }

        // Asked and it ran: everything goes.
        let d = old_host("done-fw");
        let found = legacy::files(&d);
        legacy::finish(&d, &found, true, Some(Ok("done".into()))).expect("finish");
        assert!(legacy::files(&d).is_empty());
        assert!(!d.join("usr/local/libexec/clamv").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn renames_the_old_service_user_with_usermod_only() {
        let d = tmp_root("rename");
        let passwd =
            "root:x:0:0::/root:/bin/sh\nclamv:x:10001:10001:clamv-webui:/:/usr/sbin/nologin\n";
        let group = "root:x:0:\nclamv:x:10001:\nadm:x:4:clamv\n";
        let shadow = "root:*:1::::::\nclamv:!*:20000::::::\n";
        std::fs::write(d.join("etc/passwd"), passwd).expect("passwd");
        std::fs::write(d.join("etc/group"), group).expect("group");
        std::fs::write(d.join("etc/shadow"), shadow).expect("shadow");
        // No usermod on this host: refuse with a clear message rather than edit files by hand.
        let e = legacy::rename_commands(&d, 10001).expect_err("no usermod");
        assert!(e.to_string().contains("usermod -l palisade clamv"), "{e}");
        std::fs::create_dir_all(d.join("usr/sbin")).expect("sbin");
        for t in ["usermod", "groupmod"] {
            std::fs::write(d.join("usr/sbin").join(t), "").expect("tool");
        }
        // Wrong uid: not the one Palisade runs as, so not ours to rename.
        assert!(legacy::rename_commands(&d, 10002).expect("other").is_none());
        assert_eq!(
            legacy::rename_commands(&d, 10001).expect("rename"),
            Some(vec![
                vec![
                    "/usr/sbin/usermod".to_owned(),
                    "-l".into(),
                    "palisade".into(),
                    "clamv".into()
                ],
                vec![
                    "/usr/sbin/groupmod".to_owned(),
                    "-n".into(),
                    "palisade".into(),
                    "clamv".into()
                ],
            ])
        );
        // Nothing was written: the host's own tools do the edit, under its passwd lock.
        assert_eq!(
            std::fs::read_to_string(d.join("etc/passwd")).expect("r"),
            passwd
        );
        assert_eq!(
            std::fs::read_to_string(d.join("etc/group")).expect("r"),
            group
        );
        assert_eq!(
            std::fs::read_to_string(d.join("etc/shadow")).expect("r"),
            shadow
        );
        // A group clamv with another gid than the user's is not renamed.
        std::fs::write(d.join("etc/group"), "clamv:x:20000:\n").expect("group");
        assert_eq!(
            legacy::rename_commands(&d, 10001)
                .expect("rename")
                .map(|c| c.len()),
            Some(1)
        );
        // Once palisade exists there is nothing to do.
        std::fs::write(
            d.join("etc/passwd"),
            "palisade:x:10001:10001:clamv-webui:/:/usr/sbin/nologin\n",
        )
        .expect("passwd");
        assert!(legacy::rename_commands(&d, 10001).expect("again").is_none());
        // A clamv user someone made by hand (no clamv-webui comment) is not touched.
        let d2 = tmp_root("rename2");
        std::fs::write(
            d2.join("etc/passwd"),
            "clamv:x:10001:10001::/home/clamv:/bin/sh\n",
        )
        .expect("passwd");
        assert!(
            legacy::rename_commands(&d2, 10001)
                .expect("hand made")
                .is_none()
        );
        assert_eq!(super::passwd(&d2, 10001), (None, Some("clamv".into())));
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn reads_passwd_holders() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-passwd-{}", std::process::id()));
        std::fs::create_dir_all(d.join("etc")).expect("etc");
        std::fs::write(
            d.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nbob:x:10001:10001::/home/bob:/bin/sh\n",
        )
        .expect("passwd");
        assert_eq!(passwd(&d, 10001), (None, Some("bob".into())));
        assert_eq!(passwd(&d, 10002), (None, None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn remove_stops_every_timer_it_installed() {
        let t = timers();
        for name in ["aide", "rkhunter", "packages", "drift"] {
            let unit = format!("palisade-{name}-check.timer");
            assert!(t.contains(&unit.as_str()), "{unit}");
        }
    }
}
