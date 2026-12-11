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

macro_rules! ex {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("../../../examples/host-checks/", $name)),
        )
    };
}

const SCRIPTS: [(&str, &str); 6] = [
    ex!("aide-accept"),
    ex!("firewall-lib"),
    ex!("timer-set"),
    ex!("firewall-snapshot"),
    ex!("firewall-apply"),
    ex!("firewall-remove"),
];

const UNIT_FILES: [(&str, &str); 10] = [
    ex!("palisade-timer-set.service"),
    ex!("palisade-aide-check.service"),
    ex!("palisade-aide-check.timer"),
    ex!("palisade-aide-accept.service"),
    ex!("palisade-rkhunter-check.service"),
    ex!("palisade-rkhunter-check.timer"),
    ex!("palisade-rkhunter-propupd.service"),
    ex!("palisade-firewall-snapshot.service"),
    ex!("palisade-firewall-apply.service"),
    ex!("palisade-firewall-remove.service"),
];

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

fn write(root: &Path, rel: &Path, body: &str, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dest = root.join(rel);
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
    Ok(())
}

fn check_root(h: &HostSetup) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
        != 0
    {
        bail!("run as root: docker run --rm --user 0 -v /:/host … host-setup");
    }
    if !h.root.join("etc/os-release").is_file() || !h.root.join("run/systemd/system").is_dir() {
        bail!(
            "{} is not a systemd host's /; mount it with -v /:{}",
            h.root.display(),
            h.root.display()
        );
    }
    if h.uid == 0 {
        bail!("--uid must not be 0");
    }
    Ok(())
}

pub async fn run(h: &HostSetup) -> anyhow::Result<()> {
    check_root(h)?;
    let bus = format!(
        "unix:path={}",
        h.root.join("run/dbus/system_bus_socket").display()
    );
    legacy::clean(&h.root, &bus).await?;
    if h.remove {
        return remove(h, &bus).await;
    }
    if legacy::rename_user(&h.root, h.uid)? {
        println!(
            "Renamed the host user clamv (uid {}) to palisade, as the polkit rule now names it.",
            h.uid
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
    for (rel, body, mode) in files(h.uid) {
        write(&h.root, &rel, &body, mode)?;
    }
    std::fs::create_dir_all(h.root.join("var/log/aide"))?;
    for d in [FIREWALL_DIR, TIMER_DIR] {
        use std::os::unix::fs::PermissionsExt;
        let p = h.root.join(d);
        std::fs::create_dir_all(&p)?;
        std::os::unix::fs::chown(&p, Some(h.uid), Some(0))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o750))?;
        println!("  /{d} (owned by palisade, 0750)");
    }
    for t in ["aide", "rkhunter"] {
        std::fs::create_dir_all(
            h.root
                .join(UNITS)
                .join(format!("palisade-{t}-check.timer.d")),
        )?;
    }
    imp::reload(&bus, palisade.is_none().then_some(h.root.as_path())).await?;
    if passwd(&h.root, h.uid).0 != Some(h.uid) {
        bail!(
            "systemd-sysusers did not add the palisade user; add it by hand with uid {}",
            h.uid
        );
    }
    println!(
        "Done. Mount /run/dbus/system_bus_socket (read-only), /{FIREWALL_DIR} and /{TIMER_DIR} (read-write) into Palisade and its agents (the commented volume lines in the compose files), then recreate the container."
    );
    for n in notes(&h.root) {
        println!("Note: {n}");
    }
    Ok(())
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
    if !has(&["usr/bin/aide"]) {
        v.push("/usr/bin/aide is missing; install AIDE and initialise its database to use the AIDE units.".to_owned());
    }
    if !has(&["usr/bin/rkhunter"]) {
        v.push(
            "/usr/bin/rkhunter is missing; install rkhunter to use the rkhunter units.".to_owned(),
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

async fn remove(h: &HostSetup, bus: &str) -> anyhow::Result<()> {
    imp::stop(bus).await;
    println!("Removing from {}:", h.root.display());
    for (rel, _, _) in files(h.uid) {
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
    imp::reload(bus, None).await?;
    println!(
        "Done. The palisade user, /var/lib/palisade and the AIDE and rkhunter packages stay; remove them by hand if you want."
    );
    Ok(())
}

/// What host-setup installed before the project was renamed to Palisade
/// (commit 72c95c8). Hosts set up then keep `clamv-*` units, the old polkit rule
/// and possibly the `inet clamv` firewall table; an upgrade takes them away.
/// Only files that still carry the old project's own header are touched.
mod legacy {
    use std::path::{Path, PathBuf};

    use anyhow::Context;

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
    const SCRIPTS: [&str; 6] = [
        "aide-accept",
        "firewall-lib",
        "timer-set",
        "firewall-snapshot",
        "firewall-apply",
        "firewall-remove",
    ];
    /// The user its sysusers file made: `u clamv <uid> "clamv-webui" - /usr/sbin/nologin`.
    const GECOS: &str = "clamv-webui";

    /// A regular file (not a link) whose first lines name the old project.
    fn ours(p: &Path, marker: &str) -> bool {
        if !p.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return false;
        }
        std::fs::read_to_string(p).is_ok_and(|t| t.lines().take(3).any(|l| l.contains(marker)))
    }

    /// The old files present on this host, each checked to be the old project's own.
    pub fn files(root: &Path) -> Vec<PathBuf> {
        let mut v = Vec::new();
        for u in UNIT_FILES {
            let rel = Path::new(UNITS).join(u);
            if ours(&root.join(&rel), "clamv") {
                v.push(rel);
            }
        }
        for t in ["aide", "rkhunter"] {
            let rel = Path::new(UNITS).join(format!("clamv-{t}-check.timer.d/clamv-time.conf"));
            if ours(&root.join(&rel), "[Timer]") {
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
        for s in SCRIPTS {
            let rel = Path::new(LIBEXEC).join(s);
            if ours(&root.join(&rel), "clamv") {
                v.push(rel);
            }
        }
        if ours(&root.join(POLKIT), "clamv") {
            v.push(PathBuf::from(POLKIT));
        }
        if ours(&root.join(SYSUSERS), GECOS) {
            v.push(PathBuf::from(SYSUSERS));
        }
        v
    }

    /// Stop the old timers, take the old firewall rules away with the old unit
    /// (it removes exactly what the old scripts wrote: `inet clamv`, ufw rules
    /// commented "clamv", recorded firewalld rules), then delete the old files.
    /// Does nothing on hosts that never had them, so it is safe to run every time.
    pub async fn clean(root: &Path, bus: &str) -> anyhow::Result<()> {
        let found = files(root);
        if found.is_empty() {
            return Ok(());
        }
        println!("Removing what host-setup installed before the rename to Palisade:");
        let firewall = found.iter().any(|p| p.ends_with(FIREWALL_REMOVE))
            && found.iter().any(|p| p.ends_with("firewall-remove"));
        super::imp::stop_legacy(bus, firewall).await;
        if firewall {
            println!(
                "  ran {FIREWALL_REMOVE}: the old inet clamv table and the old project's ufw and firewalld rules are gone; apply your plan again from the Firewall page if you used one"
            );
        }
        for rel in &found {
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
        super::imp::reload(bus, None).await?;
        if root.join("var/lib/clamv").exists() {
            println!(
                "Note: /var/lib/clamv holds the old snapshots and timer choices; nothing reads it now, remove it by hand."
            );
        }
        Ok(())
    }

    /// Rename the old `clamv` system user and its group to `palisade` in place,
    /// keeping the uid, so files it owns and running containers keep working.
    /// Only the user the old sysusers file made (its comment says clamv-webui,
    /// it has `uid`) is renamed, and only when no `palisade` user or group exists.
    pub fn rename_user(root: &Path, uid: u32) -> anyhow::Result<bool> {
        let etc = root.join("etc");
        let passwd = std::fs::read_to_string(etc.join("passwd")).unwrap_or_default();
        let group = std::fs::read_to_string(etc.join("group")).unwrap_or_default();
        let name = |l: &str| l.split(':').next().unwrap_or("").to_owned();
        if passwd
            .lines()
            .chain(group.lines())
            .any(|l| name(l) == "palisade")
        {
            return Ok(false);
        }
        let Some(gid) = passwd.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 7 && f[0] == "clamv" && f[2] == uid.to_string() && f[4] == GECOS)
                .then(|| f[3].to_owned())
        }) else {
            return Ok(false);
        };
        let gid_ok = |f: &[&str]| f.len() >= 3 && f[2] == gid;
        // shadow and gshadow first: if a later step fails, passwd still says clamv and a rerun retries.
        for (file, check_gid) in [
            ("shadow", false),
            ("gshadow", false),
            ("group", true),
            ("passwd", false),
        ] {
            let p = etc.join(file);
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            let out: Vec<String> = text
                .lines()
                .map(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    if f.first() == Some(&"clamv") && (!check_gid || gid_ok(&f)) {
                        std::iter::once("palisade")
                            .chain(f[1..].iter().copied())
                            .collect::<Vec<_>>()
                            .join(":")
                    } else {
                        l.to_owned()
                    }
                })
                .collect();
            let mut body = out.join("\n");
            if text.ends_with('\n') {
                body.push('\n');
            }
            if body != text {
                replace(&p, &body)?;
            }
        }
        Ok(true)
    }

    /// Write `body` over `p` atomically, keeping its mode and owner.
    fn replace(p: &Path, body: &str) -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(p).with_context(|| format!("read {}", p.display()))?;
        let tmp = p.with_extension("palisade-tmp");
        std::fs::write(&tmp, body).with_context(|| format!("write {}", tmp.display()))?;
        std::fs::set_permissions(&tmp, meta.permissions())?;
        std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()))
            .or_else(|e| if meta.uid() == 0 { Err(e) } else { Ok(()) })?;
        std::fs::rename(&tmp, p).with_context(|| format!("replace {}", p.display()))?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    const DEST: &str = "org.freedesktop.systemd1";
    const PATH: &str = "/org/freedesktop/systemd1";
    const MANAGER: &str = "org.freedesktop.systemd1.Manager";

    async fn connect(bus: &str) -> anyhow::Result<zbus::Connection> {
        Ok(zbus::connection::Builder::address(bus).build().await?)
    }

    /// Reload systemd; with a root, also run systemd-sysusers and wait for the user.
    pub async fn reload(bus: &str, sysusers: Option<&std::path::Path>) -> anyhow::Result<()> {
        let c = connect(bus).await?;
        c.call_method(Some(DEST), PATH, Some(MANAGER), "Reload", &())
            .await?;
        println!("Reloaded systemd.");
        if let Some(root) = sysusers {
            c.call_method(
                Some(DEST),
                PATH,
                Some(MANAGER),
                "RestartUnit",
                &("systemd-sysusers.service", "replace"),
            )
            .await?;
            // RestartUnit returns once queued; give the oneshot a moment.
            for _ in 0..20 {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                if std::fs::read_to_string(root.join("etc/passwd"))
                    .is_ok_and(|p| p.lines().any(|l| l.starts_with("palisade:")))
                {
                    break;
                }
            }
            println!("Ran systemd-sysusers.");
        }
        Ok(())
    }

    /// Stop the timers and take Palisade's firewall table away before the units go.
    pub async fn stop(bus: &str) {
        let Ok(c) = connect(bus).await else {
            return;
        };
        for (m, u) in [
            ("StopUnit", "palisade-aide-check.timer"),
            ("StopUnit", "palisade-rkhunter-check.timer"),
            ("StartUnit", "palisade-firewall-remove.service"),
        ] {
            let _ = c
                .call_method(Some(DEST), PATH, Some(MANAGER), m, &(u, "replace"))
                .await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    /// Stop the pre-rename timers and, when asked, run the pre-rename firewall removal.
    pub async fn stop_legacy(bus: &str, firewall: bool) {
        let Ok(c) = connect(bus).await else {
            return;
        };
        for t in super::legacy::TIMERS {
            for m in ["StopUnit", "DisableUnitFiles"] {
                let _ = if m == "StopUnit" {
                    c.call_method(Some(DEST), PATH, Some(MANAGER), m, &(t, "replace"))
                        .await
                } else {
                    c.call_method(Some(DEST), PATH, Some(MANAGER), m, &(vec![t], false))
                        .await
                };
            }
        }
        if firewall {
            let _ = c
                .call_method(
                    Some(DEST),
                    PATH,
                    Some(MANAGER),
                    "StartUnit",
                    &(super::legacy::FIREWALL_REMOVE, "replace"),
                )
                .await;
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub async fn reload(_: &str, _: Option<&std::path::Path>) -> anyhow::Result<()> {
        anyhow::bail!("host-setup is Linux only")
    }

    pub async fn stop(_: &str) {}

    pub async fn stop_legacy(_: &str, _: bool) {}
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
    fn notes_name_what_the_host_lacks() {
        let d = std::env::temp_dir().join(format!("palisade-notes-{}", std::process::id()));
        std::fs::create_dir_all(d.join("usr/bin")).expect("usr/bin");
        assert_eq!(notes(&d).len(), 3);
        std::fs::create_dir_all(d.join("usr/sbin")).expect("usr/sbin");
        for f in ["usr/bin/aide", "usr/bin/rkhunter", "usr/sbin/nft"] {
            std::fs::write(d.join(f), "").expect("tool");
        }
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
        let d = std::env::temp_dir().join(format!("palisade-{tag}-{}", crate::db::new_id()));
        std::fs::create_dir_all(d.join("etc/systemd/system/timers.target.wants")).expect("dirs");
        d
    }

    #[test]
    fn finds_only_the_old_projects_own_files() {
        let d = tmp_root("legacy");
        let put = |rel: &str, body: &str| {
            let p = d.join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("dir");
            std::fs::write(p, body).expect("write");
        };
        assert!(
            legacy::files(&d).is_empty(),
            "a clean host has nothing to do"
        );
        put(
            "etc/systemd/system/clamv-aide-check.timer",
            "# clamv: daily AIDE check\n[Timer]\n",
        );
        put(
            "etc/systemd/system/clamv-firewall-remove.service",
            "# clamv: remove only what clamv wrote\n[Service]\n",
        );
        // Someone else's unit that happens to share a name is left alone.
        put(
            "etc/systemd/system/clamv-timer-set.service",
            "# my own unit\n[Service]\n",
        );
        put(
            "etc/systemd/system/clamv-aide-check.timer.d/clamv-time.conf",
            "[Timer]\nOnCalendar=\n",
        );
        put(
            "usr/local/libexec/clamv/firewall-remove",
            "#!/bin/sh\n# Remove what clamv wrote to this host's firewall\n",
        );
        put(
            "etc/polkit-1/rules.d/50-clamv-host-checks.rules",
            "// clamv may start its own host-check and firewall units\n",
        );
        put(
            "etc/sysusers.d/clamv.conf",
            "# clamv-webui's containers run as this uid\nu clamv 10001 \"clamv-webui\" - /usr/sbin/nologin\n",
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

    #[test]
    fn renames_the_old_service_user_only() {
        let d = tmp_root("rename");
        let passwd =
            "root:x:0:0::/root:/bin/sh\nclamv:x:10001:10001:clamv-webui:/:/usr/sbin/nologin\n";
        let group = "root:x:0:\nclamv:x:10001:\n";
        let shadow = "root:*:1::::::\nclamv:!*:20000::::::\n";
        std::fs::write(d.join("etc/passwd"), passwd).expect("passwd");
        std::fs::write(d.join("etc/group"), group).expect("group");
        std::fs::write(d.join("etc/shadow"), shadow).expect("shadow");
        // Wrong uid: not the one Palisade runs as, so not ours to rename.
        assert!(!legacy::rename_user(&d, 10002).expect("other uid"));
        assert_eq!(
            std::fs::read_to_string(d.join("etc/passwd")).expect("r"),
            passwd
        );
        assert!(legacy::rename_user(&d, 10001).expect("rename"));
        assert_eq!(
            std::fs::read_to_string(d.join("etc/passwd")).expect("r"),
            passwd.replace("\nclamv:", "\npalisade:")
        );
        assert_eq!(
            std::fs::read_to_string(d.join("etc/group")).expect("r"),
            "root:x:0:\npalisade:x:10001:\n"
        );
        assert!(
            std::fs::read_to_string(d.join("etc/shadow"))
                .expect("r")
                .contains("\npalisade:!*:")
        );
        assert_eq!(passwd_of(&d), (Some(10001), Some("palisade".into())));
        // Run again: nothing left to do.
        assert!(!legacy::rename_user(&d, 10001).expect("again"));
        // A clamv user someone made by hand (no clamv-webui comment) is not touched.
        let d2 = tmp_root("rename2");
        let own = "clamv:x:10001:10001::/home/clamv:/bin/sh\n";
        std::fs::write(d2.join("etc/passwd"), own).expect("passwd");
        assert!(!legacy::rename_user(&d2, 10001).expect("hand made"));
        assert_eq!(
            std::fs::read_to_string(d2.join("etc/passwd")).expect("r"),
            own
        );
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&d2);
    }

    fn passwd_of(d: &Path) -> (Option<u32>, Option<String>) {
        passwd(d, 10001)
    }

    #[test]
    fn reads_passwd_holders() {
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
}
