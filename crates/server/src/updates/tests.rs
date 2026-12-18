//! Parsers against output captured from each package manager, and the check's edges.

use super::*;

/// `LANG=C apt-get -s -q -o Debug::NoLocking=true dist-upgrade` on Debian 12.
const APT_DEBIAN: &str = "NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
      Keep also in mind that locking is deactivated,
      so don't depend on the relevance to the real current situation!
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-6.1.0-18-amd64
The following packages will be upgraded:
  base-files libssl3 linux-image-amd64 openssl
4 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Inst base-files [12.4+deb12u4] (12.4+deb12u5 Debian:12.5/stable [amd64])
Conf base-files (12.4+deb12u5 Debian:12.5/stable [amd64])
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64]) []
Inst openssl [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst linux-image-6.1.0-18-amd64 (6.1.76-1 Debian-Security:12/stable-security [amd64])
Inst linux-image-amd64 [6.1.69-1] (6.1.76-1 Debian-Security:12/stable-security [amd64])
Conf libssl3 (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Conf openssl (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
";

/// The same on Ubuntu 22.04, where an update can come from -updates and -security at once.
const APT_UBUNTU: &str = "Reading package lists...
Inst libc6 [2.35-0ubuntu3.1] (2.35-0ubuntu3.4 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst snapd [2.58+22.04] (2.61.3+22.04 Ubuntu:22.04/jammy-updates [amd64])
Inst python3-yaml [5.4.1-1ubuntu1] (5.4.1-1ubuntu1.1 UbuntuESMApps:22.04/jammy-apps-security [amd64])
";

/// Raspberry Pi OS (Debian 12 plus the Raspberry Pi archive).
const APT_RASPI: &str = "Inst raspi-firmware [1:1.20231024-1] (1:1.20240306-1 Raspberry Pi Foundation:stable/bookworm [all])
Inst curl [7.88.1-10+deb12u4] (7.88.1-10+deb12u5 Debian-Security:12/stable-security [arm64])
";

#[test]
fn apt_simulation_counts_upgrades_and_security() {
    let v = parse_apt(APT_DEBIAN);
    let names: Vec<&str> = v.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        ["base-files", "libssl3", "openssl", "linux-image-amd64"],
        "new packages and Conf lines are not updates"
    );
    assert_eq!(v.iter().filter(|p| p.security).count(), 3);
    assert_eq!(v[1].from, "3.0.11-1~deb12u1");
    assert_eq!(v[1].to, "3.0.11-1~deb12u2");
    assert!(!v[0].security);
    let u = parse_apt(APT_UBUNTU);
    assert_eq!(u.len(), 3);
    assert!(
        u[0].security,
        "-updates and -security together count as security"
    );
    assert!(!u[1].security);
    assert!(u[2].security, "Ubuntu Pro apps security");
    let r = parse_apt(APT_RASPI);
    assert_eq!(r.iter().filter(|p| p.security).count(), 1);
    assert_eq!(r[0].from, "1:1.20231024-1");
    assert!(
        parse_apt("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n").is_empty()
    );
}

/// `dnf -q -C check-update` (dnf 4, Fedora 39), with a wrapped long name and obsoletes.
const DNF_CHECK: &str = "
kernel.x86_64                         6.6.8-200.fc39                updates
openssl-libs.x86_64                   1:3.1.1-4.fc39                updates
python3-really-long-package-name-for-wrapping.noarch
                                      1.2.3-1.fc39                  updates
vim-minimal.x86_64                    2:9.0.2167-1.fc39             updates
Obsoleting Packages
grub2-tools.x86_64                    1:2.06-110.fc39               updates
    grub2-tools.x86_64                1:2.06-100.fc39               @updates
";

/// `dnf -q -C updateinfo list --security` (dnf 4).
const DNF4_SEC: &str = "FEDORA-2024-1a2b3c4d5e Moderate/Sec.  openssl-libs-1:3.1.1-4.fc39.x86_64
FEDORA-2024-9f8e7d6c5b Important/Sec. kernel-6.6.8-200.fc39.x86_64
FEDORA-2024-0000000000 Unknown/Sec.   kernel-core-6.6.8-200.fc39.x86_64
";

/// `dnf -q -C updateinfo list --security` (dnf 5, Fedora 41).
const DNF5_SEC: &str =
    "Name                    Type     Severity  Package                              Issued
FEDORA-2024-1a2b3c4d5e  security Moderate  openssl-libs-1:3.1.1-4.fc41.x86_64   2024-11-02 01:23:45
";

/// `yum -q -C updateinfo list security` on CentOS 7 and RHEL.
const YUM_SEC: &str = "RHSA-2023:7549 Important/Sec. kernel-3.10.0-1160.105.1.el7.x86_64
RHSA-2024:0001 Moderate/Sec.  openssl-libs-1:1.0.2k-26.el7_9.x86_64
updateinfo list done
";

#[test]
fn dnf_and_yum_lists_and_advisories() {
    let v = parse_dnf(DNF_CHECK);
    let names: Vec<&str> = v.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "kernel",
            "openssl-libs",
            "python3-really-long-package-name-for-wrapping",
            "vim-minimal"
        ],
        "obsoletes are not counted twice"
    );
    assert_eq!(v[1].to, "1:3.1.1-4.fc39");
    let s4 = parse_dnf_security(DNF4_SEC);
    assert!(s4.contains("openssl-libs") && s4.contains("kernel") && s4.contains("kernel-core"));
    let s5 = parse_dnf_security(DNF5_SEC);
    assert_eq!(s5.len(), 1);
    assert!(s5.contains("openssl-libs"), "{s5:?}");
    let y = parse_dnf_security(YUM_SEC);
    assert!(y.contains("kernel") && y.contains("openssl-libs"));
    assert_eq!(y.len(), 2);
    assert!(parse_dnf("").is_empty());
}

/// `zypper --non-interactive --no-refresh --quiet list-updates` (Leap 15.5).
const ZYPPER_LU: &str =
    "S | Repository             | Name        | Current Version      | Available Version    | Arch
--+------------------------+-------------+----------------------+----------------------+-------
v | Main Update Repository | curl        | 8.0.1-150400.5.29.1  | 8.0.1-150400.5.32.1  | x86_64
v | Main Update Repository | libcurl4    | 8.0.1-150400.5.29.1  | 8.0.1-150400.5.32.1  | x86_64
v | Main Update Repository | vim         | 9.0.1894-150000.5.54 | 9.0.2103-150000.5.57 | x86_64
";

/// `zypper ... list-patches --category security`.
const ZYPPER_LP: &str = "Repository             | Name                        | Category | Severity  | Interactive | Status | Summary
-----------------------+-----------------------------+----------+-----------+-------------+--------+-----------------------------
Main Update Repository | openSUSE-SLE-15.5-2024-123  | security | important | ---         | needed | Security update for curl
Main Update Repository | openSUSE-SLE-15.5-2024-77   | security | moderate  | ---         | applied| Security update for zlib
Main Update Repository | openSUSE-SLE-15.5-2024-130  | security | low       | ---         | needed | Security update for vim
";

#[test]
fn zypper_updates_and_security_patches() {
    let v = parse_zypper(ZYPPER_LU);
    assert_eq!(v.len(), 3);
    assert_eq!(v[0].name, "curl");
    assert_eq!(v[0].from, "8.0.1-150400.5.29.1");
    assert_eq!(v[0].to, "8.0.1-150400.5.32.1");
    assert_eq!(
        parse_zypper_patches(ZYPPER_LP),
        2,
        "applied patches do not count"
    );
    assert_eq!(parse_zypper_patches("No updates found.\n"), 0);
}

/// `apk version -l '<'` on Alpine 3.19.
const APK: &str = "Installed:                                Available:
busybox-1.36.1-r15                      < 1.36.1-r19
ssl_client-1.36.1-r15                   < 1.36.1-r19
py3-foo-bar-2.0.1-r0                    < 2.0.2-r0
WARNING: opening /etc/apk/cache: No such file or directory
";

/// `pacman -Qu` on Arch.
const PACMAN: &str = "linux 6.6.1.arch1-1 -> 6.6.2.arch1-1
openssl 3.1.4-1 -> 3.2.0-1
glibc 2.38-7 -> 2.38-8 [ignored]
";

/// `xbps-install -un` on Void.
const XBPS: &str =
    "openssl-3.1.4_1 update x86_64 https://repo-default.voidlinux.org/current 6123456 1234567
xbps-0.59.2_1 update x86_64 https://repo-default.voidlinux.org/current 1234 5678
libnew-1.0_1 install x86_64 https://repo-default.voidlinux.org/current 1234 5678
";

#[test]
fn apk_pacman_and_xbps() {
    let a = parse_apk(APK);
    assert_eq!(a.len(), 3);
    assert_eq!(
        (a[0].name.as_str(), a[0].from.as_str(), a[0].to.as_str()),
        ("busybox", "1.36.1-r15", "1.36.1-r19")
    );
    assert_eq!(a[2].name, "py3-foo-bar");
    let p = parse_pacman(PACMAN);
    assert_eq!(p.len(), 2, "ignored packages are not upgraded");
    assert_eq!(p[1].to, "3.2.0-1");
    let x = parse_xbps(XBPS);
    assert_eq!(x.len(), 2, "new installs are not updates");
    assert_eq!(
        (x[0].name.as_str(), x[0].to.as_str()),
        ("openssl", "3.1.4_1")
    );
}

#[test]
fn debian_version_order() {
    use std::cmp::Ordering::*;
    for (a, b, want) in [
        ("1.0", "1.0", Equal),
        ("1.0", "1.1", Less),
        ("1.10", "1.9", Greater),
        ("1.0~rc1", "1.0", Less),
        ("1.0", "1.0+deb12u1", Less),
        ("3.0.11-1~deb12u1", "3.0.11-1~deb12u2", Less),
        ("1:1.0", "2.0", Greater),
        ("2.35-0ubuntu3.1", "2.35-0ubuntu3.4", Less),
        ("1.0-1", "1.0-1.1", Less),
        ("1.0a", "1.0", Greater),
        ("1.0", "1.0.0", Less),
        ("001", "1", Equal),
        ("7.88.1-10+deb12u4", "7.88.1-10+deb12u5", Less),
    ] {
        assert_eq!(deb_cmp(a, b), want, "{a} vs {b}");
        assert_eq!(deb_cmp(b, a), want.reverse(), "{b} vs {a}");
    }
}

fn tmp(tag: &str) -> PathBuf {
    // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
    let d = std::env::temp_dir().join(format!("palisade-upd-{tag}-{}", crate::db::new_id()));
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

/// A Debian host's files as a container sees them under /host.
fn debian_root() -> PathBuf {
    let r = tmp("deb");
    std::fs::create_dir_all(r.join("var/lib/dpkg")).expect("dpkg");
    std::fs::create_dir_all(r.join("var/lib/apt/lists/partial")).expect("lists");
    std::fs::create_dir_all(r.join("etc")).expect("etc");
    std::fs::write(
        r.join("etc/os-release"),
        "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\n",
    )
    .expect("os");
    std::fs::write(
        r.join("var/lib/dpkg/status"),
        "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.11-1~deb12u1\nDescription: x\n multi-line\n\n\
         Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 12.4+deb12u4\n\n\
         Package: held\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1.0\n\n\
         Package: tzdata\nStatus: install ok installed\nArchitecture: all\nVersion: 2024a-0+deb12u1\n\n\
         Package: removed\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1.0\n",
    )
    .expect("status");
    let lists = r.join("var/lib/apt/lists");
    std::fs::write(
        lists.join("deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages"),
        "Package: libssl3\nVersion: 3.0.11-1~deb12u1\nArchitecture: amd64\n\n\
         Package: base-files\nVersion: 12.4+deb12u5\nArchitecture: amd64\n\n\
         Package: held\nVersion: 2.0\nArchitecture: amd64\n\n\
         Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n\n\
         Package: removed\nVersion: 2.0\nArchitecture: amd64\n",
    )
    .expect("main");
    std::fs::write(
        lists.join("security.debian.org_debian-security_dists_bookworm-security_main_binary-amd64_Packages"),
        "Package: libssl3\nVersion: 3.0.11-1~deb12u2\nArchitecture: amd64\n",
    )
    .expect("security");
    std::fs::write(
        lists.join("deb.debian.org_debian_dists_bookworm-backports_main_binary-amd64_Packages"),
        "Package: tzdata\nVersion: 2099a-1~bpo12+1\nArchitecture: all\n",
    )
    .expect("backports");
    std::fs::write(
        lists.join("deb.debian.org_debian_dists_bookworm_InRelease"),
        "x",
    )
    .expect("release");
    r
}

/// Set `p`'s modification time to `days` ago (files and folders alike).
fn age(p: &Path, days: u64) {
    let t = SystemTime::now() - Duration::from_secs(days * 86_400);
    std::fs::File::open(p)
        .and_then(|f| f.set_modified(t))
        .expect("mtime");
}

fn days_of(i: Option<(SystemTime, IndexSource)>) -> (u64, IndexSource) {
    let (t, src) = i.expect("index time");
    ((age_secs(t) + 3_600) / 86_400, src)
}

#[test]
fn index_age_prefers_refresh_stamps_over_apt_file_dates() {
    let r = debian_root();
    let lists = r.join("var/lib/apt/lists");
    // apt keeps a mirror's own date on files that did not change: 30 days.
    for e in std::fs::read_dir(&lists).expect("lists").flatten() {
        if e.path().is_file() {
            age(&e.path(), 30);
        }
    }
    // The lists folder changed 20 days ago, on the last update that fetched something.
    age(&lists.join("partial"), 20);
    age(&lists, 20);
    assert_eq!(
        days_of(index_time(&r, Manager::Apt)),
        (20, IndexSource::Refreshed)
    );
    // apt-daily's success stamp: 2 days.
    let periodic = r.join("var/lib/apt/periodic");
    std::fs::create_dir_all(&periodic).expect("periodic");
    std::fs::write(periodic.join("update-success-stamp"), "").expect("stamp");
    age(&periodic.join("update-success-stamp"), 2);
    assert_eq!(
        days_of(index_time(&r, Manager::Apt)),
        (2, IndexSource::Refreshed)
    );
    // Palisade's own refresh job stamp, newest: it wins.
    let stamp = r.join(REFRESH_STAMP.trim_start_matches('/'));
    std::fs::create_dir_all(stamp.parent().expect("dir")).expect("stamp dir");
    std::fs::write(&stamp, "").expect("stamp");
    assert_eq!(
        days_of(index_time(&r, Manager::Apt)),
        (0, IndexSource::Refreshed)
    );
    // An older stamp never hides a newer refresh.
    age(&stamp, 9);
    assert_eq!(days_of(index_time(&r, Manager::Apt)).0, 2);

    // Other managers: the stamp, or their own index files.
    let p = tmp("pacman-stamp");
    std::fs::create_dir_all(p.join("var/lib/pacman/sync")).expect("sync");
    std::fs::write(p.join("var/lib/pacman/sync/core.db"), "x").expect("db");
    age(&p.join("var/lib/pacman/sync/core.db"), 12);
    assert_eq!(
        days_of(index_time(&p, Manager::Pacman)),
        (12, IndexSource::Refreshed)
    );
    let stamp = p.join(REFRESH_STAMP.trim_start_matches('/'));
    std::fs::create_dir_all(stamp.parent().expect("dir")).expect("stamp dir");
    std::fs::write(&stamp, "").expect("stamp");
    age(&stamp, 1);
    assert_eq!(days_of(index_time(&p, Manager::Pacman)).0, 1);

    // An empty lists folder is no index, whatever its time.
    let e = tmp("apt-empty");
    std::fs::create_dir_all(e.join("var/lib/apt/lists/partial")).expect("lists");
    assert!(index_time(&e, Manager::Apt).is_none());
}

#[test]
fn apt_files_without_apt() {
    let r = debian_root();
    let mut v = apt_from_files(&r).expect("read");
    v.sort_by(|a, b| a.name.cmp(&b.name));
    let got: Vec<(&str, &str, bool)> = v
        .iter()
        .map(|p| (p.name.as_str(), p.to.as_str(), p.security))
        .collect();
    assert_eq!(
        got,
        [
            ("base-files", "12.4+deb12u5", false),
            ("libssl3", "3.0.11-1~deb12u2", true)
        ],
        "held, removed and backports-only packages are not pending"
    );
    assert_eq!(v[1].from, "3.0.11-1~deb12u1");
    // Lists kept compressed cannot be read: said, never counted as zero.
    let z = tmp("gz");
    std::fs::create_dir_all(z.join("var/lib/dpkg")).expect("dpkg");
    std::fs::create_dir_all(z.join("var/lib/apt/lists")).expect("lists");
    std::fs::write(z.join("var/lib/dpkg/status"), "").expect("status");
    std::fs::write(z.join("var/lib/apt/lists/x_Packages.lz4"), "x").expect("lz4");
    assert!(
        apt_from_files(&z)
            .expect_err("compressed")
            .contains("compressed")
    );
}

#[tokio::test]
async fn a_container_reads_a_mounted_debian_host_and_says_when_it_cannot() {
    let r = debian_root();
    let s = check_mounted(&r).await;
    assert_eq!(s.state, OK, "{s:?}");
    assert_eq!(
        (s.manager.as_str(), s.source.as_str(), s.host.as_str()),
        ("apt", "files", "container")
    );
    assert_eq!((s.pending, s.security), (2, Some(1)));
    assert_eq!(s.packages[0].name, "libssl3", "security first");
    assert_eq!(s.os, "Debian GNU/Linux 12 (bookworm)");
    assert!(s.index_age_secs.is_some_and(|a| a < 3600));

    // Nothing mounted: say so, plainly.
    let empty = check_mounted(&tmp("none")).await;
    assert_eq!(empty.state, CONTAINER);
    assert!(empty.message.contains("/var/lib/dpkg") && empty.message.contains(HOST_ROOT));

    // An RPM or Alpine host's database alone cannot be read from a container.
    let rpm = tmp("rpm");
    std::fs::create_dir_all(rpm.join("var/lib/rpm")).expect("rpm");
    let s = check_mounted(&rpm).await;
    assert_eq!((s.state.as_str(), s.manager.as_str()), (UNSUPPORTED, "dnf"));
    assert!(s.message.contains("palisade agent install"));

    // A mounted dpkg status without any lists: no index yet, not "up to date".
    let bare = tmp("bare");
    std::fs::create_dir_all(bare.join("var/lib/dpkg")).expect("dpkg");
    std::fs::write(
        bare.join("var/lib/dpkg/status"),
        "Package: a\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n",
    )
    .expect("status");
    let s = check_mounted(&bare).await;
    assert_eq!(s.state, NO_INDEX, "{s:?}");
}

#[tokio::test]
async fn no_known_manager_is_not_supported_never_an_error() {
    let r = tmp("unknown");
    std::fs::create_dir_all(r.join("usr/bin")).expect("bin");
    let s = check_root_as(&r, false).await;
    assert_eq!(s.state, UNSUPPORTED, "{s:?}");
    assert!(s.message.contains("No supported package manager"));
    assert_eq!(s.pending, 0);
    assert!(s.security.is_none());
}

/// A fake package manager: a script at a fixed path under a fake root.
#[cfg(unix)]
fn fake_manager(root: &Path, bin: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join("usr/bin");
    std::fs::create_dir_all(&dir).expect("bin");
    let p = dir.join(bin);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

#[cfg(unix)]
#[tokio::test]
async fn a_fake_pacman_runs_with_a_fixed_argv_and_reports_index_age() {
    if !Path::new("/bin/sh").exists() {
        return;
    }
    let r = tmp("pacman");
    std::fs::create_dir_all(r.join("var/lib/pacman/local")).expect("local");
    std::fs::create_dir_all(r.join("var/lib/pacman/sync")).expect("sync");
    // No sync database yet: never synced here, and Palisade never syncs.
    fake_manager(&r, "pacman", "echo 'linux 6.6.1-1 -> 6.6.2-1'");
    let s = check_root_as(&r, false).await;
    assert_eq!(
        (s.state.as_str(), s.manager.as_str()),
        (NO_INDEX, "pacman"),
        "{s:?}"
    );
    // A sync database 10 days old: the result says how stale it is.
    let db = r.join("var/lib/pacman/sync/core.db");
    std::fs::write(&db, "x").expect("db");
    let old = SystemTime::now() - Duration::from_secs(10 * 86_400);
    std::fs::File::options()
        .write(true)
        .open(&db)
        .and_then(|f| f.set_modified(old))
        .expect("mtime");
    // The script checks it got exactly `-Qu`, LANG=C and nothing from our environment.
    fake_manager(
        &r,
        "pacman",
        "[ \"$*\" = \"-Qu\" ] || exit 9\n[ \"$LANG\" = C ] || exit 8\n[ -z \"$HOME\" ] || exit 7\necho 'linux 6.6.1-1 -> 6.6.2-1'\necho 'glibc 2.38-7 -> 2.38-8 [ignored]'",
    );
    let s = check_root_as(&r, false).await;
    assert_eq!(s.state, OK, "{s:?}");
    assert_eq!(
        (s.pending, s.security),
        (1, None),
        "pacman cannot tell security updates"
    );
    let age = s.index_age_secs.expect("age");
    assert!((10 * 86_400 - 60..10 * 86_400 + 60).contains(&age), "{age}");
    // pacman says 1 with no output when nothing is pending.
    fake_manager(&r, "pacman", "exit 1");
    let s = check_root_as(&r, false).await;
    assert_eq!((s.state.as_str(), s.pending), (OK, 0), "{s:?}");
    // Any other failure is an error with its reason, never "up to date".
    fake_manager(
        &r,
        "pacman",
        "echo 'error: failed to init transaction' >&2; exit 2",
    );
    let s = check_root_as(&r, false).await;
    assert_eq!(s.state, ERROR, "{s:?}");
    assert!(
        s.message.contains("failed to init transaction"),
        "{}",
        s.message
    );
}

#[cfg(unix)]
#[tokio::test]
async fn slow_or_flooding_commands_are_cut_off() {
    if !Path::new("/bin/sh").exists() {
        return;
    }
    let r = tmp("slow");
    fake_manager(&r, "slow", "sleep 30");
    let t = std::time::Instant::now();
    let e = run(
        &r.join("usr/bin/slow"),
        &[],
        Duration::from_millis(300),
        1024,
    )
    .await
    .expect_err("timeout");
    assert!(e.contains("did not finish"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(10));
    fake_manager(
        &r,
        "flood",
        "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done",
    );
    let e = run(
        &r.join("usr/bin/flood"),
        &[],
        Duration::from_secs(20),
        64 * 1024,
    )
    .await
    .expect_err("cap");
    assert!(e.contains("printed more than"), "{e}");
    assert!(
        t.elapsed() < Duration::from_secs(15),
        "cut off at once, not at the timeout"
    );
    let e = run(
        &r.join("usr/bin/missing"),
        &[],
        Duration::from_secs(5),
        1024,
    )
    .await
    .expect_err("missing");
    assert!(e.contains("could not start"), "{e}");
}

#[test]
fn snapshots_from_agents_are_bounded() {
    let s = Snapshot {
        state: "weird".into(),
        manager: "x".repeat(100),
        message: "m\u{1b}[31m".repeat(200),
        pending: 3,
        security: Some(99),
        packages: (0..500)
            .map(|i| Pkg {
                name: format!("p{i}{}", "n".repeat(300)),
                ..Pkg::default()
            })
            .collect(),
        ..Snapshot::default()
    }
    .cleaned();
    assert_eq!(s.state, ERROR, "unknown states are errors");
    assert_eq!(s.manager.len(), 16);
    assert!(s.message.chars().count() <= 300 && !s.message.contains('\u{1b}'));
    assert_eq!(s.packages.len(), MAX_PACKAGES);
    assert!(s.packages[0].name.len() <= 128);
    assert_eq!(
        s.security,
        Some(3),
        "never more security updates than pending"
    );
}

#[tokio::test]
async fn as_root_no_package_manager_is_started() {
    let r = tmp("asroot");
    std::fs::create_dir_all(r.join("var/lib/pacman/local")).expect("local");
    std::fs::create_dir_all(r.join("var/lib/pacman/sync")).expect("sync");
    std::fs::write(r.join("var/lib/pacman/sync/core.db"), "x").expect("db");
    #[cfg(unix)]
    fake_manager(&r, "pacman", "touch \"$0.ran\"; echo 'linux 1-1 -> 2-1'");
    let s = check_root_as(&r, true).await;
    assert_eq!(
        (s.state.as_str(), s.manager.as_str()),
        (UNSUPPORTED, "pacman"),
        "{s:?}"
    );
    assert!(s.message.contains("never starts a package manager as root"));
    assert!(!r.join("usr/bin/pacman.ran").exists(), "nothing ran");
    // apt's files are still read, without starting apt.
    let d = debian_root();
    let s = check_root_as(&d, true).await;
    assert_eq!(
        (s.state.as_str(), s.source.as_str()),
        (OK, "files"),
        "{s:?}"
    );
    assert_eq!(s.pending, 2);
}

/// True once `pid` has ended (gone, or a zombie waiting for its new parent).
#[cfg(target_os = "linux")]
fn ended(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
        s.rsplit(')')
            .next()
            .is_some_and(|t| t.trim_start().starts_with('Z'))
    })
}

#[cfg(target_os = "linux")]
async fn wait_ended(pid: &str) -> bool {
    for _ in 0..50 {
        if ended(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// `sh -c script` through `run`, where the script writes a background helper's pid
/// to the returned file.
#[cfg(target_os = "linux")]
fn helper_script(tag: &str, rest: &str) -> (String, PathBuf) {
    let pidf = tmp(tag).join("pid");
    (
        format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > {}; {rest}",
            pidf.display()
        ),
        pidf,
    )
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_package_manager_runs_alone_without_capabilities_and_dies_first() {
    use rustix::thread::{
        CapabilitySet, capabilities, configure_capability_in_ambient_set, set_capabilities,
    };
    if !Path::new("/bin/sh").exists() {
        return;
    }
    // Where it can (as root), give this thread an ambient capability, as a relay
    // unit gives the agent CAP_DAC_READ_SEARCH.
    let before = capabilities(None).ok();
    let raised = before.is_some_and(|mut c| {
        c.inheritable |= CapabilitySet::DAC_READ_SEARCH;
        c.permitted.contains(CapabilitySet::DAC_READ_SEARCH) && set_capabilities(None, c).is_ok()
    }) && configure_capability_in_ambient_set(CapabilitySet::DAC_READ_SEARCH, true)
        .is_ok();
    let o = run(
        Path::new("/bin/sh"),
        &[
            "-c",
            "sleep 0.3; echo pid=$$; echo pgrp=$(cut -d' ' -f5 /proc/$$/stat); \
             echo oom=$(cat /proc/self/oom_score_adj); echo cwd=$(pwd); \
             grep '^CapAmb:' /proc/self/status",
        ],
        Duration::from_secs(10),
        1 << 20,
    )
    .await;
    if raised {
        let _ = rustix::thread::clear_ambient_capability_set();
        if let Some(c) = before {
            let _ = set_capabilities(None, c);
        }
    }
    let o = o.expect("run");
    let line = |k: &str| {
        o.stdout
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .map(str::trim)
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(line("pgrp="), line("pid="), "its own process group: {o:?}");
    assert_eq!(line("oom="), "1000", "first to go at MemoryMax: {o:?}");
    assert_eq!(line("cwd="), "/");
    assert_eq!(
        line("CapAmb:"),
        "0000000000000000",
        "no ambient capabilities reach it (checked with one raised: {raised})"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn helpers_die_with_the_package_manager() {
    if !Path::new("/bin/sh").exists() {
        return;
    }
    let sh = Path::new("/bin/sh");
    // Timed out: the whole group goes, not just the command.
    let (script, pidf) = helper_script("grp-timeout", "wait");
    let e = run(sh, &["-c", &script], Duration::from_millis(800), 1024)
        .await
        .expect_err("timeout");
    assert!(e.contains("did not finish"), "{e}");
    let pid = std::fs::read_to_string(&pidf).expect("pid");
    assert!(
        wait_ended(pid.trim()).await,
        "helper {pid} still runs after a timeout"
    );

    // The check dropped half way (the agent stopping it): the same.
    let (script, pidf) = helper_script("grp-drop", "wait");
    let cancelled = tokio::time::timeout(
        Duration::from_millis(800),
        run(sh, &["-c", &script], Duration::from_secs(60), 1024),
    )
    .await;
    assert!(cancelled.is_err());
    let pid = std::fs::read_to_string(&pidf).expect("pid");
    assert!(
        wait_ended(pid.trim()).await,
        "helper {pid} still runs after a drop"
    );

    // Finished, but left a helper behind: it is stopped too.
    let (script, pidf) = helper_script("grp-left", "echo done");
    let o = run(sh, &["-c", &script], Duration::from_secs(10), 1024)
        .await
        .expect("run");
    assert_eq!((o.code, o.stdout.trim()), (Some(0), "done"));
    let pid = std::fs::read_to_string(&pidf).expect("pid");
    assert!(wait_ended(pid.trim()).await, "helper {pid} left running");

    // A helper that keeps stderr open does not keep the check waiting for it.
    let t = std::time::Instant::now();
    let o = run(
        sh,
        &["-c", "sleep 30 >/dev/null & echo ok"],
        Duration::from_secs(20),
        1024,
    )
    .await
    .expect("run");
    assert_eq!(o.stdout.trim(), "ok");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
}
