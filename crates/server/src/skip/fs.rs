//! Whether a file's size and dates can be trusted to give a change away: found out from the
//! running system for every folder, never asked.
//!
//! Only file systems known to move ctime on every change count. mergerfs passes on what the
//! disk behind it says, so a file there is judged on that disk, if it can be seen from here.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::{Entry, half};

/// Why a file is scanned on every run; empty when it can be skipped. The pages translate these.
pub mod why {
    pub const NONE: &str = "";
    /// Changed from another machine, which may not show here.
    pub const NETWORK: &str = "network";
    /// Change times that are missing, coarse or not kept.
    pub const TIMES: &str = "times";
    /// The disks behind the pool can't be seen from here, or say something else.
    pub const HIDDEN: &str = "hidden";
    /// The disk behind the pool has no change times to rely on.
    pub const DISK: &str = "disk";
    /// On more than one disk of the pool.
    pub const COPIES: &str = "copies";
    /// This file's dates are missing or in the future.
    pub const DATES: &str = "dates";
    /// Too large to be sure that clamd reads all of it.
    pub const LARGE: &str = "large";
    pub const ALL: [&str; 8] = [NONE, NETWORK, TIMES, HIDDEN, DISK, COPIES, DATES, LARGE];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fs {
    Sound(&'static str),
    /// Scanned every time: its name and the reason.
    Always(&'static str, &'static str),
    Mergerfs,
    /// `/proc` and the like: never files to scan.
    Pseudo,
}

const MERGERFS: &str = "mergerfs";
const UNKNOWN: Fs = Fs::Always("another file system", why::TIMES);
const FUSE: u64 = 0x6573_5546;

fn kind(magic: u64) -> Fs {
    match magic {
        0xef53 => Fs::Sound("ext2/3/4"),
        0x5846_5342 => Fs::Sound("XFS"),
        0x9123_683e => Fs::Sound("Btrfs"),
        0x2fc1_2fc1 => Fs::Sound("ZFS"),
        0xf2f5_2010 => Fs::Sound("F2FS"),
        m if crate::agent::relay_fs::PSEUDO_FS.contains(&m) => Fs::Pseudo,
        0x6969 => Fs::Always("NFS", why::NETWORK),
        0xff53_4d42 | 0xfe53_4d42 | 0x517b => Fs::Always("SMB", why::NETWORK),
        FUSE => Fs::Always("FUSE", why::TIMES),
        0x2011_bab0 | 0x4d44 => Fs::Always("FAT/exFAT", why::TIMES),
        0x7366_746e | 0x5346_544e => Fs::Always("NTFS", why::TIMES),
        0x794c_7630 => Fs::Always("overlay", why::TIMES),
        0x0102_1994 => Fs::Always("tmpfs", why::TIMES),
        _ => UNKNOWN,
    }
}

/// The file system `path` is on. Anything that can't be told is not trusted.
pub(super) fn of(path: &Path) -> Fs {
    let Some(magic) = rustix::fs::statfs(path)
        .ok()
        .and_then(|s| u64::try_from(s.f_type).ok())
        .map(|t| t & 0xffff_ffff)
    else {
        return UNKNOWN;
    };
    if magic == FUSE && is_mergerfs(path) {
        return Fs::Mergerfs;
    }
    kind(magic)
}

fn is_mergerfs(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(m), Ok(mounts)) = (
        std::fs::symlink_metadata(path),
        std::fs::read_to_string("/proc/self/mountinfo"),
    ) else {
        return false;
    };
    let dev = format!(
        "{}:{}",
        rustix::fs::major(m.dev()),
        rustix::fs::minor(m.dev())
    );
    mergerfs_mount(&mounts, &dev)
}

/// The mount with this device number is a mergerfs that root started: anyone can mount a
/// FUSE file system that calls itself so.
fn mergerfs_mount(mounts: &str, dev: &str) -> bool {
    mounts
        .lines()
        .filter(|l| l.split(' ').nth(2) == Some(dev))
        .any(|l| {
            let Some((_, fs)) = l.split_once(" - ") else {
                return false;
            };
            let mut f = fs.split(' ');
            f.next() == Some("fuse.mergerfs")
                && f.next_back()
                    .is_some_and(|o| o.split(',').any(|o| o == "user_id=0"))
        })
}

type Meta = std::fs::Metadata;

/// The one file behind `path` in a mergerfs pool, asked of mergerfs itself.
fn behind(path: &Path, seen: &Meta) -> Result<(PathBuf, Meta), &'static str> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut buf = vec![0u8; 65_536];
    let n = rustix::fs::lgetxattr(path, "user.mergerfs.allpaths", &mut buf[..])
        .map_err(|_| why::HIDDEN)?;
    let mut all = buf[..n].split(|b| *b == 0).filter(|p| !p.is_empty());
    let one = all.next().ok_or(why::HIDDEN)?;
    if all.next().is_some() {
        // Which of them is read depends on mergerfs's settings.
        return Err(why::COPIES);
    }
    let real = Path::new(std::ffi::OsStr::from_bytes(one));
    let m = std::fs::symlink_metadata(real).map_err(|_| why::HIDDEN)?;
    let same = |m: &Meta| {
        (
            m.size(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    // In a container the same path may be something else.
    if !real.is_absolute() || !m.is_file() || same(&m) != same(seen) {
        return Err(why::HIDDEN);
    }
    match of(real) {
        Fs::Sound(_) => Ok((real.to_owned(), m)),
        _ => Err(why::DISK),
    }
}

/// What makes a file "the same file": where it is, its inode, size, and both change times to
/// the nanosecond. ctime can't be set back without root or a wrong clock.
fn entry(path: &Path, real: Option<&Path>, m: &Meta) -> Entry {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut e = Entry::default();
    e[..16].copy_from_slice(&half(&[path.as_os_str().as_bytes()]));
    e[16..].copy_from_slice(&half(&[
        real.map_or(&[][..], |p| p.as_os_str().as_bytes()),
        &m.ino().to_le_bytes(),
        &m.size().to_le_bytes(),
        &m.mtime().to_le_bytes(),
        &m.mtime_nsec().to_le_bytes(),
        &m.ctime().to_le_bytes(),
        &m.ctime_nsec().to_le_bytes(),
    ]));
    e
}

/// Both dates are there, and neither lies ahead of `now`.
fn sane(m: &Meta, now: SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt;
    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(0));
    [(m.mtime(), m.mtime_nsec()), (m.ctime(), m.ctime_nsec())]
        .into_iter()
        .all(|(s, ns)| {
            s > 0
                && (0..1_000_000_000).contains(&ns)
                && i128::from(s) * 1_000_000_000 + i128::from(ns) <= now
        })
}

impl Fs {
    /// Its name for people, and why it is scanned on every run if it is.
    pub(super) fn label(self) -> (&'static str, &'static str) {
        match self {
            Fs::Sound(n) => (n, why::NONE),
            Fs::Always(n, w) => (n, w),
            Fs::Mergerfs => (MERGERFS, why::NONE),
            Fs::Pseudo => ("", why::TIMES),
        }
    }

    /// How to recognise this file later, or why that can't be done.
    pub(super) fn recognise(
        self,
        path: &Path,
        m: &Meta,
        now: SystemTime,
    ) -> Result<Entry, &'static str> {
        let e = match self {
            Fs::Sound(_) => entry(path, None, m),
            Fs::Always(_, w) => return Err(w),
            Fs::Pseudo => return Err(why::TIMES),
            Fs::Mergerfs => {
                let (real, disk) = behind(path, m)?;
                entry(path, Some(&real), &disk)
            }
        };
        if sane(m, now) { Ok(e) } else { Err(why::DATES) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn only_known_file_systems_are_trusted() {
        for m in [0xef53, 0x5846_5342, 0x9123_683e, 0x2fc1_2fc1, 0xf2f5_2010] {
            assert!(matches!(kind(m), Fs::Sound(_)), "{m:x}");
        }
        for m in [
            0x6969,
            0xff53_4d42,
            0xfe53_4d42,
            FUSE,
            0x4d44,
            0x794c_7630,
            0x0102_1994,
            0,
            0x1234_5678,
        ] {
            assert!(matches!(kind(m), Fs::Always(..)), "{m:x}");
        }
        assert_eq!(of(Path::new("/proc")), Fs::Pseudo);
        assert_eq!(of(Path::new("/no/such/folder")), UNKNOWN);
    }

    #[test]
    fn a_pool_is_told_from_other_fuse_mounts() {
        let line = |fs: &str, user: u32| {
            format!(
                "29 1 8:1 / / rw - ext4 /dev/sda1 rw\n59 29 0:45 /media /scan/media rw,relatime master:3 - {fs} disks rw,user_id={user},group_id=0,allow_other\n"
            )
        };
        assert!(mergerfs_mount(&line("fuse.mergerfs", 0), "0:45"));
        assert!(!mergerfs_mount(&line("fuse.mergerfs", 0), "0:46"));
        assert!(!mergerfs_mount(&line("fuse.mergerfs", 0), "8:1"));
        assert!(!mergerfs_mount(&line("fuse.sshfs", 0), "0:45"));
        assert!(!mergerfs_mount(&line("fuse.mergerfs", 1000), "0:45"));
        assert!(!mergerfs_mount("", "0:45"));
    }

    #[test]
    fn missing_or_future_dates_are_not_trusted() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch file with a random name
        let p = std::env::temp_dir().join(format!("palisade-dates-{}", crate::db::new_id()));
        std::fs::write(&p, b"x").expect("write");
        let now = SystemTime::now() + Duration::from_secs(1);
        let at = |t: SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(&p)
                .and_then(|f| f.set_modified(t))
                .expect("date");
            let m = std::fs::symlink_metadata(&p).expect("stat");
            Fs::Sound("ext4").recognise(&p, &m, now)
        };
        let year = Duration::from_secs(365 * 86_400);
        assert!(at(SystemTime::UNIX_EPOCH + year).is_ok());
        assert_eq!(at(SystemTime::UNIX_EPOCH), Err(why::DATES));
        assert_eq!(at(SystemTime::UNIX_EPOCH - year), Err(why::DATES));
        assert_eq!(at(now + year), Err(why::DATES));
        // The clock was put back: the change time lies ahead.
        let m = std::fs::symlink_metadata(&p).expect("stat");
        let past = SystemTime::now() - year;
        assert_eq!(Fs::Sound("ext4").recognise(&p, &m, past), Err(why::DATES));
        let _ = std::fs::remove_file(&p);
    }
}
