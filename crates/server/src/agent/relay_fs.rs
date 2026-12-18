//! Relay mode on the agent host: open and list files without following
//! symlinks, blocking on pipes or devices, or leaving SCAN_ROOTS. Every file
//! is first opened as a bare reference (`O_PATH | O_NOFOLLOW`), checked to be a
//! regular file, then reopened through `/proc/self/fd`, so a pipe or device
//! swapped in is never opened and a symlink is never followed. Folders are
//! opened the same way and their entries are opened relative to them. Where
//! `/proc` is missing, relay refuses: it cannot tell where a file really is.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Longest one open or folder listing may take (a hung network mount) before it is given up.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Kernel file systems that hold no files worth scanning: walks skip them.
/// procfs, sysfs, cgroup, cgroup2, debugfs, tracefs, securityfs, pstore, bpf,
/// configfs, fusectl, binfmt_misc, selinuxfs, smackfs, efivarfs, devpts,
/// mqueue, nsfs, rpc_pipefs, hugetlbfs.
pub const PSEUDO_FS: [u64; 20] = [
    0x9fa0,
    0x6265_6572,
    0x0027_e0eb,
    0x6367_7270,
    0x6462_6720,
    0x7472_6163,
    0x7363_6673,
    0x6165_676c,
    0xcafe_4a11,
    0x6265_6570,
    0x6573_5543,
    0x4249_4e4d,
    0xf97c_ff8c,
    0x4341_5d53,
    0xde5e_81e4,
    0x1cd1,
    0x1980_0202,
    0x6e73_6673,
    0x6759_6969,
    0x9584_58f6,
];

/// What a file looked like: it changes when the file is written, replaced or touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    pub fn of(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// A regular file opened for reading: never a link, pipe or device.
#[derive(Debug)]
pub struct Opened {
    pub file: std::fs::File,
    /// Its size and times when it was opened; the size is what gets sent.
    pub stamp: Stamp,
    /// Where `/proc` says it really is.
    pub real: PathBuf,
}

impl Opened {
    /// True if the file changed since it was opened (size or times), or cannot be checked.
    pub fn changed(&self) -> bool {
        self.file
            .metadata()
            .map_or(true, |m| Stamp::of(&m) != self.stamp)
    }
}

/// A folder opened without following a symlink; its entries are opened relative to it.
#[derive(Debug)]
pub struct Folder {
    fd: std::os::fd::OwnedFd,
    /// Where `/proc` says it really is.
    pub real: PathBuf,
    /// A kernel file system (`/proc`, `/sys`, ...): not walked.
    pub pseudo: bool,
}

/// What a folder entry is, without following it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// A symlink, pipe, socket or device: skipped.
    Other,
}

/// Where a file to relay is: a path, or a name in an open folder of a walk.
#[derive(Debug, Clone)]
pub enum Source {
    Path(PathBuf),
    In(Arc<Folder>, OsString),
}

impl Source {
    pub fn display(&self) -> String {
        match self {
            Self::Path(p) => p.display().to_string(),
            Self::In(f, n) => f.real.join(n).display().to_string(),
        }
    }
}

/// True if `real` lies inside one of `roots` (already resolved).
pub fn inside(roots: &[PathBuf], real: &Path) -> bool {
    real.is_absolute() && roots.iter().any(|r| real.starts_with(r))
}

/// SCAN_ROOTS resolved now (a root that does not exist is left out).
pub async fn real_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(roots.len());
    for r in roots {
        if let Ok(c) = tokio::fs::canonicalize(r).await {
            out.push(c);
        }
    }
    out
}

/// Run a blocking open or listing off the async threads, within [`IO_TIMEOUT`].
async fn blocking<T, F>(f: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    match tokio::time::timeout(IO_TIMEOUT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(io::Error::other("the open was interrupted")),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "the file system did not answer within {} s",
                IO_TIMEOUT.as_secs()
            ),
        )),
    }
}

/// Open a regular file for reading, as described in the module docs.
pub async fn open_file(src: &Source) -> io::Result<Opened> {
    let src = src.clone();
    blocking(move || match &src {
        Source::Path(p) => imp::open_file(None, p),
        Source::In(dir, name) => imp::open_file(Some(dir), Path::new(name)),
    })
    .await
}

/// Open a folder without following a symlink: `name` in `dir`, or a path.
pub async fn open_dir(dir: Option<Arc<Folder>>, name: PathBuf) -> io::Result<Folder> {
    blocking(move || imp::open_dir(dir.as_deref(), &name)).await
}

/// The entries of a folder, without `.` and `..`, in no particular order.
pub async fn list(dir: Arc<Folder>) -> io::Result<Vec<(OsString, Kind)>> {
    blocking(move || imp::list(&dir)).await
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{Folder, Kind, Opened, PSEUDO_FS, Stamp};
    use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
    use std::ffi::OsString;
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    fn base(dir: Option<&Folder>) -> BorrowedFd<'_> {
        dir.map_or(rfs::CWD, |d| d.fd.as_fd())
    }

    /// Where an open descriptor really is. Without `/proc` this cannot be told, and relay refuses.
    fn real_path(fd: &impl AsRawFd) -> io::Result<PathBuf> {
        match std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())) {
            Ok(p) if p.is_absolute() => Ok(p),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the file is not reachable by a path; not scanned",
            )),
            Err(e) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cannot tell where the file really is ({e}): relay needs /proc mounted; not scanned"
                ),
            )),
        }
    }

    fn not_regular() -> io::Error {
        io::Error::other("not a regular file (a link, pipe or device); not scanned")
    }

    pub fn open_file(dir: Option<&Folder>, name: &Path) -> io::Result<Opened> {
        // A bare reference: no open on the file itself, so a pipe or device never blocks or reacts.
        let r = rfs::openat(
            base(dir),
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let r = std::fs::File::from(r);
        let looked = r.metadata()?;
        if !looked.file_type().is_file() {
            return Err(not_regular());
        }
        let real = real_path(&r)?;
        // Reopen that very inode for reading.
        let fd = rfs::open(
            format!("/proc/self/fd/{}", r.as_raw_fd()),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let flags = rfs::fcntl_getfl(&fd).map_err(io::Error::from)?;
        rfs::fcntl_setfl(&fd, flags.difference(OFlags::NONBLOCK)).map_err(io::Error::from)?;
        let file = std::fs::File::from(fd);
        let m = file.metadata()?;
        if !m.file_type().is_file() || m.dev() != looked.dev() || m.ino() != looked.ino() {
            return Err(io::Error::other(
                "the file was replaced while it was opened; not scanned",
            ));
        }
        Ok(Opened {
            file,
            stamp: Stamp::of(&m),
            real,
        })
    }

    pub fn open_dir(dir: Option<&Folder>, name: &Path) -> io::Result<Folder> {
        let fd: OwnedFd = rfs::openat(
            base(dir),
            name,
            OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let real = real_path(&fd)?;
        let pseudo = rfs::fstatfs(&fd)
            .ok()
            .and_then(|s| u64::try_from(s.f_type).ok())
            .is_some_and(|t| PSEUDO_FS.contains(&t));
        Ok(Folder { fd, real, pseudo })
    }

    pub fn list(dir: &Folder) -> io::Result<Vec<(OsString, Kind)>> {
        let mut d = rfs::Dir::read_from(&dir.fd).map_err(io::Error::from)?;
        let mut out = Vec::new();
        while let Some(e) = d.read() {
            let e = e.map_err(io::Error::from)?;
            let name = e.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            let t = match e.file_type() {
                FileType::Unknown => rfs::statat(&dir.fd, e.file_name(), AtFlags::SYMLINK_NOFOLLOW)
                    .map_or(FileType::Unknown, |s| FileType::from_raw_mode(s.st_mode)),
                t => t,
            };
            let kind = match t {
                FileType::RegularFile => Kind::File,
                FileType::Directory => Kind::Dir,
                _ => Kind::Other,
            };
            out.push((std::ffi::OsStr::from_bytes(name).to_owned(), kind));
        }
        Ok(out)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::{Folder, Kind, Opened};
    use std::ffi::OsString;
    use std::io;
    use std::path::Path;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "relay mode needs Linux")
    }

    pub fn open_file(_: Option<&Folder>, _: &Path) -> io::Result<Opened> {
        Err(unsupported())
    }

    pub fn open_dir(_: Option<&Folder>, _: &Path) -> io::Result<Folder> {
        Err(unsupported())
    }

    pub fn list(_: &Folder) -> io::Result<Vec<(OsString, Kind)>> {
        Err(unsupported())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-rfs-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    #[tokio::test]
    async fn pipes_links_and_devices_are_never_opened() {
        let d = tmp();
        std::fs::write(d.join("f"), b"data").expect("w");
        std::os::unix::fs::symlink(d.join("f"), d.join("l")).expect("ln");
        let st = std::process::Command::new("mkfifo")
            .arg(d.join("p"))
            .status()
            .expect("mkfifo");
        assert!(st.success());
        let t = std::time::Instant::now();
        let o = open_file(&Source::Path(d.join("f"))).await.expect("file");
        assert_eq!(o.stamp.size, 4);
        assert!(!o.changed());
        // A pipe with no writer would block a plain open forever.
        let e = open_file(&Source::Path(d.join("p")))
            .await
            .expect_err("fifo");
        assert!(e.to_string().contains("not a regular file"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(open_file(&Source::Path(d.join("l"))).await.is_err(), "link");
        assert!(
            open_file(&Source::Path("/dev/null".into())).await.is_err(),
            "device"
        );
        // Growth after opening is seen.
        std::fs::write(d.join("f"), b"data and more").expect("w");
        assert!(o.changed());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn folders_are_listed_without_following_links() {
        let d = tmp();
        std::fs::create_dir_all(d.join("sub")).expect("mkdir");
        std::fs::write(d.join("sub/a"), b"a").expect("w");
        std::os::unix::fs::symlink("/etc", d.join("etc")).expect("ln");
        let top = Arc::new(open_dir(None, d.clone()).await.expect("dir"));
        assert!(!top.pseudo);
        let mut l = list(top.clone()).await.expect("list");
        l.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            l,
            vec![("etc".into(), Kind::Other), ("sub".into(), Kind::Dir)]
        );
        // A symlink to a folder is refused when opened as one.
        assert!(open_dir(Some(top.clone()), "etc".into()).await.is_err());
        let sub = Arc::new(open_dir(Some(top), "sub".into()).await.expect("sub"));
        let f = open_file(&Source::In(sub.clone(), "a".into()))
            .await
            .expect("a");
        assert_eq!(f.real, sub.real.join("a"));
        // /proc is a kernel file system: walks skip it.
        let p = open_dir(None, "/proc".into()).await.expect("proc");
        assert!(p.pseudo);
        let _ = std::fs::remove_dir_all(&d);
    }
}
