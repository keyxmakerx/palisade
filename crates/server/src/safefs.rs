//! Symlink-safe file steps: open folders and files so that no symbolic link
//! anywhere on the way is followed, with `openat2` and RESOLVE_NO_SYMLINKS where
//! the kernel has it and a name-by-name O_NOFOLLOW walk where it does not.
//! Shared by quarantine moves and canary decoys.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{Mode, OFlags, ResolveFlags};

/// Set once openat2 proves missing (kernel before 5.6, or a seccomp filter without it).
static NO_OPENAT2: AtomicBool = AtomicBool::new(false);

/// Open `path` under `dirfd` (absolute paths ignore it), refusing a symlink anywhere
/// on the way. Without openat2 the same rule holds by walking one name at a time.
pub fn open_strict(
    dirfd: impl AsFd,
    path: &Path,
    flags: OFlags,
    mode: Mode,
) -> std::io::Result<OwnedFd> {
    let flags = flags | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    if !NO_OPENAT2.load(Ordering::Relaxed) {
        let how = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        match rustix::fs::openat2(dirfd.as_fd(), path, flags, mode, how) {
            Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => {
                NO_OPENAT2.store(true, Ordering::Relaxed);
            }
            r => return r.map_err(Into::into),
        }
    }
    open_walk(dirfd, path, flags, mode)
}

/// [`open_strict`] without openat2: each folder is opened with O_NOFOLLOW, so a link fails.
pub fn open_walk(
    dirfd: impl AsFd,
    path: &Path,
    flags: OFlags,
    mode: Mode,
) -> std::io::Result<OwnedFd> {
    use std::path::Component;
    let loops = || std::io::Error::from(rustix::io::Errno::LOOP);
    let mut names = Vec::new();
    let mut absolute = false;
    for c in path.components() {
        match c {
            Component::RootDir => absolute = true,
            Component::Normal(n) => names.push(n),
            // Paths here are resolved already; `.` or `..` means something is off.
            _ => return Err(loops()),
        }
    }
    let last = names.pop().ok_or_else(loops)?;
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur: Option<OwnedFd> = None;
    if absolute {
        cur = Some(rustix::fs::openat(
            rustix::fs::CWD,
            "/",
            dir_flags,
            Mode::empty(),
        )?);
    }
    for n in names {
        let next = match &cur {
            Some(fd) => rustix::fs::openat(fd, n, dir_flags, Mode::empty()),
            None => rustix::fs::openat(dirfd.as_fd(), n, dir_flags, Mode::empty()),
        }?;
        cur = Some(next);
    }
    let r = match &cur {
        Some(fd) => rustix::fs::openat(fd, last, flags, mode),
        None => rustix::fs::openat(dirfd.as_fd(), last, flags, mode),
    };
    r.map_err(Into::into)
}

/// A handle on the folder `p` itself, with no symlink anywhere in `p`.
pub fn open_dir(p: &Path) -> std::io::Result<OwnedFd> {
    if !p.is_absolute() {
        return Err(rustix::io::Errno::INVAL.into());
    }
    open_strict(
        rustix::fs::CWD,
        p,
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
}

/// Create the new file `rel` under the folder `anchor`, never following a link:
/// `anchor` is opened strictly (no link anywhere in it), each folder of `rel`
/// with O_NOFOLLOW (made with mode 0755 when `make_dirs` and missing), and the
/// file with O_CREAT|O_EXCL|O_NOFOLLOW, mode 0644. An existing file is an error.
pub fn create_new_under(
    anchor: &Path,
    rel: &Path,
    make_dirs: bool,
) -> std::io::Result<std::fs::File> {
    use std::path::Component;
    let bad = || std::io::Error::from(rustix::io::Errno::INVAL);
    let mut names = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(n) => names.push(n),
            _ => return Err(bad()),
        }
    }
    let last = names.pop().ok_or_else(bad)?;
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open_dir(anchor)?;
    for n in names {
        dir = match rustix::fs::openat(&dir, n, dir_flags, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) if make_dirs => {
                match rustix::fs::mkdirat(&dir, n, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                rustix::fs::openat(&dir, n, dir_flags, Mode::empty())?
            }
            r => r?,
        };
    }
    let fd = rustix::fs::openat(
        &dir,
        last,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    Ok(std::fs::File::from(fd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_files_never_pass_through_a_link() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-safefs-{}", crate::db::new_id()));
        std::fs::create_dir_all(base.join("kit")).expect("dir");
        std::fs::create_dir_all(base.join("outside")).expect("dir");
        let base = std::fs::canonicalize(&base).expect("real");
        let kit = base.join("kit");
        std::os::unix::fs::symlink(base.join("outside"), kit.join("backup")).expect("link");
        assert!(create_new_under(&kit, Path::new("backup/x.sql"), true).is_err());
        assert!(!base.join("outside/x.sql").exists());
        std::os::unix::fs::symlink(base.join("outside/y"), kit.join("y")).expect("leaf link");
        assert!(create_new_under(&kit, Path::new("y"), true).is_err());
        assert!(!base.join("outside/y").exists());
        assert!(create_new_under(&kit, Path::new("dumps/a/z.sql"), true).is_ok());
        assert!(kit.join("dumps/a/z.sql").is_file());
        assert!(
            create_new_under(&kit, Path::new("dumps/a/z.sql"), true).is_err(),
            "never overwrites"
        );
        assert!(create_new_under(&kit, Path::new("new/z.sql"), false).is_err());
        assert!(create_new_under(&kit, Path::new("../outside/q"), true).is_err());
        assert!(
            create_new_under(&base.join("kit/backup"), Path::new("q"), true).is_err(),
            "link in the anchor"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
