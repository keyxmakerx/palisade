//! Quarantine: move an infected file out of a scan root into a locked folder, and
//! put it back or delete it later. Off until QUARANTINE_DIR is set. A file moves only
//! when clamd still finds it infected at that moment, only from inside SCAN_ROOTS,
//! and only after a full, verified copy; restoring or deleting needs a passkey.
//!
//! Every file step goes through directory handles opened with `openat2` and
//! RESOLVE_NO_SYMLINKS, so a link swapped in after the QUARANTINE_NEVER and
//! SCAN_ROOTS checks cannot redirect a copy, a create or a delete.

use std::ffi::OsStr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::app::AppState;
use crate::db::quarantine as q;

pub const KIND: &str = "QUARANTINE";
pub const OFF: &str = "QUARANTINE_OFF";
pub const NOT_INFECTED: &str = "QUARANTINE_NOT_INFECTED";
pub const READ_ONLY: &str = "QUARANTINE_READ_ONLY";
pub const EXISTS: &str = "QUARANTINE_EXISTS";
pub const REJECTED: &str = "QUARANTINE_REJECTED";
pub const FAILED: &str = "QUARANTINE_FAILED";
pub const PROTECTED: &str = "QUARANTINE_PROTECTED";
pub const TOO_BIG: &str = "QUARANTINE_TOO_BIG";
pub const NO_SPACE: &str = "QUARANTINE_NO_SPACE";

/// What a host may move: folders never touched, the largest file, and the space left after a copy.
#[derive(Debug, Clone, Default)]
pub struct Guard {
    pub never: Vec<PathBuf>,
    /// Bytes; a larger file is reported, not moved.
    pub max_file: u64,
    /// Bytes QUARANTINE_DIR's file system must still have free after the copy.
    pub min_free: u64,
}

impl Guard {
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        Self {
            never: cfg.quarantine_never.clone(),
            max_file: cfg.quarantine_max_file_mb.saturating_mul(1024 * 1024),
            min_free: cfg.quarantine_min_free_mb.saturating_mul(1024 * 1024),
        }
    }
}

/// Free bytes for an unprivileged writer on the file system holding `dir`.
fn free_bytes(dir: &Path) -> Option<u64> {
    let s = rustix::fs::statvfs(dir).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Create QUARANTINE_DIR (mode 0700) if it is set but missing, so a fresh volume works
/// without a manual step. Returns a warning to log when it cannot be used.
pub fn prepare_dir(dir: Option<&Path>) -> Option<String> {
    let dir = dir?;
    if dir.is_dir() {
        return None;
    }
    let made = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    match made {
        Ok(()) => {
            tracing::info!(event = "quarantine.dir_created", dir = %dir.display(), "created the quarantine folder");
            None
        }
        Err(e) => Some(format!(
            "QUARANTINE_DIR {}: {e}; quarantine stays off until the folder exists and is writable by uid {}",
            dir.display(),
            crate::config::run_as()
        )),
    }
}

/// Step-up actions, confirmed with a passkey like host baseline changes.
pub const RESTORE: &str = "quarantine.restore";
pub const DELETE: &str = "quarantine.delete";

pub fn message(code: &str) -> &'static str {
    match code {
        OFF => "Quarantine is off on that host; set QUARANTINE_DIR.",
        NOT_INFECTED => "clamd no longer finds that file infected, so it was left where it is.",
        READ_ONLY => {
            "The file's folder is mounted read-only, so it cannot be moved; mount that scan root read-write to quarantine from it."
        }
        EXISTS => "Something already exists at the original path, so nothing was restored.",
        REJECTED => "That path is not a regular file inside the host's scan roots.",
        PROTECTED => {
            "That file is in a folder listed in QUARANTINE_NEVER, so it is never moved; mark it as a false positive or recover it from a backup instead."
        }
        TOO_BIG => {
            "That file is larger than QUARANTINE_MAX_FILE_MB, so it was left where it is; raise the limit or deal with it by hand."
        }
        NO_SPACE => {
            "Moving that file would leave less than QUARANTINE_MIN_FREE_MB free where QUARANTINE_DIR is, so it was left where it is."
        }
        crate::agent::policy::REFUSED => {
            "That agent's host does not allow quarantine; add it to AGENT_ALLOW on the agent."
        }
        crate::agent::policy::RATE_LIMITED => {
            "That agent refused: too many quarantines in the last hour."
        }
        _ => "The quarantine step failed; see the host's log.",
    }
}

/// What the server asks a host to do, as a QUARANTINE job target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Op {
    Move { id: String, path: String },
    Restore { id: String, path: String },
    Delete { id: String },
}

/// What a host reports back about a moved file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub sha256: String,
    pub size: i64,
}

/// `p` with `.` and `..` resolved by name only, so `/a/b/../c` is `/a/c`.
fn lexical(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// [`protected`] by name only, without touching the disk: for pages that list many paths.
pub fn listed(never: &[PathBuf], path: &str) -> bool {
    let p = lexical(Path::new(path));
    never
        .iter()
        .filter(|n| n.is_absolute())
        .any(|n| p.starts_with(lexical(n)))
}

/// Whether `path` is inside a QUARANTINE_NEVER folder. Compares whole path components,
/// by name and, where the folder exists, by its real path, so a symlink can't slip past.
pub fn protected(never: &[PathBuf], path: &Path) -> bool {
    let p = lexical(path);
    let real = std::fs::canonicalize(path).ok();
    never.iter().filter(|n| n.is_absolute()).any(|n| {
        let n = lexical(n);
        let n_real = std::fs::canonicalize(&n).ok();
        let under =
            |x: &Path| x.starts_with(&n) || n_real.as_ref().is_some_and(|r| x.starts_with(r));
        under(&p) || real.as_deref().is_some_and(under)
    })
}

/// Ids name the stored copies, so they must be plain ids.
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// The stored copy's name inside QUARANTINE_DIR.
fn stored(id: &str) -> Option<String> {
    valid_id(id).then(|| format!("{id}.quarantined"))
}

// ---- symlink-safe file steps ----

use crate::safefs::{open_dir, open_strict};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};

/// Set once the warning that QUARANTINE_DIR cannot be resolved has been logged.
static QDIR_WARNED: AtomicBool = AtomicBool::new(false);

/// A handle on QUARANTINE_DIR. It is admin-set and may sit behind a link (a NAS mount, say),
/// so it is resolved first; only the resolved path is then opened strictly.
fn open_qdir(dir: &Path) -> std::io::Result<OwnedFd> {
    let real = std::fs::canonicalize(dir).inspect_err(|e| {
        if !QDIR_WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(event = "quarantine.dir_unresolved", dir = %dir.display(), error = %e, "QUARANTINE_DIR could not be resolved");
        }
    })?;
    open_dir(&real)
}

/// Where an open handle really is now, if /proc can say.
fn fd_path(fd: &OwnedFd) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()
}

/// Open the single name `name` in `dir` for reading: a regular file only, never a link.
fn open_held(dir: &OwnedFd, name: &OsStr) -> std::io::Result<(tokio::fs::File, Stat)> {
    let fd = open_strict(
        dir,
        Path::new(name),
        OFlags::RDONLY | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let st = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(rustix::io::Errno::INVAL.into());
    }
    Ok((tokio::fs::File::from_std(std::fs::File::from(fd)), st))
}

fn same_file(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

fn unchanged(a: &Stat, b: &Stat) -> bool {
    same_file(a, b)
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
}

/// Whether `name` in `dir` is still the very file `held` (not a link, not a swap).
fn still_there(dir: &OwnedFd, name: &OsStr, held: &Stat) -> bool {
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|s| same_file(&s, held))
}

fn unlink(dir: &OwnedFd, name: &OsStr) -> std::io::Result<()> {
    rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(Into::into)
}

/// Copy `src` to a new file `name` in `dir` with `mode`, returning its sha256 and size;
/// at most `max` bytes. A copy that fails part way is removed, so no partial file is left.
async fn copy_new(
    src: &mut tokio::fs::File,
    dir: &OwnedFd,
    name: &OsStr,
    mode: u32,
    max: u64,
) -> std::io::Result<Held> {
    let fd = open_strict(
        dir,
        Path::new(name),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_bits_truncate(mode),
    )?;
    let dst = tokio::fs::File::from_std(std::fs::File::from(fd));
    let r = copy_into(src, dst, max).await;
    if r.is_err() {
        let _ = unlink(dir, name);
    }
    r
}

async fn copy_into(
    src: &mut tokio::fs::File,
    mut dst: tokio::fs::File,
    max: u64,
) -> std::io::Result<Held> {
    let mut h = Sha256::new();
    let mut size: i64 = 0;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        size += i64::try_from(n).unwrap_or(0);
        // The file may have grown since it was measured.
        if u64::try_from(size).unwrap_or(u64::MAX) > max {
            return Err(std::io::Error::other("the file grew past the limit"));
        }
        h.update(&buf[..n]);
        dst.write_all(&buf[..n]).await?;
    }
    dst.sync_all().await?;
    Ok(Held {
        sha256: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        size,
    })
}

/// Whether the file at `path` begins with all of `copy`: a move cut off part way, or
/// before the original was removed. False when it is gone or something else has its name;
/// an error when that can't be told. `copy` is rewound afterwards.
async fn starts_with_copy(path: &Path, copy: &mut tokio::fs::File) -> std::io::Result<bool> {
    use std::io::ErrorKind::{InvalidInput, NotFound, UnexpectedEof};
    use tokio::io::AsyncSeekExt;
    match tokio::fs::symlink_metadata(path).await {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(InvalidInput.into());
    };
    let (mut orig, _) = open_held(&open_dir(parent)?, name)?;
    let mut a = vec![0u8; 256 * 1024];
    let mut b = vec![0u8; 256 * 1024];
    let same = loop {
        let n = copy.read(&mut a).await?;
        if n == 0 {
            break true;
        }
        match orig.read_exact(&mut b[..n]).await {
            Ok(_) if a[..n] == b[..n] => {}
            Ok(_) => break false,
            Err(e) if e.kind() == UnexpectedEof => break false,
            Err(e) => return Err(e),
        }
    };
    copy.rewind().await?;
    Ok(same)
}

/// sha256 and size of an open file.
async fn hash_file(mut f: tokio::fs::File) -> std::io::Result<Held> {
    let mut h = Sha256::new();
    let mut size: i64 = 0;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += i64::try_from(n).unwrap_or(0);
    }
    Ok(Held {
        sha256: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        size,
    })
}

fn denied(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(30) | Some(13) | Some(1))
}

/// Move one infected file into `dir`. clamd must still find it infected.
pub async fn move_in(
    clamd: &clamd::Client,
    roots: &[PathBuf],
    guard: &Guard,
    dir: Option<&Path>,
    id: &str,
    path: &str,
) -> Result<Held, &'static str> {
    let check = |real: PathBuf| async move {
        let f = tokio::fs::File::open(&real).await.map_err(|_| ())?;
        match clamd.instream(f).await {
            Ok(r) => Ok(!r.detections.is_empty()),
            Err(_) => Err(()),
        }
    };
    move_in_checked(check, roots, guard, dir, id, path).await
}

/// [`move_in`] with the infection check given: `Ok(true)` still infected, `Err` could not tell.
/// A relay agent checks through the server's clamd.
pub async fn move_in_checked<F, Fut>(
    still_infected: F,
    roots: &[PathBuf],
    guard: &Guard,
    dir: Option<&Path>,
    id: &str,
    path: &str,
) -> Result<Held, &'static str>
where
    F: FnOnce(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<bool, ()>>,
{
    let never = &guard.never;
    if protected(never, Path::new(path)) {
        return Err(PROTECTED);
    }
    let dir = dir.filter(|d| d.is_dir()).ok_or(OFF)?;
    let dest = stored(id).ok_or(REJECTED)?;
    let dest = OsStr::new(&dest);
    let real = crate::scan::resolve_path(roots, path)
        .await
        .map_err(|_| REJECTED)?;
    // Checked again on the resolved path: a link inside a scan root may lead into a protected folder.
    if protected(never, &real) {
        return Err(PROTECTED);
    }
    let (Some(parent), Some(name)) = (real.parent(), real.file_name()) else {
        return Err(REJECTED);
    };
    // From here on the folder is pinned: a link swapped in now makes the open fail.
    let pdir = open_dir(parent).map_err(|_| REJECTED)?;
    if fd_path(&pdir).is_some_and(|now| protected(never, &now.join(name))) {
        return Err(PROTECTED);
    }
    let (mut src, before) = open_held(&pdir, name).map_err(|_| REJECTED)?;
    let size = u64::try_from(before.st_size).unwrap_or(u64::MAX);
    // Size and space first, so neither clamd nor the copy spends time on a file that cannot move.
    if size > guard.max_file {
        return Err(TOO_BIG);
    }
    if free_bytes(dir).is_none_or(|f| f < size.saturating_add(guard.min_free)) {
        return Err(NO_SPACE);
    }
    match still_infected(real.clone()).await {
        Ok(true) => {}
        Ok(false) => return Err(NOT_INFECTED),
        Err(()) => return Err(FAILED),
    }
    // clamd read the file by name; it must still be the one held open.
    if !still_there(&pdir, name, &before) {
        return Err(FAILED);
    }
    // Refuse early when the file cannot be removed, before copying a large file for nothing.
    if rustix::fs::fstat(&pdir).map_or(true, |m| m.st_mode & 0o222 == 0) {
        return Err(READ_ONLY);
    }
    let qdir = open_qdir(dir).map_err(|e| {
        tracing::warn!(event = "quarantine.copy_failed", error = %e, "quarantine folder could not be opened");
        FAILED
    })?;
    let held = copy_new(&mut src, &qdir, dest, 0o400, guard.max_file)
        .await
        .map_err(|e| {
            tracing::warn!(event = "quarantine.copy_failed", error = %e, "copy into quarantine failed");
            FAILED
        })?;
    // The file changed while it was copied, or its name now points elsewhere: keep the original.
    let after = rustix::fs::fstat(src.as_fd()).ok();
    if !after.is_some_and(|a| unchanged(&before, &a)) || !still_there(&pdir, name, &before) {
        let _ = unlink(&qdir, dest);
        return Err(FAILED);
    }
    if let Err(e) = unlink(&pdir, name) {
        let _ = unlink(&qdir, dest);
        return Err(if denied(&e) { READ_ONLY } else { FAILED });
    }
    Ok(held)
}

/// Put a held file back at its original path, only if nothing is there now.
pub async fn restore(
    roots: &[PathBuf],
    dir: Option<&Path>,
    id: &str,
    path: &str,
) -> Result<(), &'static str> {
    let dir = dir.filter(|d| d.is_dir()).ok_or(OFF)?;
    let from = stored(id).ok_or(REJECTED)?;
    let from = OsStr::new(&from);
    let p = Path::new(path);
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else {
        return Err(REJECTED);
    };
    let parent = crate::scan::resolve_os_path(roots, parent)
        .await
        .map_err(|_| REJECTED)?;
    // Pinned with no links on the way, so the file lands in the folder that was checked.
    let pdir = open_dir(&parent).map_err(|_| REJECTED)?;
    let qdir = open_qdir(dir).map_err(|_| FAILED)?;
    if rustix::fs::statat(&pdir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return Err(EXISTS);
    }
    let (mut src, _) = open_held(&qdir, from).map_err(|_| FAILED)?;
    copy_new(&mut src, &pdir, name, 0o640, u64::MAX)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => EXISTS,
            _ if denied(&e) => READ_ONLY,
            _ => FAILED,
        })?;
    let _ = unlink(&qdir, from);
    Ok(())
}

/// Delete a held copy for good. Already gone counts as done.
pub async fn delete(dir: Option<&Path>, id: &str) -> Result<(), &'static str> {
    let dir = dir.filter(|d| d.is_dir()).ok_or(OFF)?;
    let f = stored(id).ok_or(REJECTED)?;
    let f = OsStr::new(&f);
    let qdir = open_qdir(dir).map_err(|_| FAILED)?;
    match unlink(&qdir, f) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FAILED),
    }
}

// ---- the server's side ----

async fn central_clamd(st: &AppState) -> Option<clamd::Client> {
    let ep = st.db.default_endpoint().await.ok().flatten()?;
    Some(st.clamd(ep.parsed().ok()?))
}

async fn queue(st: &AppState, agent: i64, op: &Op, by: &str) -> Result<String, String> {
    let target = serde_json::to_string(op).map_err(|_| "Service unavailable.".to_owned())?;
    let job = st
        .db
        .create_job(crate::db::jobs::NewJob {
            kind: KIND,
            target: &target,
            endpoint_id: None,
            schedule_id: None,
            agent_id: Some(agent),
            submitted_by: Some(by),
            transport: "UI",
            running: false,
            skip: None,
        })
        .await
        .map_err(|_| "Service unavailable.".to_owned())?;
    st.agents.poke();
    Ok(job.id)
}

/// Quarantine the file behind a detection. Returns the new entry's id.
pub async fn start(st: &AppState, detection: i64, by: &str) -> Result<String, String> {
    let d = st
        .db
        .detection(detection)
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .ok_or_else(|| "Unknown detection.".to_owned())?;
    if d.kind == crate::appscan::KIND {
        return Err(
            "That file came from an app and was never on this server; the app decides what happens to it."
                .into(),
        );
    }
    if d.path.contains(crate::watch::RAW_MARK) {
        return Err(
            "That file's name is not readable text, so Palisade cannot address it for quarantine."
                .into(),
        );
    }
    // The server's list covers every host by path; an agent's own QUARANTINE_NEVER is checked there too.
    if protected(&st.cfg.quarantine_never, Path::new(&d.path)) {
        return Err(message(PROTECTED).into());
    }
    if d.agent_id.is_none() && st.cfg.quarantine_dir.is_none() {
        return Err(message(OFF).into());
    }
    let item = st
        .db
        .create_quarantine(d.agent_id, &d.path, &d.signature, by)
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .ok_or_else(|| "That file is already in quarantine or on its way.".to_owned())?;
    let host = host_name(st, d.agent_id).await;
    tracing::warn!(event = "quarantine.requested", host = %host, path = %d.path, signature = %d.signature, by, "quarantine requested");
    match d.agent_id {
        Some(a) => {
            let job = queue(
                st,
                a,
                &Op::Move {
                    id: item.id.clone(),
                    path: d.path.clone(),
                },
                by,
            )
            .await?;
            let _ = st.db.set_quarantine_job(&item.id, &job).await;
        }
        None => {
            // Its own task, so a closed browser tab cannot stop a move half way.
            let r = match central_clamd(st).await {
                Some(c) => {
                    let roots = st.cfg.scan_roots.clone();
                    let guard = Guard::from_config(&st.cfg);
                    let dir = st.cfg.quarantine_dir.clone();
                    let (id, path) = (item.id.clone(), item.original_path.clone());
                    tokio::spawn(async move {
                        move_in(&c, &roots, &guard, dir.as_deref(), &id, &path).await
                    })
                    .await
                    .unwrap_or(Err(FAILED))
                }
                None => Err(FAILED),
            };
            let failed = r.as_ref().err().copied();
            record_move(st, &item, None, r, by).await;
            if let Some(c) = failed {
                return Err(message(c).to_owned());
            }
        }
    }
    Ok(item.id)
}

async fn host_name(st: &AppState, agent: Option<i64>) -> String {
    match agent {
        None => crate::canary::hostname(),
        Some(id) => st
            .db
            .agent(id)
            .await
            .ok()
            .flatten()
            .map_or_else(|| format!("agent {id}"), |a| a.name),
    }
}

/// The file is gone from its path, so what was reported about it is dealt with.
async fn close_detections(st: &AppState, item: &q::Item, by: &str) {
    if let Err(e) = st
        .db
        .resolve_quarantined(item.agent_id, &item.original_path, by)
        .await
    {
        tracing::warn!(event = "detection.triage_failed", path = %item.original_path, error = %e, "file quarantined, but its detections could not be marked resolved");
    }
}

async fn record_move(
    st: &AppState,
    item: &q::Item,
    agent: Option<i64>,
    r: Result<Held, &str>,
    by: &str,
) {
    let host = host_name(st, agent.or(item.agent_id)).await;
    match r {
        Ok(h) => {
            tracing::warn!(event = "quarantine.moved", host = %host, path = %item.original_path, sha256 = %h.sha256, size = h.size, "infected file moved into quarantine");
            let _ = st
                .db
                .set_quarantine_state(&item.id, q::HELD, None, Some((&h.sha256, h.size)), by)
                .await;
            close_detections(st, item, by).await;
        }
        Err(code) => {
            tracing::warn!(event = "quarantine.failed", host = %host, path = %item.original_path, code, "file not quarantined");
            let _ = st
                .db
                .set_quarantine_state(&item.id, q::FAILED, Some(code), None, by)
                .await;
        }
    }
}

/// Restore or delete a held file; called after a passkey confirmation.
pub async fn confirm(
    st: &Arc<AppState>,
    action: &str,
    id: &str,
    by: &str,
) -> Result<String, String> {
    let item = st
        .db
        .quarantine_item(id)
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .filter(|i| i.state == q::HELD)
        .ok_or_else(|| "That file is not in quarantine.".to_owned())?;
    let host = host_name(st, item.agent_id).await;
    let (op, state) = match action {
        RESTORE => (
            Op::Restore {
                id: item.id.clone(),
                path: item.original_path.clone(),
            },
            q::RESTORED,
        ),
        DELETE => (
            Op::Delete {
                id: item.id.clone(),
            },
            q::DELETED,
        ),
        _ => return Err("Unknown action.".into()),
    };
    match item.agent_id {
        Some(a) => {
            let job = queue(st, a, &op, by).await?;
            let _ = st.db.set_quarantine_job(&item.id, &job).await;
            tracing::warn!(event = "quarantine.confirmed", host = %host, path = %item.original_path, action, by, "quarantine change sent with a passkey");
            Ok(format!(
                "Sent to {host}; the list updates when it reports back."
            ))
        }
        None => {
            let dir = st.cfg.quarantine_dir.as_deref();
            let r = match &op {
                Op::Restore { id, path } => restore(&st.cfg.scan_roots, dir, id, path).await,
                Op::Delete { id } => delete(dir, id).await,
                Op::Move { .. } => Err(REJECTED),
            };
            r.map_err(|c| message(c).to_owned())?;
            let _ = st
                .db
                .set_quarantine_state(&item.id, state, None, None, by)
                .await;
            tracing::warn!(event = if state == q::RESTORED { "quarantine.restored" } else { "quarantine.deleted" }, host = %host, path = %item.original_path, by, "quarantine change made with a passkey");
            Ok(if state == q::RESTORED {
                format!("Restored {}.", item.original_path)
            } else {
                "Deleted the quarantined copy for good.".to_owned()
            })
        }
    }
}

/// An agent finished a QUARANTINE job: bring the entry up to date.
pub async fn agent_result(
    st: &AppState,
    agent: i64,
    target: &str,
    held: Option<Held>,
    failure: Option<&str>,
) {
    let Ok(op) = serde_json::from_str::<Op>(target) else {
        return;
    };
    let id = match &op {
        Op::Move { id, .. } | Op::Restore { id, .. } | Op::Delete { id } => id,
    };
    let Ok(Some(item)) = st.db.quarantine_item(id).await else {
        return;
    };
    if item.agent_id != Some(agent) {
        return;
    }
    let by = format!("agent:{agent}");
    match (op, failure) {
        (Op::Move { .. }, None) => {
            record_move(st, &item, Some(agent), Ok(held.unwrap_or_default()), &by).await
        }
        (Op::Move { .. }, Some(c)) => {
            record_move(st, &item, Some(agent), Err(clean_code(c)), &by).await
        }
        (Op::Restore { .. }, None) => {
            let _ = st
                .db
                .set_quarantine_state(&item.id, q::RESTORED, None, None, &by)
                .await;
        }
        (Op::Delete { .. }, None) => {
            let _ = st
                .db
                .set_quarantine_state(&item.id, q::DELETED, None, None, &by)
                .await;
        }
        // A failed restore or delete leaves the file held; the error shows on the job.
        (_, Some(c)) => {
            tracing::warn!(event = "quarantine.failed", agent, path = %item.original_path, code = clean_code(c), "quarantine change failed on the agent");
        }
    }
}

fn clean_code(c: &str) -> &'static str {
    [
        OFF,
        NOT_INFECTED,
        READ_ONLY,
        EXISTS,
        REJECTED,
        PROTECTED,
        TOO_BIG,
        NO_SPACE,
        crate::agent::policy::REFUSED,
        crate::agent::policy::RATE_LIMITED,
    ]
    .into_iter()
    .find(|k| *k == c)
    .unwrap_or(FAILED)
}

/// Entries left PENDING with nothing that will ever finish them: the agent job
/// was lost, expired or interrupted, or the server restarted mid-move. They
/// would otherwise block a new attempt for that file forever.
pub async fn settle(st: &AppState, at_startup: bool) {
    let Ok(list) = st.db.pending_quarantine().await else {
        return;
    };
    let now = crate::db::now_ms();
    for item in list {
        let outcome = match (item.agent_id, &item.job_id) {
            (Some(_), Some(job)) => match st.db.job(job).await {
                Ok(Some(j)) if j.status != crate::db::jobs::FINISHED => continue,
                Ok(_) => Err(FAILED),
                Err(_) => continue,
            },
            // The job was never queued (database error right after creating the entry).
            (Some(_), None) if now - item.updated_at > 10 * 60_000 => Err(FAILED),
            (Some(_), None) => continue,
            (None, _) if at_startup => local_leftover(st, &item).await,
            (None, _) => continue,
        };
        let by = "recovery";
        let host = host_name(st, item.agent_id).await;
        let done = match &outcome {
            Ok(h) => {
                st.db
                    .settle_pending_quarantine(
                        &item.id,
                        q::HELD,
                        None,
                        Some((&h.sha256, h.size)),
                        by,
                    )
                    .await
            }
            Err(code) => {
                st.db
                    .settle_pending_quarantine(&item.id, q::FAILED, Some(code), None, by)
                    .await
            }
        };
        if done.unwrap_or(false) {
            match outcome {
                Ok(_) => {
                    close_detections(st, &item, by).await;
                    tracing::warn!(event = "quarantine.recovered", host = %host, path = %item.original_path, "move finished before a restart; entry marked quarantined")
                }
                Err(_) => {
                    tracing::warn!(event = "quarantine.failed", host = %host, path = %item.original_path, code = FAILED, "quarantine never completed; entry released")
                }
            }
        }
    }
}

/// After a restart: a local move either finished (copy there, original gone)
/// or did not (a copy of what is still there is removed and the original stays). A copy
/// that differs from the file there now is the only one left, so it is kept. When the
/// original can't be read, both files stay and the move does not count as finished.
async fn local_leftover(st: &AppState, item: &q::Item) -> Result<Held, &'static str> {
    let (Some(dir), Some(dest)) = (st.cfg.quarantine_dir.as_deref(), stored(&item.id)) else {
        return Err(FAILED);
    };
    let qdir = open_qdir(dir).map_err(|_| FAILED)?;
    let Ok((mut f, _)) = open_held(&qdir, OsStr::new(&dest)) else {
        return Err(FAILED);
    };
    match starts_with_copy(Path::new(&item.original_path), &mut f).await {
        Ok(false) => {}
        Ok(true) => {
            let _ = unlink(&qdir, OsStr::new(&dest));
            return Err(FAILED);
        }
        Err(e) => {
            tracing::warn!(event = "quarantine.leftover_kept", path = %item.original_path, copy = %dest, error = %e, "cannot compare an interrupted move with the original; both files are kept");
            return Err(FAILED);
        }
    }
    hash_file(f).await.map_err(|_| FAILED)
}

/// Settle leftovers at start, then check agent entries every minute.
pub fn spawn_settler(st: Arc<AppState>) {
    tokio::spawn(async move {
        settle(&st, true).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.tick().await;
        loop {
            tick.tick().await;
            settle(&st, false).await;
        }
    });
}

/// With QUARANTINE_AUTO, quarantine each new detection from a finished job.
pub async fn auto(st: &AppState, job_id: &str) {
    if !st.live().quarantine_auto {
        return;
    }
    let list = st.db.detections_for_job(job_id).await.unwrap_or_default();
    if list.len() >= crate::db::quarantine::JOB_DETECTIONS {
        tracing::warn!(event = "quarantine.auto_capped", job = %job_id, limit = list.len(), "automatic quarantine stops at this many detections per job; quarantine the rest from the job's page");
    }
    for d in list {
        if let Err(e) = start(st, d.id, "auto").await {
            tracing::warn!(event = "quarantine.auto_skipped", path = %d.path, reason = %e, "automatic quarantine skipped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safefs::open_walk;

    #[test]
    fn ops_round_trip_and_ids_are_plain() {
        let op = Op::Move {
            id: "0190a1b2-c3d4".into(),
            path: "/data/x.exe".into(),
        };
        let s = serde_json::to_string(&op).expect("json");
        assert_eq!(serde_json::from_str::<Op>(&s).expect("op"), op);
        assert!(valid_id("0190a1b2-c3d4"));
        assert!(!valid_id("../../etc/passwd"));
        assert!(!valid_id(""));
        assert!(stored("a/b").is_none());
    }

    #[test]
    fn never_list_matches_whole_folders() {
        let never = vec![
            PathBuf::from("/mnt/storage/Media/photos"),
            PathBuf::from("relative"),
        ];
        for (p, want) in [
            ("/mnt/storage/Media/photos/2019/a.jpg", true),
            ("/mnt/storage/Media/photos", true),
            ("/mnt/storage/Media/x/../photos/a.jpg", true),
            ("/mnt/storage/Media/./photos/a.jpg", true),
            ("/mnt/storage/Media/photos2/a.jpg", false),
            ("/mnt/storage/Media/photos/../other/a.exe", false),
            ("/relative/a", false),
        ] {
            assert_eq!(listed(&never, p), want, "{p}");
            assert_eq!(protected(&never, Path::new(p)), want, "{p}");
        }
        assert!(!listed(&[], "/a"));
    }

    #[tokio::test]
    async fn protected_folders_are_never_moved_even_through_a_link() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-qn-{}", crate::db::new_id()));
        let root = base.join("root");
        let photos = root.join("photos");
        let qdir = base.join("q");
        std::fs::create_dir_all(&photos).expect("photos");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::write(photos.join("a.jpg"), b"X5O").expect("file");
        std::os::unix::fs::symlink(&photos, root.join("link")).expect("link");
        let roots = vec![root.clone()];
        let guard = Guard {
            never: vec![photos.clone()],
            max_file: u64::MAX,
            min_free: 0,
        };
        let infected = |_real: PathBuf| async { Ok(true) };
        for p in [photos.join("a.jpg"), root.join("link/a.jpg")] {
            let r = move_in_checked(
                infected,
                &roots,
                &guard,
                Some(&qdir),
                "abc",
                &p.display().to_string(),
            )
            .await;
            assert_eq!(r, Err(PROTECTED), "{}", p.display());
        }
        assert!(photos.join("a.jpg").exists());
        assert!(!qdir.join("abc.quarantined").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_quarantine_dir_is_created_private() {
        use std::os::unix::fs::PermissionsExt;
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-qd-{}", crate::db::new_id()));
        let dir = base.join("data/quarantine");
        assert!(prepare_dir(None).is_none());
        assert!(prepare_dir(Some(&dir)).is_none());
        let mode = std::fs::metadata(&dir).expect("made").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(prepare_dir(Some(&dir)).is_none(), "existing folder is fine");
        std::fs::write(base.join("file"), b"x").expect("file");
        assert!(prepare_dir(Some(&base.join("file/q"))).is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn failed_copy_leaves_no_partial_file() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-qp-{}", crate::db::new_id()));
        std::fs::create_dir_all(base.join("src")).expect("dir");
        // Reading a directory fails after the destination was created.
        let to = base.join("x.quarantined");
        let dir = open_dir(&base).expect("dir");
        let mut src = tokio::fs::File::open(base.join("src")).await.expect("src");
        assert!(
            copy_new(&mut src, &dir, OsStr::new("x.quarantined"), 0o400, u64::MAX)
                .await
                .is_err()
        );
        assert!(!to.exists(), "partial copy removed");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn large_files_and_full_disks_are_refused_before_any_copy() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-qs-{}", crate::db::new_id()));
        let root = base.join("root");
        let qdir = base.join("q");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::write(root.join("big.exe"), vec![b'X'; 4096]).expect("file");
        let roots = vec![root.clone()];
        let path = root.join("big.exe").display().to_string();
        let infected = |_real: PathBuf| async { Ok(true) };
        let small = Guard {
            max_file: 1024,
            ..Guard::default()
        };
        let r = move_in_checked(infected, &roots, &small, Some(&qdir), "a1", &path).await;
        assert_eq!(r, Err(TOO_BIG));
        let full = Guard {
            max_file: u64::MAX,
            min_free: u64::MAX / 2,
            ..Guard::default()
        };
        let r = move_in_checked(infected, &roots, &full, Some(&qdir), "a2", &path).await;
        assert_eq!(r, Err(NO_SPACE));
        assert!(root.join("big.exe").exists(), "left where it was");
        assert!(
            std::fs::read_dir(&qdir).expect("q").next().is_none(),
            "nothing copied"
        );
        // A file that grows past the limit during the copy is not kept half copied.
        let to = qdir.join("grown.quarantined");
        let q = open_dir(&qdir).expect("q");
        let mut src = tokio::fs::File::open(root.join("big.exe"))
            .await
            .expect("src");
        assert!(
            copy_new(&mut src, &q, OsStr::new("grown.quarantined"), 0o400, 1024)
                .await
                .is_err()
        );
        assert!(!to.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn restore_and_delete_stay_in_bounds() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-q-{}", crate::db::new_id()));
        let root = base.join("root");
        let qdir = base.join("q");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::write(qdir.join("abc.quarantined"), b"X5O").expect("held");
        let roots = vec![root.clone()];
        // Nothing outside the roots.
        assert_eq!(
            restore(&roots, Some(&qdir), "abc", "/etc/x").await,
            Err(REJECTED)
        );
        // Not over an existing file.
        std::fs::write(root.join("x.exe"), b"new").expect("new");
        let target = root.join("x.exe").display().to_string();
        assert_eq!(
            restore(&roots, Some(&qdir), "abc", &target).await,
            Err(EXISTS)
        );
        std::fs::remove_file(root.join("x.exe")).expect("rm");
        assert_eq!(restore(&roots, Some(&qdir), "abc", &target).await, Ok(()));
        assert_eq!(std::fs::read(root.join("x.exe")).expect("back"), b"X5O");
        assert!(!qdir.join("abc.quarantined").exists());
        assert_eq!(delete(Some(&qdir), "abc").await, Ok(()));
        assert_eq!(delete(None, "abc").await, Err(OFF));
        let _ = std::fs::remove_dir_all(&base);
    }

    fn scratch(tag: &str) -> PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-{tag}-{}", crate::db::new_id()));
        std::fs::create_dir_all(&base).expect("base");
        // The temp folder itself may sit behind a link (macOS-style /tmp); pin its real path.
        std::fs::canonicalize(&base).expect("real")
    }

    #[test]
    fn strict_opens_refuse_any_link_on_the_way() {
        let base = scratch("ql");
        std::fs::create_dir_all(base.join("real/sub")).expect("dirs");
        std::fs::write(base.join("real/sub/f"), b"x").expect("file");
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).expect("link");
        std::os::unix::fs::symlink(base.join("real/sub/f"), base.join("real/sub/flink"))
            .expect("file link");
        assert!(open_dir(&base.join("real/sub")).is_ok());
        let d = open_dir(&base.join("real/sub")).expect("dir");
        assert!(open_held(&d, OsStr::new("f")).is_ok());
        assert!(open_held(&d, OsStr::new("flink")).is_err(), "leaf link");
        assert!(
            open_held(&d, OsStr::new("..")).is_err(),
            "not a regular file"
        );
        // openat2 and the name-by-name walk agree.
        let dir_flags = OFlags::PATH | OFlags::DIRECTORY;
        for p in [base.join("link/sub"), base.join("link")] {
            assert!(open_dir(&p).is_err(), "{}", p.display());
            assert!(
                open_walk(
                    rustix::fs::CWD,
                    &p,
                    dir_flags | OFlags::NOFOLLOW,
                    Mode::empty()
                )
                .is_err(),
                "walk {}",
                p.display()
            );
        }
        assert!(
            open_walk(
                rustix::fs::CWD,
                &base.join("real/sub"),
                dir_flags,
                Mode::empty()
            )
            .is_ok()
        );
        assert!(
            open_walk(
                rustix::fs::CWD,
                &base.join("real/../real"),
                dir_flags,
                Mode::empty()
            )
            .is_err()
        );
        assert!(open_dir(Path::new("relative")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn a_move_copies_verifies_and_removes() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("qm");
        let (root, qdir) = (base.join("root"), base.join("q"));
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::write(root.join("x.exe"), b"X5O").expect("file");
        let guard = Guard {
            max_file: u64::MAX,
            ..Guard::default()
        };
        let path = root.join("x.exe").display().to_string();
        let infected = |_real: PathBuf| async { Ok(true) };
        let held = move_in_checked(
            infected,
            std::slice::from_ref(&root),
            &guard,
            Some(&qdir),
            "ab",
            &path,
        )
        .await
        .expect("moved");
        assert_eq!(held.size, 3);
        assert_eq!(held.sha256, format!("{:x}", Sha256::digest(b"X5O")));
        assert!(!root.join("x.exe").exists());
        let kept = qdir.join("ab.quarantined");
        assert_eq!(std::fs::read(&kept).expect("kept"), b"X5O");
        assert_eq!(
            std::fs::metadata(&kept).expect("m").permissions().mode() & 0o777,
            0o400
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn a_folder_swapped_for_a_link_mid_move_never_reaches_a_protected_file() {
        let base = scratch("qt");
        let (root, qdir, photos) = (base.join("root"), base.join("q"), base.join("photos"));
        std::fs::create_dir_all(root.join("sub")).expect("sub");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::create_dir_all(&photos).expect("photos");
        std::fs::write(root.join("sub/a.exe"), b"bad").expect("file");
        std::fs::write(photos.join("a.exe"), b"precious").expect("protected");
        let guard = Guard {
            never: vec![photos.clone()],
            max_file: u64::MAX,
            min_free: 0,
        };
        // While clamd looks, the folder is renamed away and a link to the protected one takes its name.
        let (r2, p2) = (root.clone(), photos.clone());
        let swap = move |_real: PathBuf| async move {
            std::fs::rename(r2.join("sub"), r2.join("sub.old")).expect("rename");
            std::os::unix::fs::symlink(&p2, r2.join("sub")).expect("link");
            Ok(true)
        };
        let path = root.join("sub/a.exe").display().to_string();
        let _ = move_in_checked(
            swap,
            std::slice::from_ref(&root),
            &guard,
            Some(&qdir),
            "cd",
            &path,
        )
        .await;
        assert_eq!(
            std::fs::read(photos.join("a.exe")).expect("still there"),
            b"precious"
        );
        if let Ok(kept) = std::fs::read(qdir.join("cd.quarantined")) {
            assert_eq!(kept, b"bad", "only the checked file can be held");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn a_file_swapped_mid_move_is_left_alone() {
        let base = scratch("qw");
        let (root, qdir) = (base.join("root"), base.join("q"));
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::write(root.join("a.exe"), b"bad").expect("file");
        let guard = Guard {
            max_file: u64::MAX,
            ..Guard::default()
        };
        let r2 = root.clone();
        let swap = move |_real: PathBuf| async move {
            std::fs::rename(r2.join("a.exe"), r2.join("a.old")).expect("rename");
            std::fs::write(r2.join("a.exe"), b"someone else's").expect("new");
            Ok(true)
        };
        let path = root.join("a.exe").display().to_string();
        let r = move_in_checked(
            swap,
            std::slice::from_ref(&root),
            &guard,
            Some(&qdir),
            "ef",
            &path,
        )
        .await;
        assert_eq!(r, Err(FAILED));
        assert_eq!(
            std::fs::read(root.join("a.exe")).expect("kept"),
            b"someone else's"
        );
        assert!(
            std::fs::read_dir(&qdir).expect("q").next().is_none(),
            "no copy left"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn restore_refuses_a_link_in_place_of_its_folder() {
        let base = scratch("qr");
        let (root, qdir, out) = (base.join("root"), base.join("q"), base.join("outside"));
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&qdir).expect("q");
        std::fs::create_dir_all(&out).expect("out");
        std::fs::write(qdir.join("abc.quarantined"), b"X5O").expect("held");
        std::os::unix::fs::symlink(&out, root.join("sub")).expect("link");
        let target = root.join("sub/x.exe").display().to_string();
        assert_eq!(
            restore(std::slice::from_ref(&root), Some(&qdir), "abc", &target).await,
            Err(REJECTED)
        );
        assert!(!out.join("x.exe").exists());
        assert!(qdir.join("abc.quarantined").exists(), "still held");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn a_quarantine_dir_behind_a_link_still_works() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-qk-{}", crate::db::new_id()));
        // Not canonicalized on purpose: the scratch path itself may hold links.
        let (root, real_q, qlink) = (base.join("root"), base.join("pool/q"), base.join("q"));
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&real_q).expect("q");
        std::os::unix::fs::symlink(&real_q, &qlink).expect("link");
        std::fs::write(root.join("x.exe"), b"X5O").expect("file");
        let guard = Guard {
            max_file: u64::MAX,
            ..Guard::default()
        };
        let path = base.join("./root/x.exe").display().to_string();
        let infected = |_real: PathBuf| async { Ok(true) };
        let roots = std::slice::from_ref(&root);
        let r = move_in_checked(infected, roots, &guard, Some(&qlink), "aa", &path).await;
        assert!(r.is_ok(), "{r:?}");
        assert!(real_q.join("aa.quarantined").exists());
        let target = root.join("x.exe").display().to_string();
        assert_eq!(restore(roots, Some(&qlink), "aa", &target).await, Ok(()));
        assert_eq!(std::fs::read(root.join("x.exe")).expect("back"), b"X5O");
        std::fs::write(real_q.join("bb.quarantined"), b"y").expect("held");
        assert_eq!(delete(Some(&qlink), "bb").await, Ok(()));
        assert!(!real_q.join("bb.quarantined").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_agents_reason_is_kept() {
        for c in [PROTECTED, TOO_BIG, NO_SPACE, READ_ONLY] {
            assert_eq!(clean_code(c), c);
        }
        assert_eq!(clean_code("made up"), FAILED);
    }
}
