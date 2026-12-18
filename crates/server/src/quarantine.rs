//! Quarantine: move an infected file out of a scan root into a locked folder, and
//! put it back or delete it later. Off until QUARANTINE_DIR is set. A file moves only
//! when clamd still finds it infected at that moment, only from inside SCAN_ROOTS,
//! and only after a full, verified copy; restoring or deleting needs a passkey.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

fn stored(dir: &Path, id: &str) -> Option<PathBuf> {
    valid_id(id).then(|| dir.join(format!("{id}.quarantined")))
}

/// Copy `from` to a new file `to` with `mode`, returning its sha256 and size; at most `max` bytes.
/// A copy that fails part way is removed, so no partial file is left behind.
async fn copy_new(from: &Path, to: &Path, mode: u32, max: u64) -> std::io::Result<Held> {
    let mut src = tokio::fs::File::open(from).await?;
    let dst = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(to)
        .await?;
    let r = copy_into(&mut src, dst, max).await;
    if r.is_err() {
        let _ = tokio::fs::remove_file(to).await;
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

/// sha256 and size of a file already in quarantine.
async fn hash_file(path: &Path) -> std::io::Result<Held> {
    let mut f = tokio::fs::File::open(path).await?;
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
    let dest = stored(dir, id).ok_or(REJECTED)?;
    let real = crate::scan::resolve_path(roots, path)
        .await
        .map_err(|_| REJECTED)?;
    // Checked again on the resolved path: a link inside a scan root may lead into a protected folder.
    if protected(never, &real) {
        return Err(PROTECTED);
    }
    let meta = tokio::fs::symlink_metadata(&real)
        .await
        .map_err(|_| REJECTED)?;
    if !meta.is_file() {
        return Err(REJECTED);
    }
    // Size and space first, so neither clamd nor the copy spends time on a file that cannot move.
    if meta.len() > guard.max_file {
        return Err(TOO_BIG);
    }
    if free_bytes(dir).is_none_or(|f| f < meta.len().saturating_add(guard.min_free)) {
        return Err(NO_SPACE);
    }
    tokio::fs::File::open(&real).await.map_err(|_| REJECTED)?;
    match still_infected(real.clone()).await {
        Ok(true) => {}
        Ok(false) => return Err(NOT_INFECTED),
        Err(()) => return Err(FAILED),
    }
    // Refuse early when the file cannot be removed, before copying a large file for nothing.
    let parent = real.parent().ok_or(REJECTED)?;
    if tokio::fs::metadata(parent)
        .await
        .map(|m| m.permissions().readonly())
        .unwrap_or(true)
    {
        return Err(READ_ONLY);
    }
    let held = copy_new(&real, &dest, 0o400, guard.max_file).await.map_err(|e| {
        tracing::warn!(event = "quarantine.copy_failed", error = %e, "copy into quarantine failed");
        FAILED
    })?;
    if let Err(e) = tokio::fs::remove_file(&real).await {
        let _ = tokio::fs::remove_file(&dest).await;
        return Err(match e.raw_os_error() {
            Some(30) | Some(13) | Some(1) => READ_ONLY,
            _ => FAILED,
        });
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
    let from = stored(dir, id).ok_or(REJECTED)?;
    let p = Path::new(path);
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else {
        return Err(REJECTED);
    };
    let parent = crate::scan::resolve_os_path(roots, parent)
        .await
        .map_err(|_| REJECTED)?;
    let to = parent.join(name);
    if tokio::fs::symlink_metadata(&to).await.is_ok() {
        return Err(EXISTS);
    }
    copy_new(&from, &to, 0o640, u64::MAX)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => EXISTS,
            _ if matches!(e.raw_os_error(), Some(30) | Some(13) | Some(1)) => READ_ONLY,
            _ => FAILED,
        })?;
    let _ = tokio::fs::remove_file(&from).await;
    Ok(())
}

/// Delete a held copy for good. Already gone counts as done.
pub async fn delete(dir: Option<&Path>, id: &str) -> Result<(), &'static str> {
    let dir = dir.filter(|d| d.is_dir()).ok_or(OFF)?;
    let f = stored(dir, id).ok_or(REJECTED)?;
    match tokio::fs::remove_file(&f).await {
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
/// or did not (any copy is removed and the original stays).
async fn local_leftover(st: &AppState, item: &q::Item) -> Result<Held, &'static str> {
    let Some(dest) = st
        .cfg
        .quarantine_dir
        .as_deref()
        .and_then(|d| stored(d, &item.id))
    else {
        return Err(FAILED);
    };
    if tokio::fs::symlink_metadata(&dest).await.is_err() {
        return Err(FAILED);
    }
    if tokio::fs::symlink_metadata(&item.original_path)
        .await
        .is_ok()
    {
        let _ = tokio::fs::remove_file(&dest).await;
        return Err(FAILED);
    }
    hash_file(&dest).await.map_err(|_| FAILED)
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
    if !st.cfg.quarantine_auto {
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
        assert!(stored(Path::new("/q"), "a/b").is_none());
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
        assert!(
            copy_new(&base.join("src"), &to, 0o400, u64::MAX)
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
        assert!(
            copy_new(&root.join("big.exe"), &to, 0o400, 1024)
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
}
