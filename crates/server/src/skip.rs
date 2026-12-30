//! Skipping unchanged files in scheduled scans.
//!
//! For a schedule that asks for it, Palisade walks the folder itself and has
//! clamd scan only files that are new, changed or not yet known clean. What
//! was found clean is remembered in one file per schedule and folder, on the
//! machine that scans.
//!
//! The server numbers each full scan (a "cycle") and sends the number with
//! every run. The memory holds one cycle: another number, or other scan
//! settings, empties it. So a new cycle scans everything, a full scan that was
//! cut off carries on where it stopped, and no two clocks are compared.
//!
//! Only a file clamd answered `OK` for, and that did not change around the
//! scan, is remembered. Whatever goes wrong here means scanning more.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use clamd::{Answer, Client, Detection, FileError, ScanReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, mpsc};

use crate::agent::relay_fs;
use crate::outage::{ClamdHealth, Failed};

/// A new full scan starts once the last one began this long ago: every fourth
/// weekly run, with half a day for runs that start a little early.
pub const FULL_EVERY_MS: i64 = 27 * 86_400_000 + 43_200_000;
/// A full scan still unfinished after this long gets a health warning: with
/// weekly runs that is 35 days since the last one began.
pub const FULL_LATE_MS: i64 = 7 * 86_400_000;

const MAGIC: &[u8; 8] = b"PSKIP\0\0\x01";
/// Magic, fingerprint, cycle, count.
const HEAD: usize = 8 + 32 + 8 + 8;
/// Half a SHA-256 of the path, then of the file's state.
const ENTRY: usize = 32;
/// 3.2 GB of paths would not be a home server; past this the rest is scanned each run.
const MAX_ENTRIES: usize = 20_000_000;
/// Memories no run has touched for this long belong to deleted schedules.
const FORGET_AFTER: Duration = Duration::from_secs(100 * 86_400);
/// How often a long run writes down what it has so far.
const SAVE_EVERY: Duration = Duration::from_secs(600);
/// A file changed this shortly before its scan may change again within one clock tick.
const SETTLE_NS: i128 = 2_000_000_000;
/// clamd missing this many files that are here, and seeing none, does not share the mount.
const HIDDEN_AFTER: u64 = 20;
/// A run ends at this many files clamd did not answer for in time.
const MAX_TIMEOUTS: u64 = 3;
/// clamd threads in use at once, whatever clamd says it has.
const MAX_LANES: usize = 8;

type Entry = [u8; ENTRY];

/// What the server asks of one run; `None` in a job means "scan everything, remember nothing".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub schedule: String,
    /// The number of the full scan this run belongs to.
    pub cycle: i64,
    /// The extra signature sets that are on, as one hash.
    #[serde(default)]
    pub sets: String,
}

/// Where and how this machine scans.
pub struct Local<'a> {
    pub clamd: &'a Client,
    pub health: &'a ClamdHealth,
    pub endpoint_id: i64,
    pub max_wait: Duration,
    /// Folder for the memories; `None` scans everything.
    pub dir: Option<PathBuf>,
    pub conf: Option<Arc<crate::clamdconf::ConfFile>>,
}

/// What a run did.
#[derive(Debug, Default)]
pub struct Done {
    pub report: ScanReport,
    /// `None` when there is nowhere to remember files, or clamd's version can't be told.
    pub skipped: Option<u64>,
    /// File systems whose files are scanned every time.
    pub always: Vec<String>,
    /// clamd reports files over its size limits; `None` when its clamd.conf can't be seen.
    pub limits: Option<bool>,
    /// Why the run stopped early (a `scan::*` code); `report` still holds what it found.
    pub stopped: Option<&'static str>,
}

fn half(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.finalize()[..16]);
    out
}

/// SHA-256 as hex.
pub fn hash(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in Sha256::digest(s.as_bytes()) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Everything that makes an earlier "clean" worthless when it changes. `None`
/// when the engine can't be told: then nothing is skipped or remembered.
fn fingerprint(
    plan: &Plan,
    target: &Path,
    clamd: &Client,
    version: &str,
    conf: Option<&str>,
) -> Option<[u8; 32]> {
    // "ClamAV 1.5.5/27800/Mon ...": the daily part changes every day and is left out on purpose.
    let engine = version.split('/').next().map(str::trim)?;
    if !engine.starts_with("ClamAV ") {
        return None;
    }
    let mut h = Sha256::new();
    for part in [
        plan.schedule.as_str(),
        &plan.sets,
        &target.to_string_lossy(),
        &clamd.endpoint().to_string(),
        engine,
        if conf.is_some() { "conf" } else { "no conf" },
        conf.unwrap_or_default(),
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    Some(h.finalize().into())
}

/// The files a cycle has found clean so far.
#[derive(Debug, Default, PartialEq, Eq)]
struct Memory {
    /// Sorted.
    entries: Vec<Entry>,
}

impl Memory {
    fn knows(&self, e: &Entry) -> bool {
        self.entries.binary_search(e).is_ok()
    }

    /// Read `file`; anything odd, or another cycle or settings, is an empty memory.
    fn load(file: &Path, print: &[u8; 32], cycle: i64) -> Self {
        let Ok(b) = std::fs::read(file) else {
            return Self::default();
        };
        Self::parse(&b, print, cycle).unwrap_or_default()
    }

    fn parse(b: &[u8], print: &[u8; 32], cycle: i64) -> Option<Self> {
        let (body, sum) = b.split_at_checked(b.len().checked_sub(32)?)?;
        let head = body.get(..HEAD)?;
        if &head[..8] != MAGIC || &head[8..40] != print || head[40..48] != cycle.to_le_bytes() {
            return None;
        }
        let n = usize::try_from(u64::from_le_bytes(head[48..56].try_into().ok()?)).ok()?;
        let rest = &body[HEAD..];
        if n > MAX_ENTRIES || rest.len() != n * ENTRY || Sha256::digest(body)[..] != *sum {
            return None;
        }
        let entries: Vec<Entry> = rest.as_chunks::<ENTRY>().0.to_vec();
        entries.is_sorted().then_some(Self { entries })
    }

    /// Written to a new file and renamed, so a crash leaves the old one or the new one.
    fn save(&self, file: &Path, print: &[u8; 32], cycle: i64) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = file.with_extension("new");
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut w = std::io::BufWriter::new(f);
        let mut h = Sha256::new();
        let mut put = |b: &[u8]| {
            h.update(b);
            w.write_all(b)
        };
        put(MAGIC)?;
        put(print)?;
        put(&cycle.to_le_bytes())?;
        put(&(self.entries.len() as u64).to_le_bytes())?;
        for e in &self.entries {
            put(e)?;
        }
        let sum = h.finalize();
        w.write_all(&sum)?;
        w.into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .sync_all()?;
        std::fs::rename(&tmp, file)
    }
}

/// What makes a file "the same file": inode, size, and both change times to the
/// nanosecond. ctime can't be set back without root or a wrong clock.
fn state(m: &std::fs::Metadata) -> [u8; 16] {
    use std::os::unix::fs::MetadataExt;
    half(&[
        &m.ino().to_le_bytes(),
        &m.size().to_le_bytes(),
        &m.mtime().to_le_bytes(),
        &m.mtime_nsec().to_le_bytes(),
        &m.ctime().to_le_bytes(),
        &m.ctime_nsec().to_le_bytes(),
    ])
}

fn entry(path: &Path, m: &std::fs::Metadata) -> Entry {
    use std::os::unix::ffi::OsStrExt;
    let mut e = [0u8; ENTRY];
    e[..16].copy_from_slice(&half(&[path.as_os_str().as_bytes()]));
    e[16..].copy_from_slice(&state(m));
    e
}

/// The file's last change is far enough in the past to be told from the next one.
fn settled(m: &std::fs::Metadata, now: SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt;
    let changed = i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    changed + SETTLE_NS < i128::try_from(now).unwrap_or(0)
}

/// How far a file system's change times can be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fs {
    Sound,
    /// Scanned every time; the name is for people.
    Always(&'static str),
    /// `/proc` and the like: never files to scan.
    Pseudo,
}

fn fs_kind(magic: u64) -> Fs {
    match magic {
        // ext2/3/4, XFS, Btrfs, ZFS, F2FS
        0xef53 | 0x5846_5342 | 0x9123_683e | 0x2fc1_2fc1 | 0xf2f5_2010 => Fs::Sound,
        m if crate::agent::relay_fs::PSEUDO_FS.contains(&m) => Fs::Pseudo,
        0x6969 => Fs::Always("NFS"),
        0xff53_4d42 | 0xfe53_4d42 | 0x517b => Fs::Always("SMB"),
        0x6573_5546 => Fs::Always("FUSE"),
        0x2011_bab0 | 0x4d44 => Fs::Always("FAT/exFAT"),
        0x7366_746e | 0x5346_544e => Fs::Always("NTFS"),
        0x794c_7630 => Fs::Always("overlay"),
        0x0102_1994 => Fs::Always("tmpfs"),
        _ => Fs::Always("another file system"),
    }
}

fn fs_of(dir: &Path) -> Fs {
    rustix::fs::statfs(dir)
        .ok()
        .and_then(|s| u64::try_from(s.f_type).ok())
        .map_or(Fs::Always("another file system"), |t| {
            fs_kind(t & 0xffff_ffff)
        })
}

/// A file to scan, with its state when the walk saw it (`None`: don't remember it).
struct Todo {
    path: PathBuf,
    remember: Option<Entry>,
    /// A folder Palisade may not look into but clamd perhaps may: clamd scans all of it.
    whole: bool,
}

/// What the walk and the scans add up.
#[derive(Default)]
struct Tally {
    skipped: AtomicU64,
    ok: AtomicU64,
    /// Detections, counted as they come.
    seen: AtomicU64,
    found: Mutex<Vec<Detection>>,
    errors: Mutex<(Vec<FileError>, u64)>,
    /// Files that are here but that clamd says don't exist.
    missing: AtomicU64,
    /// Files clamd gave no answer for within the scan timeout.
    timeouts: AtomicU64,
    always: Mutex<BTreeSet<&'static str>>,
    /// Known clean in this run: skipped files and clean scans.
    clean: Mutex<Vec<Entry>>,
}

impl Tally {
    fn error(&self, path: &Path, message: String) {
        if let Ok(mut g) = self.errors.lock() {
            if g.0.len() < clamd::MAX_REPORT_LINES {
                g.0.push(FileError {
                    path: path.display().to_string(),
                    message,
                });
            } else {
                g.1 += 1;
            }
        }
    }

    /// clamd has not opened a single file so far.
    fn nothing_seen(&self) -> bool {
        self.ok.load(Ordering::Relaxed) == 0
            && self.skipped.load(Ordering::Relaxed) == 0
            && self.seen.load(Ordering::Relaxed) == 0
    }

    fn remember(&self, e: Entry) {
        if let Ok(mut g) = self.clean.lock()
            && g.len() < MAX_ENTRIES
        {
            g.push(e);
        }
    }

    fn report(&self) -> ScanReport {
        let detections = self
            .found
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let (mut errors, more) = self
            .errors
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        if more > 0 {
            errors.push(FileError {
                path: String::new(),
                message: format!("{more} more file(s) could not be scanned."),
            });
        }
        ScanReport {
            detections,
            errors,
            ok: self.ok.load(Ordering::Relaxed),
        }
    }
}

/// List every regular file under `root` without following links. Known files are
/// counted, the others sent on. Ends early when nobody listens any more.
fn walk(
    root: &Path,
    old: &Memory,
    may_skip: bool,
    conf: Option<&crate::clamdconf::ConfFile>,
    kind: &dyn Fn(&Path) -> Fs,
    t: &Tally,
    tx: &mpsc::Sender<Todo>,
) {
    use std::os::unix::fs::MetadataExt;
    let excluded = |p: &Path| conf.is_some_and(|c| c.excluded(&p.to_string_lossy()));
    let one_fs = conf.is_some_and(crate::clamdconf::ConfFile::one_file_system);
    let file = |path: PathBuf, m: &std::fs::Metadata, fs: &Fs| -> bool {
        let e = (may_skip && *fs == Fs::Sound).then(|| entry(&path, m));
        if let Some(e) = e
            && old.knows(&e)
        {
            t.skipped.fetch_add(1, Ordering::Relaxed);
            t.remember(e);
            return true;
        }
        tx.blocking_send(Todo {
            path,
            remember: e,
            whole: false,
        })
        .is_ok()
    };
    let note = |fs: &Fs| {
        if let (Fs::Always(n), Ok(mut g)) = (fs, t.always.lock()) {
            g.insert(n);
        }
    };
    // clamd often runs with more rights than Palisade. What it finds there is counted, and
    // nothing is remembered.
    let whole = |path: PathBuf| -> bool {
        tx.blocking_send(Todo {
            path,
            remember: None,
            whole: true,
        })
        .is_ok()
    };
    let denied = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    let top = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if denied(&e) => {
            whole(root.to_owned());
            return;
        }
        Err(e) => return t.error(root, e.to_string()),
    };
    let top_fs = kind(root);
    if !top.is_dir() {
        note(&top_fs);
        file(root.to_owned(), &top, &top_fs);
        return;
    }
    let mut todo = vec![(root.to_owned(), top.dev(), top_fs)];
    while let Some((dir, dev, fs)) = todo.pop() {
        if fs == Fs::Pseudo || excluded(&dir) {
            continue;
        }
        note(&fs);
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if denied(&e) => {
                if !whole(dir) {
                    return;
                }
                continue;
            }
            Err(e) => {
                t.error(&dir, e.to_string());
                continue;
            }
        };
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    t.error(&dir, e.to_string());
                    break;
                }
            };
            let path = e.path();
            // Not followed: a link's target is scanned where it really is.
            let m = match e.metadata() {
                Ok(m) => m,
                // Deleted since it was listed.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                // The folder can be listed but not entered, so this goes for all of it.
                Err(e) if denied(&e) => {
                    if !whole(dir) {
                        return;
                    }
                    break;
                }
                Err(e) => {
                    t.error(&path, e.to_string());
                    continue;
                }
            };
            if !(m.is_dir() || m.is_file()) || (one_fs && m.dev() != top.dev()) {
                continue;
            }
            // A single file can be mounted from elsewhere too; Docker does that.
            let fs = if m.dev() == dev {
                fs.clone()
            } else {
                kind(&path)
            };
            if m.is_dir() {
                todo.push((path, m.dev(), fs));
            } else if !excluded(&path) {
                note(&fs);
                if !file(path, &m, &fs) {
                    return;
                }
            }
        }
    }
}

/// The shared slots of one clamd, and how many there are.
type Lanes = (Arc<Semaphore>, usize);

/// Half of clamd's threads, shared by all runs on one clamd, so uploads, watched
/// folders and apps are still answered during a long scan.
async fn lanes(clamd: &Client) -> Lanes {
    static LANES: LazyLock<Mutex<HashMap<String, Lanes>>> = LazyLock::new(Mutex::default);
    let key = clamd.endpoint().to_string();
    if let Some(l) = LANES.lock().ok().and_then(|g| g.get(&key).cloned()) {
        return l;
    }
    let max = clamd.stats().await.ok().and_then(|s| max_threads(&s));
    let n = (max.unwrap_or(2) / 2).clamp(1, MAX_LANES);
    let l = (Arc::new(Semaphore::new(n)), n);
    match LANES.lock() {
        // Kept only once clamd has said how many threads it has.
        Ok(mut g) if max.is_some() => g.entry(key).or_insert(l).clone(),
        _ => l,
    }
}

/// `THREADS: live 1  idle 0 max 10 idle-timeout 30`
fn max_threads(stats: &str) -> Option<usize> {
    let line = stats.lines().find(|l| l.starts_with("THREADS:"))?;
    let mut words = line.split_whitespace();
    words.find(|w| *w == "max")?;
    words.next()?.parse().ok()
}

/// Writes down what a run knows; also when the run is cancelled and its future dropped.
struct Keeper {
    file: PathBuf,
    print: [u8; 32],
    cycle: i64,
    old: Arc<Memory>,
    tally: Arc<Tally>,
    finished: bool,
}

impl Keeper {
    fn job(&self, whole: bool) -> impl FnOnce() + Send + 'static {
        let (file, print, cycle) = (self.file.clone(), self.print, self.cycle);
        let (old, tally) = (self.old.clone(), self.tally.clone());
        move || {
            let mut entries = tally.clean.lock().map(|g| g.clone()).unwrap_or_default();
            if !whole {
                // The walk has not been everywhere: files it did not reach stay known.
                entries.extend_from_slice(&old.entries);
            }
            entries.sort_unstable();
            entries.dedup();
            entries.truncate(MAX_ENTRIES);
            if let Err(e) = (Memory { entries }).save(&file, &print, cycle) {
                tracing::warn!(event = "skip.not_saved", file = %file.display(), error = %e, "could not remember the files found clean; the next run scans them again");
            }
        }
    }

    async fn save(&self, whole: bool) {
        let _ = tokio::task::spawn_blocking(self.job(whole)).await;
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        if !self.finished {
            std::thread::spawn(self.job(false));
        }
    }
}

fn memory_file(dir: &Path, plan: &Plan, target: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let name = half(&[plan.schedule.as_bytes(), target.as_os_str().as_bytes()]);
    let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{hex}.clean"))
}

/// Make the folder and drop memories of schedules that are long gone.
fn prepare(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for e in std::fs::read_dir(dir)?.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|d| d > FORGET_AFTER));
        let ours = e
            .path()
            .extension()
            .is_some_and(|x| x == "clean" || x == "new");
        if old && ours {
            let _ = std::fs::remove_file(e.path());
        }
    }
    Ok(())
}

impl Done {
    /// The names for `Outcome::always_scanned`.
    pub fn always_text(&self) -> Option<String> {
        (!self.always.is_empty()).then(|| self.always.join(", "))
    }
}

/// Scan `target`, leaving out the files this cycle already found clean.
/// `Err` is the reason code when clamd could not be reached at all.
pub async fn scan(l: &Local<'_>, plan: &Plan, target: &Path) -> Result<Done, &'static str> {
    scan_with(l, plan, target, fs_of).await
}

async fn scan_with(
    l: &Local<'_>,
    plan: &Plan,
    target: &Path,
    kind: fn(&Path) -> Fs,
) -> Result<Done, &'static str> {
    let version =
        crate::outage::with_retry(l.health, l.endpoint_id, l.max_wait, || l.clamd.version())
            .await
            .map_err(|f| f.code())?;
    let conf = l.conf.as_ref().map(|c| c.text.as_str());
    // The walk follows no links. Where clamd was told to, it goes through everything itself.
    if l.conf.as_ref().is_some_and(|c| c.follows_links()) {
        let report = crate::outage::with_retry(l.health, l.endpoint_id, l.max_wait, || {
            l.clamd.multiscan(target)
        })
        .await
        .map_err(|f| f.code())?;
        return Ok(Done {
            report,
            limits: l.conf.as_ref().map(|c| c.alerts_limits()),
            ..Done::default()
        });
    }
    let print = fingerprint(plan, target, l.clamd, &version, conf);
    let dir = l.dir.clone().filter(|d| match prepare(d) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(event = "skip.no_memory", dir = %d.display(), error = %e, "nowhere to remember clean files; every run scans everything");
            false
        }
    });
    let place = dir
        .zip(print)
        .map(|(d, p)| (memory_file(&d, plan, target), p));
    let old = Arc::new(match place.clone() {
        Some((f, p)) => {
            let cycle = plan.cycle;
            tokio::task::spawn_blocking(move || Memory::load(&f, &p, cycle))
                .await
                .unwrap_or_default()
        }
        None => Memory::default(),
    });
    let tally = Arc::new(Tally::default());
    let mut keeper = place.map(|(file, print)| Keeper {
        file,
        print,
        cycle: plan.cycle,
        old: old.clone(),
        tally: tally.clone(),
        finished: false,
    });

    let (tx, rx) = mpsc::channel::<Todo>(1024);
    let rx = tokio::sync::Mutex::new(rx);
    let walker = {
        let (root, t, old, conf) = (target.to_owned(), tally.clone(), old, l.conf.clone());
        let may_skip = keeper.is_some();
        tokio::task::spawn_blocking(move || {
            walk(&root, &old, may_skip, conf.as_deref(), &kind, &t, &tx);
        })
    };
    let (lane, n) = lanes(l.clamd).await;
    let mut saved = Instant::now();
    let mut work: Vec<_> = (0..n)
        .map(|_| Box::pin(worker(l, &rx, &lane, &tally)))
        .collect();
    let result = loop {
        tokio::select! {
            r = all(&mut work) => break r,
            () = tokio::time::sleep(Duration::from_secs(30)) => {
                if saved.elapsed() >= SAVE_EVERY && let Some(k) = &keeper {
                    k.save(false).await;
                    saved = Instant::now();
                }
            }
        }
    };
    // Workers that did not end may still hold the receiver.
    drop(work);
    // Lets a walk that still has files to hand over end.
    rx.lock().await.close();
    let walked = walker.await.is_ok();
    if !walked {
        tally.error(target, "the folder could not be listed to the end".into());
    }
    let report = tally.report();
    let stopped = result.err().or_else(|| {
        let missing = tally.missing.load(Ordering::Relaxed);
        (missing > 0 && missing == report.errors.len() as u64 && tally.nothing_seen())
            .then_some(crate::scan::CLAMD_PATH_HIDDEN)
    });
    if let Some(k) = &mut keeper {
        k.save(walked && stopped.is_none()).await;
        k.finished = true;
    }
    Ok(Done {
        skipped: keeper
            .is_some()
            .then(|| tally.skipped.load(Ordering::Relaxed)),
        always: tally
            .always
            .lock()
            .map(|g| g.iter().map(|s| (*s).to_owned()).collect())
            .unwrap_or_default(),
        limits: l.conf.as_ref().map(|c| c.alerts_limits()),
        report,
        stopped,
    })
}

/// Drive every worker; ends when all are done or one fails.
async fn all<F>(work: &mut Vec<std::pin::Pin<Box<F>>>) -> Result<(), &'static str>
where
    F: Future<Output = Result<(), &'static str>>,
{
    std::future::poll_fn(|cx| {
        let mut i = 0;
        while i < work.len() {
            match work[i].as_mut().poll(cx) {
                std::task::Poll::Ready(Ok(())) => drop(work.swap_remove(i)),
                std::task::Poll::Ready(e) => return std::task::Poll::Ready(e),
                std::task::Poll::Pending => i += 1,
            }
        }
        if work.is_empty() {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

/// One kept-open connection taking files until there are none. `Err` ends the run:
/// clamd stayed away, or it did not answer within the scan timeout.
async fn worker(
    l: &Local<'_>,
    rx: &tokio::sync::Mutex<mpsc::Receiver<Todo>>,
    lane: &Semaphore,
    t: &Tally,
) -> Result<(), &'static str> {
    let session = tokio::sync::Mutex::new(l.clamd.session());
    loop {
        let Some(f) = rx.lock().await.recv().await else {
            return Ok(());
        };
        let Ok(_slot) = lane.acquire().await else {
            return Ok(());
        };
        let begun = SystemTime::now();
        let r = crate::outage::with_retry(l.health, l.endpoint_id, l.max_wait, || async {
            if f.whole {
                // One clamd thread, like every other file here.
                return l.clamd.contscan(&f.path).await.map(Answer::Report);
            }
            match session.lock().await.scan(&f.path).await {
                // A name clamd's path commands can't carry: send the bytes.
                Err(clamd::Error::InvalidPath) => stream(l.clamd, &f.path).await,
                r => r,
            }
        })
        .await;
        match r {
            Ok(Answer::Clean) => {
                t.ok.fetch_add(1, Ordering::Relaxed);
                if let Some(e) = f.remember
                    && let Ok(m) = tokio::fs::symlink_metadata(&f.path).await
                    && m.is_file()
                    && entry(&f.path, &m) == e
                    && settled(&m, begun)
                {
                    t.remember(e);
                }
            }
            Ok(Answer::NotScanned) => {}
            Ok(Answer::Report(r)) => {
                t.ok.fetch_add(r.ok, Ordering::Relaxed);
                t.seen
                    .fetch_add(r.detections.len() as u64, Ordering::Relaxed);
                if let Ok(mut g) = t.found.lock() {
                    g.extend(r.detections);
                }
                for e in r.errors {
                    // Deleted between the walk and the scan.
                    if tokio::fs::symlink_metadata(&f.path)
                        .await
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                    {
                        continue;
                    }
                    if e.message.contains("No such file") {
                        let n = t.missing.fetch_add(1, Ordering::Relaxed) + 1;
                        if n >= HIDDEN_AFTER && t.nothing_seen() {
                            return Err(crate::scan::CLAMD_PATH_HIDDEN);
                        }
                    }
                    if f.whole {
                        t.error(Path::new(&e.path), e.message);
                    } else {
                        t.error(&f.path, e.message);
                    }
                }
            }
            // One bad file must not keep the rest from being scanned, but a clamd that hangs
            // would hold the run that long for each of them.
            Err(Failed::Final(e @ clamd::Error::Timeout(_))) => {
                t.error(&f.path, e.to_string());
                if t.timeouts.fetch_add(1, Ordering::Relaxed) + 1 >= MAX_TIMEOUTS {
                    return Err(Failed::Final(e).code());
                }
            }
            Err(Failed::GaveUp(code)) => return Err(code),
            Err(Failed::Crashed) => {
                t.error(
                    &f.path,
                    "clamd dropped the connection twice while scanning this file".into(),
                );
            }
            Err(Failed::Final(clamd::Error::Input(e)))
                if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(Failed::Final(e)) => t.error(&f.path, e.to_string()),
        }
    }
}

async fn stream(clamd: &Client, path: &Path) -> Result<Answer, clamd::Error> {
    // Never a pipe, a device or through a link, whatever the walk saw there before.
    let f = relay_fs::open_file(&relay_fs::Source::Path(path.to_owned()))
        .await
        .map_err(clamd::Error::Input)?;
    let f = tokio::fs::File::from_std(f.file);
    let mut r = clamd.instream(tokio::io::BufReader::new(f)).await?;
    if r.is_clean() {
        return Ok(Answer::Clean);
    }
    let name = path.display().to_string();
    for d in &mut r.detections {
        d.path.clone_from(&name);
    }
    Ok(Answer::Report(r))
}
