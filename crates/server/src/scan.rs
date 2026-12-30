//! Scan execution: path policy, the job runner and result handling.
//!
//! Every detection, limit hit and per-file error is logged with a stable
//! `event` field (N1), because logs are the operator's alert path.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

use crate::app::AppState;
use crate::db::endpoints::Endpoint;
use crate::db::jobs::{self, Job, JobFileError, Outcome};

pub const KIND_UPLOAD: &str = "UPLOAD";
pub const KIND_PATH: &str = "PATH";
pub const KIND_WATCH: &str = "WATCH";

/// Error codes shared with `/api/v1` (`JobError.code`).
pub const POLICY_REJECTED: &str = "POLICY_REJECTED";
pub const CONFIGURATION_UNAVAILABLE: &str = "CONFIGURATION_UNAVAILABLE";
pub const LIMIT_EXCEEDED: &str = "LIMIT_EXCEEDED";
pub const SCAN_FAILED: &str = "SCAN_FAILED";

/// The path matches an ExcludePath rule in the mounted clamd.conf.
pub const PATH_EXCLUDED: &str = "That path is excluded by ExcludePath in clamd.conf.";

/// One generic answer for "outside the roots" and anything that does not
/// resolve inside them, so nothing outside the roots can be probed (S9).
pub const PATH_REJECTED: &str = "That path is not allowed or does not exist.";

/// A missing path whose nearest existing folder is inside the roots. Only
/// then is "does not exist" said apart from [`PATH_REJECTED`].
pub const PATH_MISSING_TEXT: &str = "That path does not exist inside the allowed folders.";

// Reason codes for a scan clamd could not do (B3), stored in `error_code`
// with the fixed text from `reason_text` in `error_message`. The API maps
// them to its documented codes with `api_code` and adds them as `reason`.

/// clamd refused the connection (not running, or still starting).
pub const CLAMD_REFUSED: &str = "CLAMD_REFUSED";
/// The clamd host could not be reached (name lookup, route).
pub const CLAMD_UNREACHABLE: &str = "CLAMD_UNREACHABLE";
/// clamd did not answer in time.
pub const CLAMD_TIMEOUT: &str = "CLAMD_TIMEOUT";
/// clamd closed the connection before replying.
pub const CLAMD_DISCONNECTED: &str = "CLAMD_DISCONNECTED";
/// clamd is still loading its signatures.
pub const CLAMD_LOADING: &str = "CLAMD_LOADING";
/// A queued scan waited `CLAMD_RETRY_MAX_MINUTES` for clamd and gave up.
pub const CLAMD_GAVE_UP: &str = "CLAMD_GAVE_UP";
/// clamd says the path does not exist while Palisade can see it: not the same mount.
pub const CLAMD_PATH_HIDDEN: &str = "CLAMD_PATH_HIDDEN";
/// clamd may not read the path.
pub const CLAMD_DENIED: &str = "CLAMD_DENIED";
/// clamd sent something that is not a scan reply.
pub const CLAMD_BAD_REPLY: &str = "CLAMD_BAD_REPLY";
/// The path is gone (inside the roots).
pub const PATH_MISSING: &str = "PATH_MISSING";
/// A restart stopped the scan.
pub const INTERRUPTED: &str = "INTERRUPTED";
/// clamd dropped the connection twice while scanning this job: something in it likely crashes clamd.
pub const CLAMD_CRASHED: &str = "CLAMD_CRASHED";
/// Relay mode: an admin has not allowed this agent to relay files.
pub const RELAY_NOT_ALLOWED: &str = "RELAY_NOT_ALLOWED";
/// Relay mode: the link is not HTTPS, so file contents would travel unencrypted.
pub const RELAY_PLAINTEXT: &str = "RELAY_PLAINTEXT";
/// Relay mode: the file is larger than the server's RELAY_MAX_FILE_MB; not scanned.
pub const RELAY_TOO_LARGE: &str = "RELAY_TOO_LARGE";
/// Relay mode: the server does not take relayed files (too old).
pub const RELAY_UNSUPPORTED: &str = "RELAY_UNSUPPORTED";
/// Relay mode: the server stayed busy with other relayed files for too long.
pub const RELAY_BUSY: &str = "RELAY_BUSY";

/// The fixed English text for a reason code; empty for codes without one.
/// Templates translate by code (`_reason.html`).
pub fn reason_text(code: &str) -> &'static str {
    match code {
        CLAMD_REFUSED => "clamd refused the connection: it is not running, or is still starting.",
        CLAMD_UNREACHABLE => {
            "clamd could not be reached: check the endpoint address and the network."
        }
        CLAMD_TIMEOUT => "clamd did not answer in time.",
        CLAMD_DISCONNECTED => {
            "clamd closed the connection before it replied; it may have restarted."
        }
        CLAMD_LOADING => {
            "clamd is not answering yet: it is still starting or loading its signatures."
        }
        CLAMD_GAVE_UP => {
            "Gave up: clamd stayed unreachable for longer than CLAMD_RETRY_MAX_MINUTES."
        }
        CLAMD_PATH_HIDDEN => {
            "clamd can't see this path. clamd opens files itself, so mount the same folder into the clamd container at the same path."
        }
        CLAMD_DENIED => "clamd is not allowed to read this path. Give clamd's user read access.",
        CLAMD_BAD_REPLY => "clamd sent a reply Palisade does not understand.",
        CLAMD_CRASHED => {
            "clamd stopped while scanning this; a file here may crash it. It was not tried again."
        }
        PATH_MISSING => PATH_MISSING_TEXT,
        INTERRUPTED => "Interrupted by a restart.",
        RELAY_NOT_ALLOWED => {
            "This host has no clamd of its own and relay is off for it: allow relay for this agent in Hosts > Agents, or run clamd on the host."
        }
        RELAY_PLAINTEXT => {
            "Relay needs HTTPS between the agent and this server: file contents would travel unencrypted."
        }
        RELAY_TOO_LARGE => {
            "The file is larger than the server's RELAY_MAX_FILE_MB, so it was not scanned."
        }
        RELAY_UNSUPPORTED => "This server does not take relayed files: update the server.",
        RELAY_BUSY => "The server stayed busy relaying other files for too long.",
        _ => "",
    }
}

/// The documented `/api/v1` code for a stored code; new reasons fall back
/// to the code an older client already handles.
pub fn api_code(code: &str) -> &str {
    match code {
        CLAMD_REFUSED | CLAMD_UNREACHABLE | CLAMD_TIMEOUT | CLAMD_DISCONNECTED | CLAMD_LOADING
        | CLAMD_GAVE_UP | CLAMD_PATH_HIDDEN | CLAMD_DENIED | CLAMD_BAD_REPLY | CLAMD_CRASHED
        | INTERRUPTED => SCAN_FAILED,
        PATH_MISSING | RELAY_NOT_ALLOWED | RELAY_PLAINTEXT => POLICY_REJECTED,
        RELAY_TOO_LARGE => LIMIT_EXCEEDED,
        RELAY_UNSUPPORTED => CONFIGURATION_UNAVAILABLE,
        RELAY_BUSY => SCAN_FAILED,
        other => other,
    }
}

/// True for the codes of a clamd that could not be reached (a requeued job carries one).
pub fn is_unreachable(code: &str) -> bool {
    matches!(
        code,
        CLAMD_REFUSED | CLAMD_UNREACHABLE | CLAMD_TIMEOUT | CLAMD_DISCONNECTED | CLAMD_LOADING
    )
}

/// The reason code for any clamd error, without the endpoint's history.
pub fn reason_of(e: &clamd::Error) -> &'static str {
    use clamd::Fault;
    match e.fault() {
        Fault::Refused => CLAMD_REFUSED,
        Fault::Unreachable => CLAMD_UNREACHABLE,
        Fault::Timeout => CLAMD_TIMEOUT,
        Fault::Disconnected => CLAMD_DISCONNECTED,
        Fault::Loading => CLAMD_LOADING,
        Fault::Final => match e {
            clamd::Error::StreamTooLarge(_) => LIMIT_EXCEEDED,
            clamd::Error::Clamd(_) | clamd::Error::Protocol(_) | clamd::Error::ResponseTooLarge => {
                CLAMD_BAD_REPLY
            }
            clamd::Error::Input(io) | clamd::Error::Io(io)
                if io.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                CLAMD_DENIED
            }
            clamd::Error::InvalidEndpoint => CONFIGURATION_UNAVAILABLE,
            clamd::Error::Timeout(_) => CLAMD_TIMEOUT,
            _ => SCAN_FAILED,
        },
    }
}

/// A whole-job failure for a clamd error, with its reason code and fixed text.
pub fn clamd_failure(code: &'static str, max_stream_mb: u64) -> Outcome {
    match code {
        LIMIT_EXCEEDED => failure(
            LIMIT_EXCEEDED,
            &format!("The file is larger than the {max_stream_mb} MiB stream limit."),
        ),
        CONFIGURATION_UNAVAILABLE => failure(code, "Endpoint address is invalid."),
        SCAN_FAILED => failure(SCAN_FAILED, "clamd did not complete the scan."),
        c => failure(c, reason_text(c)),
    }
}

/// Resolve `input` to a real path inside one of `roots`, following symlinks.
/// Called when a job is submitted and again right before it runs (S5).
///
/// Fails with [`PATH_MISSING_TEXT`] only when the path is missing and its
/// nearest existing folder resolves inside a root, so the answer says nothing
/// about places outside the roots (S9); every other failure is [`PATH_REJECTED`].
pub async fn resolve_path(roots: &[PathBuf], input: &str) -> Result<PathBuf, &'static str> {
    if input.is_empty()
        || input.len() > 4096
        || input.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r'))
    {
        return Err(PATH_REJECTED);
    }
    resolve_os_path(roots, Path::new(input)).await
}

/// `resolve_path` for a path that may not be UTF-8.
pub async fn resolve_os_path(roots: &[PathBuf], input: &Path) -> Result<PathBuf, &'static str> {
    if !input.is_absolute() {
        return Err(PATH_REJECTED);
    }
    let real = match tokio::fs::canonicalize(input).await {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(if missing_inside(roots, input).await {
                PATH_MISSING_TEXT
            } else {
                PATH_REJECTED
            });
        }
        Err(_) => return Err(PATH_REJECTED),
    };
    if inside(roots, &real).await {
        return Ok(real);
    }
    Err(PATH_REJECTED)
}

async fn inside(roots: &[PathBuf], real: &Path) -> bool {
    for root in roots {
        if let Ok(r) = tokio::fs::canonicalize(root).await
            && real.starts_with(&r)
        {
            return true;
        }
    }
    false
}

/// True if `input` (absolute, missing) has no `.`/`..` parts, no existing part
/// below a root is a symlink, and its nearest existing ancestor, symlinks
/// resolved, is inside a root. A symlink on the way (a dangling one, or one
/// whose target is gone) gets the generic answer, so whether something exists
/// outside the roots never shows (S9).
async fn missing_inside(roots: &[PathBuf], input: &Path) -> bool {
    use std::path::Component;
    if input
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    // Walk down from / with lstat: a root may itself be a link (as configured), nothing below it.
    let mut prefix = PathBuf::new();
    for c in input.components() {
        prefix.push(c);
        if roots.iter().any(|r| r.starts_with(&prefix)) {
            continue;
        }
        match tokio::fs::symlink_metadata(&prefix).await {
            Ok(m) if m.file_type().is_symlink() => return false,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return false,
        }
    }
    let mut at = input.parent();
    while let Some(dir) = at {
        match tokio::fs::canonicalize(dir).await {
            Ok(real) => return real.is_dir() && inside(roots, &real).await,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => at = dir.parent(),
            Err(_) => return false,
        }
    }
    false
}

/// Turn a clamd report into a stored outcome.
///
/// `Heuristics.Limits.Exceeded.*` hits mean "not fully scanned", not malware,
/// so they are kept as per-file errors with their own code.
pub fn outcome(report: clamd::ScanReport) -> Outcome {
    let mut detections: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut errors: Vec<JobFileError> = report
        .errors
        .into_iter()
        .map(|e| JobFileError {
            path: e.path,
            message: e.message,
        })
        .collect();
    let mut limit_hits = 0usize;
    let mut hashes = BTreeMap::new();
    for d in report.detections {
        if d.is_limit_exceeded() {
            limit_hits += 1;
            errors.push(JobFileError {
                path: d.path,
                message: format!("{} (not fully scanned)", d.signature),
            });
        } else {
            if let Some(h) = d.sha256.filter(|h| crate::signature::is_sha256(h)) {
                hashes.insert(d.path.clone(), h);
            }
            detections.entry(d.path).or_default().push(d.signature);
        }
    }
    let files = report.ok as usize + detections.len() + errors.len();
    let (verdict, code, msg) = if !detections.is_empty() {
        (jobs::VIRUS_FOUND, None, None)
    } else if errors.is_empty() {
        (jobs::OK, None, None)
    } else if limit_hits == errors.len() {
        (
            jobs::ERROR,
            Some(LIMIT_EXCEEDED),
            Some(format!("{limit_hits} file(s) exceeded clamd scan limits.")),
        )
    } else {
        (
            jobs::ERROR,
            Some(SCAN_FAILED),
            Some(format!("{} file(s) could not be scanned.", errors.len())),
        )
    };
    Outcome {
        verdict,
        files_scanned: i64::try_from(files).unwrap_or(i64::MAX),
        detections,
        errors,
        error_code: code,
        error_message: msg,
        hashes,
        ..Outcome::default()
    }
}

/// [`outcome`] for a path scan. When clamd could not open the scanned path
/// itself because it does not exist there (Palisade just saw it, so the two
/// do not share the mount), or every failure is a permission problem, the
/// job says so instead of "could not be scanned".
pub fn path_outcome(report: clamd::ScanReport, base: &str) -> Outcome {
    let missing = |m: &str| m.contains("No such file") || m.contains("does not exist");
    let denied = |m: &str| m.contains("Permission denied") || m.contains("Access denied");
    let only_root = report.detections.is_empty()
        && report.ok == 0
        && report.errors.len() == 1
        && report.errors[0].path.trim_end_matches('/') == base.trim_end_matches('/');
    let hidden =
        only_root && !denied(&report.errors[0].message) && missing(&report.errors[0].message);
    let all_denied = !report.errors.is_empty() && report.errors.iter().all(|e| denied(&e.message));
    let mut o = outcome(report);
    if o.verdict == jobs::ERROR && o.error_code == Some(SCAN_FAILED) {
        let code = if hidden {
            Some(CLAMD_PATH_HIDDEN)
        } else if all_denied {
            Some(CLAMD_DENIED)
        } else {
            None
        };
        if let Some(c) = code {
            o.error_code = Some(c);
            o.error_message = Some(reason_text(c).to_owned());
        }
    }
    o
}

/// The outcome of a scan that left out unchanged files.
pub fn skip_outcome(done: crate::skip::Done, base: &str) -> Outcome {
    let (skipped, always, stopped) = (done.skipped, done.always_text(), done.stopped);
    let limits = done.limits;
    let mut o = path_outcome(done.report, base);
    o.files_skipped = skipped.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
    o.always_scanned = always;
    o.limits_alert = limits;
    if let Some(code) = stopped {
        cut_short(&mut o, code, reason_text(code).to_owned());
    }
    o
}

/// A scan that ended early: what it found counts, the reason names the job, and it is
/// never clean.
pub fn cut_short(o: &mut Outcome, code: &'static str, message: String) {
    o.incomplete = true;
    if o.verdict != jobs::VIRUS_FOUND {
        o.verdict = jobs::ERROR;
        o.error_code = Some(code);
        o.error_message = Some(message);
    }
}

/// A whole-job failure (clamd down, policy, limits) with a fixed public message.
pub fn failure(code: &'static str, message: &str) -> Outcome {
    Outcome {
        verdict: jobs::ERROR,
        error_code: Some(code),
        error_message: Some(message.to_owned()),
        ..Outcome::default()
    }
}

/// What happened to a result handed to [`finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    Saved,
    /// Someone else finished the job first; this result was ignored.
    AlreadyFinished,
    /// The database refused every attempt; the result is only in the log.
    Failed,
    /// clamd could not be reached; the job is queued again and waits.
    Requeued,
}

/// Waits between attempts to store a result while the database is down.
#[cfg(not(test))]
const STORE_RETRIES_MS: [u64; 4] = [500, 1_500, 4_000, 10_000];
#[cfg(test)]
const STORE_RETRIES_MS: [u64; 4] = [1, 1, 1, 1];

/// Store an outcome, retrying for about 15 s if the database is briefly down.
async fn store(st: &AppState, job: &Job, status: &str, o: &Outcome) -> Stored {
    let mut waits = STORE_RETRIES_MS.iter();
    loop {
        match st.db.finish_job_if(&job.id, status, o).await {
            Ok(true) => return Stored::Saved,
            Ok(false) => return Stored::AlreadyFinished,
            Err(e) => match waits.next() {
                Some(ms) => {
                    tracing::warn!(job_id = %job.id, error = %e, retry_in_ms = ms, "could not store scan result; retrying");
                    tokio::time::sleep(Duration::from_millis(*ms)).await;
                }
                None => {
                    tracing::error!(event = "scan.store_failed", job_id = %job.id, error = %e, "could not store scan result");
                    return Stored::Failed;
                }
            },
        }
    }
}

/// Store the outcome of a RUNNING job, then log every result line, record
/// metrics and call the webhook. A job someone else already finished is left
/// alone. `ep` names where it ran (endpoint or agent) for logs.
pub async fn finish(st: &AppState, job: &Job, ep: &str, o: Outcome) -> Stored {
    finish_from(st, job, jobs::RUNNING, ep, o).await
}

/// [`finish`] for a job still in `status` (QUEUED when a waiting job gives up).
pub async fn finish_from(st: &AppState, job: &Job, status: &str, ep: &str, o: Outcome) -> Stored {
    let stored = store(st, job, status, &o).await;
    if stored != Stored::Failed {
        st.runner.health.forget(&job.id);
    }
    if stored == Stored::AlreadyFinished {
        tracing::warn!(job_id = %job.id, "job already finished; result ignored");
        return stored;
    }
    // Still log below: logs are the alert path even when the database is down.
    for (path, sigs) in &o.detections {
        for sig in sigs {
            tracing::warn!(event = "scan.detected", job_id = %job.id, kind = %job.kind, endpoint = ep, path = %path, signature = %sig, "malware detected");
        }
    }
    for e in &o.errors {
        if e.message.starts_with("Heuristics.Limits.Exceeded") {
            tracing::warn!(event = "scan.limit_exceeded", job_id = %job.id, kind = %job.kind, endpoint = ep, path = %e.path, reason = %e.message, "file not fully scanned");
        } else {
            tracing::warn!(event = "scan.error", job_id = %job.id, kind = %job.kind, endpoint = ep, path = %e.path, reason = %e.message, "file could not be scanned");
        }
    }
    match o.error_code {
        Some(code) if o.detections.is_empty() && o.errors.is_empty() => {
            tracing::error!(event = "scan.failed", job_id = %job.id, kind = %job.kind, endpoint = ep, scan_target = %job.target, code, reason = o.error_message.as_deref().unwrap_or(""), "scan failed");
        }
        _ => {
            tracing::info!(event = "scan.finished", job_id = %job.id, kind = %job.kind, endpoint = ep, scan_target = %job.target, verdict = o.verdict, files = o.files_scanned, skipped = o.files_skipped, detections = o.detections.len(), errors = o.errors.len(), "scan finished");
        }
    }
    let secs = job
        .started_at
        .map(|s| (crate::db::now_ms() - s) as f64 / 1000.0);
    // App scans are counted as they happen, clean ones too (appscan), so not again here.
    if job.kind != crate::appscan::KIND {
        st.metrics.record(job, &o, secs);
    }
    crate::health::notify_job(st, job, ep, event("scan.finished", job, ep, &o)).await;
    if stored == Stored::Saved && !o.detections.is_empty() {
        crate::cases::malware(st, job, ep, o.happened_at).await;
    }
    if stored == Stored::Saved {
        crate::schedule::job_done(st, job).await;
    }
    // An app's file never touched this server's disk: nothing to quarantine.
    if stored == Stored::Saved
        && !o.detections.is_empty()
        && job.kind != crate::quarantine::KIND
        && job.kind != crate::appscan::KIND
    {
        crate::quarantine::auto(st, &job.id).await;
    }
    stored
}

/// Finishes an upload job if its request is dropped (client disconnect)
/// before the scan ends, so it never stays RUNNING until a restart.
pub struct UploadGuard {
    st: Arc<AppState>,
    job: Option<Job>,
    ep: String,
}

impl UploadGuard {
    pub fn new(st: &Arc<AppState>, job: &Job, ep: &str) -> Self {
        Self {
            st: st.clone(),
            job: Some(job.clone()),
            ep: ep.to_owned(),
        }
    }

    /// Store the real outcome; the guard then has nothing left to do.
    pub async fn finish(mut self, o: Outcome) -> Stored {
        let Some(job) = self.job.clone() else {
            return Stored::AlreadyFinished;
        };
        // Disarm only once stored: if this is dropped midway, Drop still finishes the job.
        let r = finish(&self.st, &job, &self.ep, o).await;
        self.job = None;
        r
    }
}

impl Drop for UploadGuard {
    fn drop(&mut self) {
        let Some(job) = self.job.take() else {
            return;
        };
        let st = self.st.clone();
        let ep = std::mem::take(&mut self.ep);
        // Only possible inside the runtime that ran the request.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                tracing::warn!(job_id = %job.id, "upload request ended before the scan finished");
                let o = failure(SCAN_FAILED, "The upload was interrupted.");
                finish(&st, &job, &ep, o).await;
            });
        }
    }
}

/// The webhook view of a finished job.
pub fn event(name: &'static str, job: &Job, endpoint: &str, o: &Outcome) -> crate::webhook::Event {
    let mut found: Vec<String> = o.detections.values().flatten().cloned().collect();
    found.sort();
    found.dedup();
    crate::webhook::Event {
        event: name,
        job_id: job.id.clone(),
        kind: job.kind.clone(),
        target: job.target.clone(),
        endpoint: endpoint.to_owned(),
        submitted_by: job.submitted_by.clone(),
        verdict: o.verdict.to_owned(),
        found_viruses: found,
        detections: o.detections.clone(),
        files_scanned: o.files_scanned,
        file_errors: o.errors.len(),
        // The documented code; the message names the exact reason.
        error_code: o.error_code.map(|c| api_code(c).to_owned()),
        error: o.error_message.clone(),
        finished_at: crate::timefmt::rfc3339(crate::db::now_ms()),
    }
}

/// The job's endpoint if set and enabled, else the default.
pub async fn pick_endpoint(st: &AppState, id: Option<i64>) -> Option<Endpoint> {
    if let Some(id) = id {
        return st
            .db
            .endpoint(id)
            .await
            .ok()
            .flatten()
            .filter(|e| e.enabled);
    }
    st.db.default_endpoint().await.ok().flatten()
}

/// Runs queued path jobs, at most `SCAN_CONCURRENCY` at once.
pub struct Runner {
    /// clamd endpoints that are down, and when to try them again (A1).
    pub health: crate::outage::ClamdHealth,
    wake: Notify,
    /// Path scans running now, and a wake-up for when one ends or the limit rises.
    running: Arc<AtomicUsize>,
    freed: Arc<Notify>,
    /// Stops a running local job when it is cancelled.
    stops: std::sync::Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<()>>>,
}

impl Runner {
    fn new() -> Self {
        Self {
            health: crate::outage::ClamdHealth::default(),
            wake: Notify::new(),
            running: Arc::default(),
            freed: Arc::default(),
            stops: std::sync::Mutex::default(),
        }
    }

    /// Stop a running local job; true if one was running.
    pub fn stop(&self, id: &str) -> bool {
        match self.stops.lock().ok().and_then(|mut g| g.remove(id)) {
            Some(tx) => tx.send(()).is_ok(),
            None => false,
        }
    }

    /// Tell the dispatcher a job was queued.
    pub fn poke(&self) {
        self.wake.notify_one();
    }

    /// The scan limit may have changed: look again whether a job may start.
    pub fn recheck(&self) {
        self.freed.notify_one();
    }

    /// Path scans running now. Above the limit for a while after it is lowered,
    /// because running scans finish.
    pub fn busy(&self) -> usize {
        self.running.load(Ordering::Acquire)
    }

    /// Wait until fewer than `limit()` scans run, then take a slot. `limit` is read
    /// again on every wake-up. Only the dispatcher takes slots, one at a time.
    async fn slot(&self, limit: impl Fn() -> usize) -> Slot {
        while self.busy() >= limit().max(1) {
            self.freed.notified().await;
        }
        self.running.fetch_add(1, Ordering::AcqRel);
        Slot {
            running: self.running.clone(),
            freed: self.freed.clone(),
        }
    }
}

impl Default for Runner {
    fn default() -> Self {
        Self::new()
    }
}

/// A running path scan; dropping it lets the next one start.
struct Slot {
    running: Arc<AtomicUsize>,
    freed: Arc<Notify>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.running.fetch_sub(1, Ordering::AcqRel);
        self.freed.notify_one();
    }
}

/// Start the dispatcher and the clamd prober. Path scans left RUNNING by a
/// restart are queued again once; a scan interrupted twice, and any other
/// kind, is marked interrupted.
pub async fn start(st: Arc<AppState>) {
    match st.db.interrupt_running_jobs().await {
        Ok((requeued, failed)) if requeued + failed > 0 => {
            tracing::warn!(
                event = "scan.interrupted",
                requeued,
                failed,
                "jobs interrupted by restart: path scans queued again, the rest failed"
            )
        }
        Ok(_) => {}
        Err(e) => tracing::error!(error = %e, "could not reset running jobs"),
    }
    crate::quarantine::spawn_settler(st.clone());
    spawn_prober(st.clone());
    tokio::spawn(async move {
        loop {
            dispatch(&st).await;
            tokio::select! {
                () = st.runner.wake.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    });
}

/// The endpoint a queued job will run on: its own, or the default.
fn job_endpoint_id(endpoint_id: Option<i64>, default_id: Option<i64>) -> Option<i64> {
    endpoint_id.or(default_id)
}

async fn dispatch(st: &Arc<AppState>) {
    let paused = st.runner.health.paused();
    let default_id = match st.db.default_endpoint().await {
        Ok(e) => e.map(|e| e.id),
        Err(e) => {
            tracing::warn!(error = %e, "could not look up the default endpoint");
            return;
        }
    };
    // Jobs for a paused endpoint stay queued; the rest are not held up behind them.
    let list = match st.db.queued_jobs_except(50, default_id, &paused).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "could not list queued jobs");
            return;
        }
    };
    for (id, endpoint_id) in list {
        let slot = st.runner.slot(|| st.live().scan_concurrency).await;
        // It may have gone down while this waited for a slot.
        if job_endpoint_id(endpoint_id, default_id).is_some_and(|e| st.runner.health.is_down(e)) {
            continue;
        }
        match st.db.claim_job(&id).await {
            Ok(true) => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                if let Ok(mut g) = st.runner.stops.lock() {
                    g.insert(id.clone(), tx);
                }
                let st = st.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = run(st.clone(), id.clone(), slot) => {}
                        Ok(()) = rx => tracing::info!(job_id = %id, "cancelled scan stopped"),
                    }
                    if let Ok(mut g) = st.runner.stops.lock() {
                        g.remove(&id);
                    }
                });
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e, job_id = %id, "claim failed"),
        }
    }
}

async fn run(st: Arc<AppState>, id: String, _slot: Slot) {
    let job = match st.db.job(&id).await {
        Ok(Some(j)) => j,
        _ => return,
    };
    match job.kind.as_str() {
        KIND_PATH | KIND_WATCH => {
            run_path(&st, &job).await;
        }
        other => {
            let o = failure(SCAN_FAILED, "This job type cannot be run.");
            tracing::error!(job_id = %id, kind = other, "unknown job kind");
            finish(&st, &job, "-", o).await;
        }
    }
}

async fn run_path(st: &AppState, job: &Job) -> Stored {
    let Some(ep) = pick_endpoint(st, job.endpoint_id).await else {
        return finish(
            st,
            job,
            "-",
            failure(CONFIGURATION_UNAVAILABLE, "No enabled clamd endpoint."),
        )
        .await;
    };
    // A watched file whose name is not UTF-8: its exact bytes are in the key.
    let raw = if job.kind == KIND_WATCH {
        crate::watch::raw_path(&job.target)
    } else {
        None
    };
    // Re-check at use time: the tree may have changed since submission.
    let resolved = match &raw {
        Some(p) => resolve_os_path(&st.cfg.scan_roots, p).await,
        None => resolve_path(&st.cfg.scan_roots, &job.target).await,
    };
    let path = match resolved {
        Ok(p) => p,
        Err(m) => return finish(st, job, &ep.name, failure(POLICY_REJECTED, m)).await,
    };
    let Ok(addr) = ep.parsed() else {
        return finish(
            st,
            job,
            &ep.name,
            failure(CONFIGURATION_UNAVAILABLE, "Endpoint address is invalid."),
        )
        .await;
    };
    if job.skip_cycle.is_some()
        && let Some(plan) = crate::schedule::skip_plan(st, job).await
    {
        let clamd = st.clamd(addr);
        let local = crate::skip::Local {
            clamd: &clamd,
            health: &st.runner.health,
            endpoint_id: ep.id,
            max_wait: st.live().clamd_retry_max(),
            dir: Some(st.cfg.data_dir.join("scan-memory")),
            conf: st
                .clamd_conf
                .load(st.cfg.clamd_conf_file.as_deref())
                .ok()
                .flatten(),
        };
        let o = match crate::skip::scan(&local, &plan, &path).await {
            Ok(done) => skip_outcome(done, &path.to_string_lossy()),
            Err(code) => failure(code, reason_text(code)),
        };
        return finish(st, job, &ep.name, o).await;
    }
    // Watched files: remember size and mtime as seen before the scan.
    let seen = if job.kind == KIND_WATCH {
        tokio::fs::metadata(&path)
            .await
            .ok()
            .map(|m| crate::watch::stamp(&m))
    } else {
        None
    };
    let attempt = st.runner.health.attempt(&job.id);
    let result = if raw.is_some() {
        // clamd's reply names files as text; stream the file so the name never matters.
        stream_file(st, addr, &path, &job.target).await
    } else {
        st.clamd(addr).multiscan(&path).await
    };
    let o = match result {
        Ok(report) => {
            st.runner.health.answered(ep.id);
            match path.to_str() {
                Some(base) if raw.is_none() => path_outcome(report, base),
                _ => outcome(report),
            }
        }
        Err(clamd::Error::StreamTooLarge(_)) => failure(
            LIMIT_EXCEEDED,
            "The file is larger than CLAMD_MAX_STREAM_MB.",
        ),
        Err(e) if e.is_transient() => {
            let reason = st.runner.health.failed(ep.id, &e);
            tracing::warn!(job_id = %job.id, endpoint = %ep.name, error = %e, reason, attempt, "clamd unreachable for a path scan");
            if e.fault() == clamd::Fault::Disconnected
                && st.runner.health.disconnected(&job.id) >= crate::outage::MAX_DISCONNECTS
            {
                // Each try may take clamd down again: stop and say so.
                tracing::warn!(event = "scan.clamd_crashed", job_id = %job.id, endpoint = %ep.name, scan_target = %job.target, "clamd dropped the connection again while scanning this; not trying it again");
                failure(CLAMD_CRASHED, reason_text(CLAMD_CRASHED))
            } else {
                match wait_or_give_up(st, job, ep.id, reason, attempt) {
                    None => return requeue(st, job, &ep.name, reason, attempt).await,
                    Some(o) => o,
                }
            }
        }
        Err(e) => {
            if matches!(e, clamd::Error::Clamd(_) | clamd::Error::Protocol(_)) {
                st.runner.health.answered(ep.id);
            }
            tracing::warn!(job_id = %job.id, endpoint = %ep.name, error = %e, "clamd path scan failed");
            clamd_failure(reason_of(&e), st.live().clamd_max_stream_mb)
        }
    };
    if let Some((mtime, size)) = seen {
        crate::watch::record(st, &job.target, mtime, size, &o).await;
    }
    finish(st, job, &ep.name, o).await
}

/// `None` while `job` may keep waiting for its endpoint; otherwise the final
/// outcome: right away when retries are off, else after `CLAMD_RETRY_MAX_MINUTES`
/// of waiting or [`crate::outage::MAX_ATTEMPTS`] tries.
fn wait_or_give_up(
    st: &AppState,
    job: &Job,
    endpoint_id: i64,
    reason: &'static str,
    attempt: u32,
) -> Option<Outcome> {
    let max = st.live().clamd_retry_max();
    if max.is_zero() {
        return Some(failure(reason, reason_text(reason)));
    }
    let since = st
        .runner
        .health
        .outage(endpoint_id)
        .map_or(crate::db::now_ms(), |o| o.since_ms);
    let waited = crate::db::now_ms() - since.max(job.submitted_at);
    let max_ms = i64::try_from(max.as_millis()).unwrap_or(i64::MAX);
    if waited >= max_ms || attempt >= crate::outage::MAX_ATTEMPTS {
        return Some(gave_up(reason));
    }
    None
}

/// The final outcome of a job that waited too long; the message keeps the last reason.
pub fn gave_up(last: &'static str) -> Outcome {
    failure(CLAMD_GAVE_UP, reason_text(last))
}

/// How many times the requeue is retried while the database is down.
const REQUEUE_TRIES: usize = 4;

/// Put a RUNNING job back in the queue with its reason. Nothing is recorded
/// for a watched file, so it is not marked as handled.
async fn requeue(st: &AppState, job: &Job, ep: &str, reason: &'static str, attempt: u32) -> Stored {
    for (i, ms) in STORE_RETRIES_MS.iter().enumerate().take(REQUEUE_TRIES) {
        match st
            .db
            .requeue_job(&job.id, reason, reason_text(reason))
            .await
        {
            Ok(true) => {
                tracing::warn!(event = "scan.requeued", job_id = %job.id, kind = %job.kind, endpoint = ep, scan_target = %job.target, reason, attempt, "clamd unreachable; scan queued again and waits for it");
                return Stored::Requeued;
            }
            // Cancelled meanwhile: nothing to do.
            Ok(false) => return Stored::AlreadyFinished,
            Err(e) if i + 1 < REQUEUE_TRIES => {
                tracing::warn!(job_id = %job.id, error = %e, retry_in_ms = ms, "could not requeue scan; retrying");
                tokio::time::sleep(Duration::from_millis(*ms)).await;
            }
            Err(e) => {
                // Still RUNNING: the next start queues it again.
                tracing::error!(event = "scan.store_failed", job_id = %job.id, error = %e, "could not requeue scan");
            }
        }
    }
    Stored::Failed
}

/// PING paused endpoints when their backoff is due, resume the queue when one
/// answers, and fail jobs that waited longer than `CLAMD_RETRY_MAX_MINUTES`.
fn spawn_prober(st: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            let wait = st
                .runner
                .health
                .next_due()
                .unwrap_or(Duration::from_secs(30))
                .min(Duration::from_secs(30));
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = st.runner.health.wake.notified() => {}
            }
            for id in st.runner.health.due() {
                probe(&st, id).await;
            }
            give_up_waiting(&st).await;
        }
    });
}

/// One probe of a paused endpoint.
async fn probe(st: &AppState, id: i64) {
    let ep = match st.db.endpoint(id).await {
        Ok(Some(ep)) if ep.enabled => ep,
        Ok(_) => {
            // Removed or disabled: its jobs fail with a clear reason when they run.
            st.runner.health.answered(id);
            st.runner.poke();
            return;
        }
        Err(e) => {
            tracing::debug!(error = %e, "could not look up a paused endpoint");
            let reason = st
                .runner
                .health
                .outage(id)
                .map_or(CLAMD_REFUSED, |o| o.reason);
            st.runner.health.failed_with(id, reason);
            return;
        }
    };
    let Ok(addr) = ep.parsed() else {
        st.runner.health.answered(id);
        st.runner.poke();
        return;
    };
    let r = tokio::time::timeout(Duration::from_secs(15), st.clamd(addr).ping()).await;
    match r {
        // Anything clamd says, even an odd reply, means it is there again.
        Ok(Ok(())) | Ok(Err(clamd::Error::Protocol(_) | clamd::Error::Clamd(_))) => {
            if let Some(o) = st.runner.health.answered(id) {
                let waiting = st.db.queued_for_endpoint(id).await.unwrap_or(0);
                let down_s = (crate::db::now_ms() - o.since_ms) / 1000;
                tracing::info!(event = "clamd.recovered", endpoint = %ep.name, down_s, waiting, "clamd answers again; queued scans resume");
            }
            st.runner.poke();
        }
        Ok(Err(e)) => {
            let reason = st.runner.health.failed(id, &e);
            tracing::debug!(endpoint = %ep.name, reason, error = %e, "clamd still unreachable");
        }
        Err(_) => st.runner.health.failed_with(id, CLAMD_TIMEOUT),
    }
}

/// Fail queued jobs of endpoints that have been down longer than the retry limit.
async fn give_up_waiting(st: &AppState) {
    let max = st.live().clamd_retry_max();
    let max_ms = i64::try_from(max.as_millis()).unwrap_or(i64::MAX);
    let now = crate::db::now_ms();
    for o in st.runner.health.outages() {
        if now - o.since_ms < max_ms {
            continue;
        }
        let Ok(list) = st
            .db
            .queued_jobs_for_endpoint(o.endpoint_id, now - max_ms, 200)
            .await
        else {
            continue;
        };
        let name = match st.db.endpoint(o.endpoint_id).await {
            Ok(Some(e)) => e.name,
            _ => "-".to_owned(),
        };
        for j in list {
            if finish_from(st, &j, jobs::QUEUED, &name, gave_up(o.reason)).await == Stored::Saved {
                tracing::warn!(event = "scan.gave_up", job_id = %j.id, endpoint = %name, reason = o.reason, "clamd stayed unreachable; queued scan gave up");
            }
        }
    }
}

/// Scan one file by streaming it; results are named `display`.
async fn stream_file(
    st: &AppState,
    addr: clamd::Endpoint,
    path: &Path,
    display: &str,
) -> Result<clamd::ScanReport, clamd::Error> {
    let f = tokio::fs::File::open(path)
        .await
        .map_err(clamd::Error::Input)?;
    let mut input = Hashing::new(tokio::io::BufReader::new(f));
    let mut r = st.clamd(addr).instream(&mut input).await?;
    let sha = input.sha256();
    for d in &mut r.detections {
        d.path = display.to_owned();
        d.sha256.clone_from(&sha);
    }
    for e in &mut r.errors {
        e.path = display.to_owned();
    }
    Ok(r)
}

/// Passes reads through and hashes every byte, so a streamed scan learns the
/// file's SHA-256 without reading it twice.
pub struct Hashing<R> {
    inner: R,
    hasher: sha2::Sha256,
    eof: bool,
}

impl<R> Hashing<R> {
    pub fn new(inner: R) -> Self {
        use sha2::Digest;
        Self {
            inner,
            hasher: sha2::Sha256::new(),
            eof: false,
        }
    }

    /// The hash, lowercase hex, only once the whole input was read.
    pub fn sha256(self) -> Option<String> {
        use sha2::Digest;
        self.eof.then(|| format!("{:x}", self.hasher.finalize()))
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Hashing<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use sha2::Digest;
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &r {
            let got = &buf.filled()[before..];
            if got.is_empty() && buf.remaining() > 0 {
                this.eof = true;
            }
            this.hasher.update(got);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashing_reader_hashes_only_a_whole_read() {
        use tokio::io::AsyncReadExt;
        let data = b"hello world".to_vec();
        let mut h = Hashing::new(&data[..]);
        let mut out = Vec::new();
        h.read_to_end(&mut out).await.expect("read");
        assert_eq!(
            h.sha256().as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        );
        let mut part = Hashing::new(&data[..]);
        let mut buf = [0u8; 4];
        part.read_exact(&mut buf).await.expect("read");
        assert_eq!(part.sha256(), None, "a partial read has no hash");
    }

    fn report(dets: &[(&str, &str)], errs: &[(&str, &str)], ok: u64) -> clamd::ScanReport {
        clamd::ScanReport {
            detections: dets
                .iter()
                .map(|(p, s)| clamd::Detection {
                    path: (*p).into(),
                    signature: (*s).into(),
                    sha256: None,
                })
                .collect(),
            errors: errs
                .iter()
                .map(|(p, m)| clamd::FileError {
                    path: (*p).into(),
                    message: (*m).into(),
                })
                .collect(),
            ok,
        }
    }

    #[test]
    fn classifies_results() {
        let o = outcome(report(&[], &[], 1));
        assert_eq!((o.verdict, o.error_code), (jobs::OK, None));

        let o = outcome(report(
            &[("/d/a", "Eicar-Signature")],
            &[("/d/b", "Access denied")],
            0,
        ));
        assert_eq!(o.verdict, jobs::VIRUS_FOUND);
        assert_eq!(o.errors.len(), 1, "errors kept next to detections (N3)");

        let o = outcome(report(
            &[("/d/big.iso", "Heuristics.Limits.Exceeded.MaxFileSize")],
            &[],
            0,
        ));
        assert_eq!(
            (o.verdict, o.error_code),
            (jobs::ERROR, Some(LIMIT_EXCEEDED))
        );
        assert!(o.detections.is_empty(), "limit hits are not malware");

        let o = outcome(report(
            &[("/d/big.iso", "Heuristics.Limits.Exceeded.MaxScanSize")],
            &[("/d/x", "lstat() failed")],
            0,
        ));
        assert_eq!(o.error_code, Some(SCAN_FAILED));
    }

    #[tokio::test]
    async fn finish_reports_whether_the_result_was_saved() {
        use clap::Parser;
        let cli = crate::config::Cli::parse_from(["palisade"]);
        let db = crate::db::Db::open("sqlite::memory:", 1).await.expect("db");
        let st = AppState::new(cli.config.clone(), db);
        let new = || jobs::NewJob {
            kind: KIND_PATH,
            target: "/d",
            endpoint_id: None,
            schedule_id: None,
            agent_id: None,
            submitted_by: None,
            transport: "UI",
            running: true,
            skip: None,
        };
        let job = st.db.create_job(new()).await.expect("job");
        let ok = || outcome(report(&[], &[], 1));
        assert_eq!(finish(&st, &job, "-", ok()).await, Stored::Saved);
        assert_eq!(finish(&st, &job, "-", ok()).await, Stored::AlreadyFinished);
        // Database gone: every retry fails, and the caller is told so (an agent then resends).
        let job = st.db.create_job(new()).await.expect("job");
        st.db.close().await;
        assert_eq!(finish(&st, &job, "-", ok()).await, Stored::Failed);
    }

    #[tokio::test]
    async fn paths_stay_inside_roots() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-roots-{}", crate::db::new_id()));
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).expect("mkdir");
        std::fs::create_dir_all(&outside).expect("mkdir");
        std::fs::write(outside.join("secret"), b"x").expect("write");
        let roots = vec![root.clone()];
        let ok = resolve_path(&roots, root.join("sub").to_str().expect("utf8")).await;
        assert!(ok.is_ok());
        let dotdot = format!("{}/sub/../../outside/secret", root.display());
        assert_eq!(resolve_path(&roots, &dotdot).await, Err(PATH_REJECTED));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("link")).expect("symlink");
            let via = format!("{}/link/secret", root.display());
            assert_eq!(
                resolve_path(&roots, &via).await,
                Err(PATH_REJECTED),
                "symlink escape"
            );
        }
        assert_eq!(
            resolve_path(&roots, "relative/path").await,
            Err(PATH_REJECTED)
        );
        assert_eq!(
            resolve_path(&roots, &format!("{}\n", root.display())).await,
            Err(PATH_REJECTED)
        );
        assert_eq!(
            resolve_path(&[], root.to_str().expect("utf8")).await,
            Err(PATH_REJECTED)
        );
        // "Does not exist" only for a missing path inside the roots (S9).
        let gone = root.join("sub").join("gone").join("deeper");
        assert_eq!(
            resolve_path(&roots, gone.to_str().expect("utf8")).await,
            Err(PATH_MISSING_TEXT)
        );
        assert_eq!(
            resolve_path(&roots, outside.join("nope").to_str().expect("utf8")).await,
            Err(PATH_REJECTED),
            "nothing is said about places outside the roots"
        );
        assert_eq!(
            resolve_path(
                &roots,
                &format!("{}/sub/../../outside/nope", root.display())
            )
            .await,
            Err(PATH_REJECTED),
            "dot-dot is never judged lexically"
        );
        #[cfg(unix)]
        assert_eq!(
            resolve_path(&roots, &format!("{}/link/nope", root.display())).await,
            Err(PATH_REJECTED),
            "a missing file behind a symlink that leaves the roots"
        );
        // A link inside a root to something missing outside answers the same as a link
        // to something that exists outside: no existence oracle (S9).
        #[cfg(unix)]
        {
            std::fs::write(outside.join("there"), b"x").expect("w");
            std::os::unix::fs::symlink(outside.join("there"), root.join("to-there")).expect("link");
            std::os::unix::fs::symlink(outside.join("not-there"), root.join("to-nothing"))
                .expect("link");
            std::os::unix::fs::symlink(outside.join("no-dir"), root.join("to-no-dir"))
                .expect("link");
            for p in ["to-there", "to-nothing", "to-no-dir/child"] {
                assert_eq!(
                    resolve_path(&roots, &format!("{}/{p}", root.display())).await,
                    Err(PATH_REJECTED),
                    "{p}"
                );
            }
            // Even a link that stays inside the roots but leads nowhere is not described.
            std::os::unix::fs::symlink(root.join("sub/none"), root.join("to-inside-nothing"))
                .expect("link");
            assert_eq!(
                resolve_path(&roots, &format!("{}/to-inside-nothing", root.display())).await,
                Err(PATH_REJECTED)
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn clamd_not_seeing_the_path_is_named() {
        let o = path_outcome(
            report(
                &[],
                &[(
                    "/scan/tv",
                    "File path check failure: No such file or directory.",
                )],
                0,
            ),
            "/scan/tv",
        );
        assert_eq!(o.error_code, Some(CLAMD_PATH_HIDDEN));
        assert!(
            o.error_message
                .as_deref()
                .is_some_and(|m| m.contains("same path"))
        );
        let o = path_outcome(
            report(
                &[],
                &[("/scan/tv", "lstat() failed: Permission denied.")],
                0,
            ),
            "/scan/tv",
        );
        assert_eq!(o.error_code, Some(CLAMD_DENIED));
        // A missing file deep inside is an ordinary per-file error.
        let o = path_outcome(
            report(&[], &[("/scan/tv/a", "No such file or directory")], 3),
            "/scan/tv",
        );
        assert_eq!(o.error_code, Some(SCAN_FAILED));
        // Detections always win.
        let o = path_outcome(
            report(
                &[("/scan/tv/x", "Eicar")],
                &[("/scan/tv/y", "Permission denied")],
                0,
            ),
            "/scan/tv",
        );
        assert_eq!(o.verdict, jobs::VIRUS_FOUND);
    }

    #[test]
    fn reasons_map_to_documented_api_codes() {
        for c in [
            CLAMD_REFUSED,
            CLAMD_UNREACHABLE,
            CLAMD_TIMEOUT,
            CLAMD_DISCONNECTED,
            CLAMD_LOADING,
            CLAMD_GAVE_UP,
            CLAMD_PATH_HIDDEN,
            CLAMD_DENIED,
            CLAMD_BAD_REPLY,
            PATH_MISSING,
            INTERRUPTED,
            RELAY_NOT_ALLOWED,
            RELAY_PLAINTEXT,
            RELAY_BUSY,
        ] {
            assert!(!reason_text(c).is_empty(), "{c}");
            // The stored text is the translation key, so a gave-up job's last reason translates too.
            let partial = include_str!("../templates/_reason.html");
            assert!(
                c == CLAMD_GAVE_UP || partial.contains(&format!("nav.t(\"{}\")", reason_text(c))),
                "{c}: text and _reason.html differ"
            );
            assert!([SCAN_FAILED, POLICY_REJECTED].contains(&api_code(c)), "{c}");
        }
        assert_eq!(api_code(LIMIT_EXCEEDED), LIMIT_EXCEEDED);
        assert_eq!(api_code(RELAY_TOO_LARGE), LIMIT_EXCEEDED);
        assert_eq!(api_code(RELAY_UNSUPPORTED), CONFIGURATION_UNAVAILABLE);
        let partial = include_str!("../templates/_reason.html");
        for c in [RELAY_TOO_LARGE, RELAY_UNSUPPORTED] {
            assert!(
                partial.contains(&format!("nav.t(\"{}\")", reason_text(c))),
                "{c}"
            );
        }
        let refused =
            clamd::Error::Connect(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert_eq!(reason_of(&refused), CLAMD_REFUSED);
        assert_eq!(reason_of(&clamd::Error::StreamTooLarge(1)), LIMIT_EXCEEDED);
        assert_eq!(
            reason_of(&clamd::Error::Protocol("x".into())),
            CLAMD_BAD_REPLY
        );
    }
}

#[cfg(test)]
mod runner_tests {
    use super::*;

    #[tokio::test]
    async fn the_scan_limit_can_change_while_scans_run() {
        let limit = AtomicUsize::new(1);
        let read = || limit.load(Ordering::Acquire);
        let r = Runner::new();
        let blocked = async |r: &Runner| {
            tokio::time::timeout(Duration::from_millis(50), r.slot(read))
                .await
                .is_err()
        };
        let a = r.slot(read).await;
        assert!(blocked(&r).await, "one at a time");
        // Raised: the waiting job starts without another one ending.
        let (b, ()) = tokio::join!(r.slot(read), async {
            tokio::task::yield_now().await;
            limit.store(3, Ordering::Release);
            r.recheck();
        });
        let c = r.slot(read).await;
        assert_eq!(r.busy(), 3);
        // Lowered: running scans finish, and nothing starts until there is room.
        limit.store(1, Ordering::Release);
        r.recheck();
        drop(a);
        assert!(blocked(&r).await);
        drop(b);
        assert!(blocked(&r).await);
        drop(c);
        let _d = r.slot(read).await;
        assert_eq!(r.busy(), 1);
    }
}
