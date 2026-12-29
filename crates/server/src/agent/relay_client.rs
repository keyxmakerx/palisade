//! Relay mode (C5), agent side: with `AGENT_RELAY=true` this host has no clamd.
//! The agent still checks every path against its own SCAN_ROOTS, reads files
//! itself and streams each one over its pinned HTTPS link to the server, which
//! scans it with its clamd. Nothing is sent unless the server's last poll answer
//! said relay is allowed, and never over plain HTTP. Files are opened without
//! following symlinks or opening pipes and devices ([`super::relay_fs`]).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use reqwest::Url;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Semaphore;

use super::proto::{
    Failure, RELAY_HEADER, RELAY_VERSION, RelayGrant, RelayReply, Report, ResultRequest,
};
use super::relay_fs::{self, Folder, Kind, Source};
use crate::outage::{ClamdHealth, Failed, with_retry};
use crate::scan;

/// Bytes read from a file and sent at a time.
pub const CHUNK: usize = 64 * 1024;
/// How long a file waits for a busy server before it is given up: longer than one
/// relayed file may hold a server slot, so a slot always frees up within it.
const BUSY_MAX: Duration = Duration::from_secs(super::relay::TIMEOUT.as_secs() + 5 * 60);
/// Longest wait between two tries at a busy server.
const BUSY_WAIT_MAX: Duration = Duration::from_secs(30);
/// An upload cut off before any answer is tried again this many times in a row, after
/// a short wait, before it counts as a broken link: a busy or refusing server answers
/// before it reads the file and closes, which can reach us as a reset.
const EARLY_MAX: u32 = 5;
/// Entries one path scan keeps; the rest are counted in a note.
const MAX_ENTRIES: usize = 40_000;
/// Folders deeper than this below the scanned folder are not walked.
const MAX_DEPTH: usize = 256;
/// Starts the message of a file skipped for its size, so the server can name the job.
pub const TOO_LARGE_MARK: &str = "RELAY_TOO_LARGE:";
/// A folder with nothing in it is never reported clean.
const EMPTY: &str = "No files were found here, so nothing was scanned. If there are files, the agent cannot see them: check its service sandbox (docs/AGENTS.md, relay mode).";
const OUTSIDE: &str = "This is not inside SCAN_ROOTS (a folder on the way is a link); not scanned.";
const PSEUDO: &str =
    "This is a kernel file system (like /proc or /sys) with nothing to scan; not scanned.";
const NOT_REGULAR: &str = "Not a regular file or folder (a link, pipe or device); not scanned.";

/// How one relayed file ended, when the server answered.
#[derive(Debug)]
pub enum Verdict {
    Report(clamd::ScanReport),
    /// Larger than the server takes: not scanned.
    TooLarge,
    /// Relay is refused for this host (a `RELAY_*` code): the whole job stops.
    Refused(&'static str),
    /// This file was not scanned: a reason code.
    Failed(&'static str),
    /// The server or a proxy in front of it answered this HTTP status without a
    /// Palisade code: this file was not scanned.
    Http(u16),
}

enum Sent {
    Done(Verdict),
    Busy(Duration),
    /// The request broke off before the whole file went and before any answer.
    Early,
}

/// The link relayed files take, with what the server last allowed.
pub struct Link {
    http: reqwest::Client,
    url: Url,
    token: String,
    grant: Mutex<Option<RelayGrant>>,
    /// Set after the first answered poll; then a missing grant means the server cannot relay.
    polled: AtomicBool,
    /// Files in flight, sized by the server's grant.
    gate: Mutex<(u32, Arc<Semaphore>)>,
    /// SCAN_ROOTS: every opened file must really lie inside one.
    roots: Vec<PathBuf>,
}

/// `d` scaled by a random factor between 0.8 and 1.2, so agents do not retry in step.
fn jitter(d: Duration) -> Duration {
    d.mul_f64(rand::random_range(0.8..1.2))
}

/// The wait before try `n` (from 1) at a busy server: the server's hint, doubled each time.
fn backoff(hint: Duration, n: u32) -> Duration {
    jitter(
        hint.saturating_mul(1 << n.saturating_sub(1).min(4))
            .min(BUSY_WAIT_MAX),
    )
}

/// True if a report names real malware (not a scan limit).
fn found(r: &clamd::ScanReport) -> bool {
    r.detections.iter().any(|d| !d.is_limit_exceeded())
}

impl Link {
    pub fn new(
        base: &Url,
        token: String,
        tls: rustls::ClientConfig,
        roots: Vec<PathBuf>,
    ) -> anyhow::Result<Self> {
        if base.scheme() != "https" {
            anyhow::bail!(
                "AGENT_RELAY=true sends file contents to the server, so AGENT_SERVER_URL must be https:// (AGENT_ALLOW_PLAINTEXT does not apply to relay). Turn on HTTPS on the server (TLS_SELF_SIGNED=true) and pin it with AGENT_SERVER_FINGERPRINT"
            );
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(super::relay::TIMEOUT)
            .read_timeout(Duration::from_secs(120))
            .user_agent(concat!("palisade-agent/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(tls)
            .build()?;
        Ok(Self {
            http,
            url: base.join("agent/v1/relay/scan")?,
            token,
            grant: Mutex::new(None),
            polled: AtomicBool::new(false),
            gate: Mutex::new((1, Arc::new(Semaphore::new(1)))),
            roots,
        })
    }

    /// SCAN_ROOTS as they resolve now.
    async fn real_roots(&self) -> Vec<PathBuf> {
        relay_fs::real_roots(&self.roots).await
    }

    /// Keep what the server said on the latest poll.
    pub fn set_grant(&self, g: Option<RelayGrant>) {
        if let Some(g) = &g
            && let Ok(mut gate) = self.gate.lock()
            && gate.0 != g.concurrency.max(1)
        {
            let n = g.concurrency.clamp(1, 16);
            *gate = (n, Arc::new(Semaphore::new(n as usize)));
        }
        let changed = self.grant.lock().is_ok_and(|mut cur| {
            let changed = *cur != g;
            *cur = g.clone();
            changed
        });
        if changed {
            match &g {
                Some(g) if g.allowed => {
                    tracing::info!(
                        event = "relay.allowed",
                        max_mb = g.max_bytes / (1024 * 1024),
                        concurrency = g.concurrency,
                        "the server takes relayed files from this host"
                    )
                }
                Some(g) => {
                    let code = g.code.as_deref().unwrap_or(scan::RELAY_NOT_ALLOWED);
                    tracing::warn!(
                        event = "relay.refused",
                        code,
                        "the server does not take relayed files from this host: {}",
                        scan::reason_text(known(code).unwrap_or(scan::RELAY_NOT_ALLOWED))
                    );
                }
                None => tracing::warn!(
                    event = "relay.unsupported",
                    "the server did not answer about relay: update the server"
                ),
            }
        }
        self.polled.store(true, Ordering::Relaxed);
    }

    pub fn grant(&self) -> Option<RelayGrant> {
        self.grant.lock().ok().and_then(|g| g.clone())
    }

    /// Whether files may go now: `Ok(max bytes)`, a refusal, or wait for the first poll.
    fn allowed(&self) -> Result<Result<u64, &'static str>, clamd::Error> {
        match self.grant() {
            Some(g) if g.allowed => Ok(Ok(g.max_bytes)),
            Some(g) => Ok(Err(g
                .code
                .as_deref()
                .and_then(known)
                .unwrap_or(scan::RELAY_NOT_ALLOWED))),
            None if self.polled.load(Ordering::Relaxed) => Ok(Err(scan::RELAY_UNSUPPORTED)),
            // Not connected yet: wait like for a clamd that is still starting.
            None => Err(clamd::Error::Connect(std::io::Error::from(
                std::io::ErrorKind::NotConnected,
            ))),
        }
    }

    fn slots(&self) -> Arc<Semaphore> {
        self.gate
            .lock()
            .map_or_else(|_| Arc::new(Semaphore::new(1)), |g| g.1.clone())
    }

    /// Relay one regular file by path. The caller has checked it against SCAN_ROOTS;
    /// it is opened without following a symlink and must really lie inside them.
    pub async fn file(&self, path: &Path) -> Result<Verdict, clamd::Error> {
        self.relay(&Source::Path(path.to_path_buf()), None).await
    }

    /// Relay one file: take a slot, open the file (never a link, pipe or device), check
    /// it lies inside `roots` (resolved; `None` resolves SCAN_ROOTS now), send the size
    /// measured after opening, then check the file did not change while it went.
    async fn relay(
        &self,
        src: &Source,
        roots: Option<&[PathBuf]>,
    ) -> Result<Verdict, clamd::Error> {
        let max = match self.allowed()? {
            Ok(m) => m,
            Err(code) => return Ok(Verdict::Refused(code)),
        };
        let started = Instant::now();
        let (mut busy, mut early, mut changed) = (0u32, 0u32, false);
        loop {
            // The slot first, so a file is sent right after it is opened.
            let permit = self.slots().acquire_owned().await;
            let opened = relay_fs::open_file(src)
                .await
                .map_err(clamd::Error::Input)?;
            let resolved;
            let roots = match roots {
                Some(r) => r,
                None => {
                    resolved = self.real_roots().await;
                    &resolved[..]
                }
            };
            if !relay_fs::inside(roots, &opened.real) {
                tracing::warn!(event = "relay.path_changed", path = %src.display(), "file is not inside SCAN_ROOTS (a folder on the way is a link); not sent");
                return Err(clamd::Error::Input(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    OUTSIDE,
                )));
            }
            let len = opened.stamp.size;
            if len > max {
                return Ok(Verdict::TooLarge);
            }
            let reader = opened.file.try_clone().map_err(clamd::Error::Input)?;
            let tally = Arc::new(Tally::default());
            let body =
                FileBody::new(tokio::fs::File::from_std(reader), len).counting(tally.clone());
            let sent = self.send(len, reqwest::Body::wrap(body), &tally).await;
            drop(permit);
            match sent? {
                // Changed while it went: what clamd saw may not be the file. Malware found still counts.
                Sent::Done(Verdict::Report(r)) if opened.changed() && !found(&r) => {
                    if changed {
                        return Err(clamd::Error::Input(std::io::Error::other(
                            "the file kept changing while it was sent; not scanned",
                        )));
                    }
                    changed = true;
                    tracing::info!(event = "relay.file_changed", path = %src.display(), "file changed while it was sent; sending it again");
                }
                Sent::Done(v) => return Ok(v),
                Sent::Early if early < EARLY_MAX => {
                    early += 1;
                    tokio::time::sleep(backoff(Duration::from_secs(2), early)).await;
                }
                Sent::Early => return Err(link_broke()),
                Sent::Busy(_) if started.elapsed() > BUSY_MAX => {
                    return Ok(Verdict::Failed(scan::RELAY_BUSY));
                }
                Sent::Busy(wait) => {
                    // The link works and the server is busy: a cut-off try was most likely that too.
                    (busy, early) = (busy + 1, 0);
                    tokio::time::sleep(backoff(wait, busy)).await;
                }
            }
        }
    }

    /// Relay bytes held in memory (the EICAR self-test).
    pub async fn bytes(&self, data: &[u8]) -> Result<Verdict, clamd::Error> {
        if let Err(code) = self.allowed()? {
            return Ok(Verdict::Refused(code));
        }
        let started = Instant::now();
        let (mut busy, mut early) = (0u32, 0u32);
        loop {
            let permit = self.slots().acquire_owned().await;
            let len = data.len() as u64;
            let tally = Arc::new(Tally::default());
            let body =
                FileBody::new(std::io::Cursor::new(data.to_vec()), len).counting(tally.clone());
            let sent = self.send(len, reqwest::Body::wrap(body), &tally).await;
            drop(permit);
            match sent? {
                Sent::Done(v) => return Ok(v),
                Sent::Early if early < EARLY_MAX => {
                    early += 1;
                    tokio::time::sleep(backoff(Duration::from_secs(2), early)).await;
                }
                Sent::Early => return Err(link_broke()),
                Sent::Busy(_) if started.elapsed() > BUSY_MAX => {
                    return Ok(Verdict::Failed(scan::RELAY_BUSY));
                }
                Sent::Busy(wait) => {
                    // The link works and the server is busy: a cut-off try was most likely that too.
                    (busy, early) = (busy + 1, 0);
                    tokio::time::sleep(backoff(wait, busy)).await;
                }
            }
        }
    }

    async fn send(
        &self,
        len: u64,
        body: reqwest::Body,
        tally: &Tally,
    ) -> Result<Sent, clamd::Error> {
        let r = match self
            .http
            .post(self.url.clone())
            .bearer_auth(&self.token)
            .header(RELAY_HEADER, RELAY_VERSION.to_string())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest::header::CONTENT_LENGTH, len.to_string())
            .body(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                // Reading the file failed: final for this file.
                if let Some(m) = tally.failed() {
                    return Err(clamd::Error::Input(std::io::Error::other(m)));
                }
                // Cut off before the whole file went: a server that refuses or is busy
                // may answer before reading it all and close, which can reach us as a reset.
                // The last bytes may be handed over but not written yet, so the kind counts too.
                if !e.is_connect() && !e.is_timeout() && (tally.sent() < len || cut_off(&e)) {
                    tracing::debug!(event = "relay.cut_off", error = %e, sent = tally.sent(), len, "relay upload cut off before an answer");
                    return Ok(Sent::Early);
                }
                return Err(send_error(&e));
            }
        };
        let status = r.status().as_u16();
        let wait = r
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(Duration::from_secs(2), |s| {
                Duration::from_secs(s.clamp(1, 30))
            });
        let reply: RelayReply = r.json().await.unwrap_or_default();
        classify(status, reply, wait)
    }
}

/// What an answer from the relay route means for this file.
fn classify(status: u16, reply: RelayReply, wait: Duration) -> Result<Sent, clamd::Error> {
    let code = reply.code.as_deref().and_then(known);
    Ok(Sent::Done(match (status, code) {
        (200, _) => match reply.report {
            Some(rep) => Verdict::Report(rep.into_report()),
            None => Verdict::Failed(scan::SCAN_FAILED),
        },
        (413, Some(_)) => Verdict::TooLarge,
        (429, _) => return Ok(Sent::Busy(wait)),
        (403, Some(c @ (scan::RELAY_NOT_ALLOWED | scan::RELAY_PLAINTEXT))) => Verdict::Refused(c),
        (404 | 405 | 426, _) => Verdict::Refused(scan::RELAY_UNSUPPORTED),
        (503, Some(scan::CONFIGURATION_UNAVAILABLE)) => {
            Verdict::Refused(scan::CONFIGURATION_UNAVAILABLE)
        }
        // The server's clamd is down: wait and retry like a local outage.
        (503, Some(c)) if scan::is_unreachable(c) => return Err(unreachable(c)),
        // The upload broke off on the way: the network, not clamd, so not a clamd crash.
        (400, Some(scan::SCAN_FAILED)) => return Err(link_broke()),
        // Token refused or agent disabled: the poll loop says why; wait like for a server outage.
        (401 | 403, _) => {
            return Err(clamd::Error::Connect(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        // Restarting, or a proxy without its backend: wait like for a server outage.
        (503, None) => return Err(link_broke()),
        (500..=599, Some(c)) => Verdict::Failed(c),
        // A proxy gave up on this file (502, 504) or refused it (413), or the upload was
        // too slow (408): this file only, never the whole job.
        (408 | 413 | 500..=599, None) => Verdict::Http(status),
        _ => Verdict::Failed(scan::SCAN_FAILED),
    }))
}

/// The `&'static` code for a code the server sent, if it is one we know.
fn known(code: &str) -> Option<&'static str> {
    [
        scan::RELAY_NOT_ALLOWED,
        scan::RELAY_PLAINTEXT,
        scan::RELAY_TOO_LARGE,
        scan::RELAY_UNSUPPORTED,
        scan::RELAY_BUSY,
        scan::CLAMD_REFUSED,
        scan::CLAMD_UNREACHABLE,
        scan::CLAMD_TIMEOUT,
        scan::CLAMD_DISCONNECTED,
        scan::CLAMD_LOADING,
        scan::CLAMD_BAD_REPLY,
        scan::CLAMD_DENIED,
        scan::CLAMD_CRASHED,
        scan::LIMIT_EXCEEDED,
        scan::CONFIGURATION_UNAVAILABLE,
        scan::SCAN_FAILED,
    ]
    .into_iter()
    .find(|k| *k == code)
}

/// A clamd error that reads back as `code`, so the agent's outage logic waits the same way.
fn unreachable(code: &str) -> clamd::Error {
    use std::io::{Error, ErrorKind};
    match code {
        scan::CLAMD_REFUSED => clamd::Error::Connect(Error::from(ErrorKind::ConnectionRefused)),
        scan::CLAMD_TIMEOUT => clamd::Error::Timeout("relay"),
        scan::CLAMD_DISCONNECTED => clamd::Error::Closed,
        scan::CLAMD_LOADING => clamd::Error::Clamd("still loading".into()),
        _ => clamd::Error::Connect(Error::other("server clamd unreachable")),
    }
}

/// The link to the server broke (not the server's clamd): waited out like an
/// unreachable clamd, never counted as clamd dropping a scan.
fn link_broke() -> clamd::Error {
    clamd::Error::Connect(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
}

/// Whether the other end closed the connection under us, as a busy server does. One that
/// went away looks the same once; the next try can't connect, and that is a broken link.
fn cut_off(e: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    std::iter::successors(Some(e), |e| e.source())
        .filter_map(|e| e.downcast_ref::<std::io::Error>())
        .any(|e| matches!(e.kind(), BrokenPipe | ConnectionAborted | ConnectionReset))
}

/// A failed request that is not about reading the file: the network passes.
fn send_error(e: &reqwest::Error) -> clamd::Error {
    use std::io::{Error, ErrorKind};
    if e.is_timeout() {
        return clamd::Error::Timeout("relay");
    }
    if e.is_connect() {
        let refused = std::error::Error::source(e)
            .is_some_and(|s| s.to_string().to_ascii_lowercase().contains("refused"));
        return clamd::Error::Connect(if refused {
            Error::from(ErrorKind::ConnectionRefused)
        } else {
            Error::other("cannot reach the server")
        });
    }
    link_broke()
}

/// What a file body did: bytes handed to the connection, and a read error, if any.
#[derive(Debug, Default)]
pub struct Tally {
    sent: AtomicU64,
    failed: Mutex<Option<String>>,
}

impl Tally {
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    pub fn failed(&self) -> Option<String> {
        self.failed.lock().ok().and_then(|g| g.clone())
    }

    fn fail(&self, e: &std::io::Error) {
        if let Ok(mut g) = self.failed.lock() {
            g.get_or_insert_with(|| e.to_string());
        }
    }
}

/// A file sent in [`CHUNK`]-sized frames, exactly `len` bytes: never held whole in memory.
pub struct FileBody<R> {
    src: R,
    left: u64,
    buf: Box<[u8]>,
    tally: Option<Arc<Tally>>,
}

impl<R: AsyncRead + Unpin> FileBody<R> {
    pub fn new(src: R, len: u64) -> Self {
        Self {
            src,
            left: len,
            buf: vec![0u8; CHUNK].into_boxed_slice(),
            tally: None,
        }
    }

    /// Count what goes, and keep a read error, in `t`.
    pub fn counting(mut self, t: Arc<Tally>) -> Self {
        self.tally = Some(t);
        self
    }
}

impl<R: AsyncRead + Unpin> http_body::Body for FileBody<R> {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.left).map_or(this.buf.len(), |l| l.min(this.buf.len()));
        let mut rb = ReadBuf::new(&mut this.buf[..want]);
        let e = match Pin::new(&mut this.src).poll_read(cx, &mut rb) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => e,
            Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                // Shorter than when it was measured: never send a cut file as if whole.
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the file shrank while it was read; not scanned",
                )
            }
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                this.left -= n as u64;
                if let Some(t) = &this.tally {
                    t.sent.fetch_add(n as u64, Ordering::Relaxed);
                }
                return Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::copy_from_slice(
                    rb.filled(),
                )))));
            }
        };
        if let Some(t) = &this.tally {
            t.fail(&e);
        }
        Poll::Ready(Some(Err(e)))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left)
    }
}

/// What a skipped file says, so a job of only skipped files is named for it.
fn too_large(max: u64) -> String {
    format!(
        "{TOO_LARGE_MARK} larger than the server's RELAY_MAX_FILE_MB ({} MiB); not scanned",
        max / (1024 * 1024)
    )
}

/// The text for an HTTP answer without a Palisade code.
fn http_text(status: u16) -> String {
    match status {
        408 => "The upload to the server was slower than its RELAY_MIN_KBPS allows; not scanned."
            .to_owned(),
        413 => "A proxy in front of the server refused the file as too large (raise its body size limit for /agent/v1/relay/); not scanned.".to_owned(),
        s => format!(
            "The server or a proxy in front of it answered HTTP {s}; not scanned. A proxy needs a long read timeout for /agent/v1/relay/ (docs/REVERSE_PROXY.md)."
        ),
    }
}

/// What a file says when the walk stopped on it.
fn stopped_text(code: &str) -> String {
    let t = scan::reason_text(code);
    format!(
        "Not scanned, and the scan stopped here: {}",
        if t.is_empty() { code } else { t }
    )
}

/// A path scan whose only problems are files too large to relay says so.
pub fn name_too_large(mut o: crate::db::jobs::Outcome) -> crate::db::jobs::Outcome {
    if o.verdict == crate::db::jobs::ERROR
        && !o.errors.is_empty()
        && o.errors
            .iter()
            .all(|e| e.message.starts_with(TOO_LARGE_MARK))
    {
        o.error_code = Some(scan::RELAY_TOO_LARGE);
        o.error_message = Some(scan::reason_text(scan::RELAY_TOO_LARGE).to_owned());
    }
    o
}

/// One relayed file, waiting out server or clamd outages like a local scan.
pub async fn relay_one(
    link: &Link,
    health: &ClamdHealth,
    max_wait: Duration,
    path: &Path,
) -> Result<Verdict, Failed> {
    with_retry(health, 0, max_wait, || link.file(path)).await
}

/// A walked path scan: what was found, and why it stopped early, if it did.
#[derive(Debug, Default)]
pub struct Walk {
    pub report: clamd::ScanReport,
    /// Relay was refused or the server stayed away: the reason code. Files already
    /// scanned are kept, so malware found before still counts.
    pub stopped: Option<&'static str>,
}

/// One open folder of a walk, with its subfolders still to visit.
struct Frame {
    dir: Arc<Folder>,
    path: PathBuf,
    /// Last first, so `pop` visits them in name order.
    subdirs: Vec<OsString>,
}

struct Walker<'a> {
    link: &'a Link,
    health: &'a ClamdHealth,
    max_wait: Duration,
    excluded: &'a (dyn Fn(&str) -> bool + Send + Sync),
    /// SCAN_ROOTS resolved at the start of the walk.
    roots: Vec<PathBuf>,
    max: u64,
    rep: clamd::ScanReport,
    dropped: u64,
}

impl Walker<'_> {
    fn note(&mut self, path: &Path, message: String) {
        if self.rep.errors.len() + self.rep.detections.len() < MAX_ENTRIES {
            self.rep.errors.push(clamd::FileError {
                path: path.to_string_lossy().into_owned(),
                message,
            });
        } else {
            self.dropped += 1;
        }
    }

    /// Relay one file into the report; a reason code when the walk must stop.
    async fn file(&mut self, src: Source, path: &Path) -> Option<&'static str> {
        let key = path.to_string_lossy().into_owned();
        let (link, roots, src) = (self.link, &self.roots[..], &src);
        let r = with_retry(self.health, 0, self.max_wait, || {
            link.relay(src, Some(roots))
        })
        .await;
        match r {
            Ok(Verdict::Report(r)) => {
                self.rep.ok += r.ok;
                for mut d in r.detections {
                    if !d.is_limit_exceeded() {
                        tracing::warn!(event = "scan.detected", path = %key, signature = %d.signature, "malware detected (relayed)");
                    }
                    d.path.clone_from(&key);
                    self.rep.detections.push(d);
                }
                for e in r.errors {
                    self.note(path, e.message);
                }
            }
            Ok(Verdict::TooLarge) | Err(Failed::Final(clamd::Error::StreamTooLarge(_))) => {
                let m = too_large(self.max);
                self.note(path, m);
            }
            Ok(Verdict::Refused(code)) | Err(Failed::GaveUp(code)) => {
                self.note(path, stopped_text(code));
                return Some(code);
            }
            Ok(Verdict::Failed(code)) => {
                let text = scan::reason_text(code);
                self.note(path, if text.is_empty() { code } else { text }.to_owned());
            }
            Ok(Verdict::Http(s)) => self.note(path, http_text(s)),
            // This file takes the server's clamd down: say so and go on with the rest.
            Err(Failed::Crashed) => {
                self.note(path, scan::reason_text(scan::CLAMD_CRASHED).to_owned());
            }
            Err(Failed::Final(e)) => self.note(path, e.to_string()),
        }
        None
    }

    /// List an open folder, relay its files, and return it with its subfolders to visit.
    async fn enter(&mut self, dir: Arc<Folder>, path: PathBuf) -> Result<Frame, &'static str> {
        let mut frame = Frame {
            dir: dir.clone(),
            path,
            subdirs: Vec::new(),
        };
        let entries = match relay_fs::list(dir.clone()).await {
            Ok(l) => l,
            Err(e) => {
                self.note(&frame.path, format!("Can't read directory: {e}"));
                return Ok(frame);
            }
        };
        let mut files = Vec::new();
        for (name, kind) in entries {
            let p = frame.path.join(&name);
            if (self.excluded)(&p.to_string_lossy()) {
                continue;
            }
            match kind {
                Kind::File => files.push(name),
                Kind::Dir => frame.subdirs.push(name),
                Kind::Other => {}
            }
        }
        files.sort();
        frame.subdirs.sort_by(|a, b| b.cmp(a));
        for name in files {
            let p = frame.path.join(&name);
            if let Some(code) = self.file(Source::In(dir.clone(), name), &p).await {
                return Err(code);
            }
        }
        Ok(frame)
    }

    /// Walk a folder depth first, every entry opened relative to its open parent, so a
    /// folder swapped for a symlink is never followed or listed.
    async fn tree(&mut self, root: &Path) -> Option<&'static str> {
        let top = match relay_fs::open_dir(None, root.to_path_buf()).await {
            Ok(f) => f,
            Err(e) => {
                self.note(root, format!("Can't open directory: {e}"));
                return None;
            }
        };
        if !relay_fs::inside(&self.roots, &top.real) {
            self.note(root, OUTSIDE.to_owned());
            return None;
        }
        if top.pseudo {
            self.note(root, PSEUDO.to_owned());
            return None;
        }
        let mut stack = match self.enter(Arc::new(top), root.to_path_buf()).await {
            Ok(f) => vec![f],
            Err(code) => return Some(code),
        };
        while let Some(top) = stack.last_mut() {
            let Some(name) = top.subdirs.pop() else {
                stack.pop();
                continue;
            };
            let path = top.path.join(&name);
            let parent = top.dir.clone();
            if stack.len() >= MAX_DEPTH {
                self.note(
                    &path,
                    format!("More than {MAX_DEPTH} folders deep; not scanned."),
                );
                continue;
            }
            let dir = match relay_fs::open_dir(Some(parent), name.into()).await {
                Ok(d) => d,
                Err(e) => {
                    self.note(&path, format!("Can't open directory: {e}"));
                    continue;
                }
            };
            // Kernel file systems (/proc, /sys, ...) hold nothing to scan.
            if dir.pseudo {
                continue;
            }
            if !relay_fs::inside(&self.roots, &dir.real) {
                self.note(&path, OUTSIDE.to_owned());
                continue;
            }
            match self.enter(Arc::new(dir), path).await {
                Ok(f) => stack.push(f),
                Err(code) => return Some(code),
            }
        }
        None
    }
}

/// Walk `root` (a folder or one file) and relay each regular file. Symlinks,
/// devices, pipes and kernel file systems are skipped, so the walk never leaves
/// the checked root. Fails only when `root` is missing; a refusal or a server
/// that stays away stops the walk but keeps what was found.
pub async fn scan_tree(
    link: &Link,
    health: &ClamdHealth,
    max_wait: Duration,
    root: &Path,
    excluded: &(dyn Fn(&str) -> bool + Send + Sync),
) -> Result<Walk, &'static str> {
    let meta = tokio::fs::symlink_metadata(root)
        .await
        .map_err(|_| scan::PATH_MISSING)?;
    let mut w = Walker {
        link,
        health,
        max_wait,
        excluded,
        roots: link.real_roots().await,
        max: link.grant().map_or(0, |g| g.max_bytes),
        rep: clamd::ScanReport::default(),
        dropped: 0,
    };
    let stopped = if meta.is_file() {
        w.file(Source::Path(root.to_path_buf()), root).await
    } else if meta.is_dir() {
        let s = w.tree(root).await;
        if s.is_none()
            && w.rep.ok == 0
            && w.rep.detections.is_empty()
            && w.rep.errors.is_empty()
            && w.dropped == 0
        {
            w.note(root, EMPTY.to_owned());
        }
        s
    } else {
        w.note(root, NOT_REGULAR.to_owned());
        None
    };
    if w.dropped > 0 {
        w.rep.errors.push(clamd::FileError {
            path: String::new(),
            message: format!(
                "{} more result line(s) were dropped by the agent.",
                w.dropped
            ),
        });
    }
    Ok(Walk {
        report: w.rep,
        stopped,
    })
}

fn ok(r: Report) -> ResultRequest {
    ResultRequest {
        report: Some(r),
        failure: None,
        quarantine: None,
        at: None,
    }
}

fn fail(code: &str) -> ResultRequest {
    ResultRequest {
        report: None,
        failure: Some(Failure {
            code: code.to_owned(),
        }),
        quarantine: None,
        at: None,
    }
}

/// A path scan on a relay host: the agent walks the tree and relays file by file.
/// A walk that stopped early sends what it found and the reason together.
pub async fn scan_path(
    link: &Link,
    health: &ClamdHealth,
    max_wait: Duration,
    real: &Path,
    job: &str,
    excluded: &(dyn Fn(&str) -> bool + Send + Sync),
) -> ResultRequest {
    match scan_tree(link, health, max_wait, real, excluded).await {
        Ok(w) => {
            match w.stopped {
                None => {
                    tracing::info!(event = "agent.scan_finished", job_id = %job, relay = true, files = w.report.ok, detections = w.report.detections.len(), errors = w.report.errors.len(), "scan finished");
                }
                Some(code) => {
                    tracing::warn!(event = "scan.failed", job_id = %job, relay = true, reason = code, files = w.report.ok, detections = w.report.detections.len(), "relayed path scan stopped early; sending what it found");
                }
            }
            ResultRequest {
                failure: w.stopped.map(|c| Failure { code: c.to_owned() }),
                ..ok(Report::from_clamd(w.report))
            }
        }
        Err(code) => {
            tracing::warn!(event = "scan.failed", job_id = %job, relay = true, reason = code, "relayed path scan failed");
            fail(code)
        }
    }
}

/// The EICAR self-test through the relay: proves the whole chain detects.
pub async fn control(link: &Link) -> ResultRequest {
    let eicar = crate::schedule::eicar();
    match tokio::time::timeout(Duration::from_secs(60), link.bytes(&eicar)).await {
        Ok(Ok(Verdict::Report(rep))) => ok(Report::from_clamd(rep)),
        Ok(Ok(Verdict::Refused(code) | Verdict::Failed(code))) => fail(code),
        Ok(Ok(Verdict::TooLarge)) => fail(scan::RELAY_TOO_LARGE),
        Ok(Ok(Verdict::Http(_))) => fail(scan::SCAN_FAILED),
        Ok(Err(e)) => fail(scan::reason_of(&e)),
        Err(_) => fail(scan::CLAMD_TIMEOUT),
    }
}

/// Whether relayed clamd still finds `real` infected, for a quarantine move; None if it can't tell.
pub async fn still_infected(link: &Link, real: &Path) -> Option<bool> {
    match link.file(real).await {
        Ok(Verdict::Report(r)) => Some(found(&r)),
        _ => None,
    }
}

/// One real-time file on a relay host: a report, or a failure code.
pub async fn realtime(
    link: &Link,
    health: &ClamdHealth,
    max_wait: Duration,
    p: &Path,
    key: &str,
) -> (Option<Report>, Option<Failure>) {
    let failure = |code: &str| {
        Some(Failure {
            code: code.to_owned(),
        })
    };
    match relay_one(link, health, max_wait, p).await {
        Ok(Verdict::Report(mut rep)) => {
            for d in &mut rep.detections {
                d.path = key.to_owned();
                if !d.is_limit_exceeded() {
                    tracing::warn!(event = "scan.detected", kind = scan::KIND_WATCH, path = %key, signature = %d.signature, "malware detected (relayed)");
                }
            }
            for e in &mut rep.errors {
                e.path = key.to_owned();
            }
            (Some(Report::from_clamd(rep)), None)
        }
        Ok(Verdict::TooLarge) | Err(Failed::Final(clamd::Error::StreamTooLarge(_))) => {
            (None, failure(scan::RELAY_TOO_LARGE))
        }
        Ok(Verdict::Refused(code) | Verdict::Failed(code)) => (None, failure(code)),
        Ok(Verdict::Http(s)) => {
            tracing::warn!(event = "scan.failed", path = %key, relay = true, status = s, "relayed real-time scan failed: {}", http_text(s));
            (None, failure(scan::SCAN_FAILED))
        }
        Err(Failed::GaveUp(reason)) => (None, failure(reason)),
        Err(Failed::Crashed) => (None, failure(scan::CLAMD_CRASHED)),
        Err(Failed::Final(e)) => {
            tracing::warn!(event = "scan.failed", path = %key, relay = true, error = %e, "relayed real-time scan failed");
            (None, failure(scan::reason_of(&e)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_bodies_go_in_small_frames_and_stop_at_the_length() {
        use http_body::Body as _;
        let data = vec![7u8; CHUNK * 3 + 10];
        let mut b = FileBody::new(&data[..], data.len() as u64);
        assert_eq!(b.size_hint().exact(), Some(data.len() as u64));
        let mut frames = 0;
        let mut total = 0;
        while let Some(f) = std::future::poll_fn(|cx| Pin::new(&mut b).poll_frame(cx)).await {
            let d = f.expect("frame").into_data().expect("data");
            assert!(d.len() <= CHUNK);
            total += d.len();
            frames += 1;
        }
        assert_eq!((frames, total), (4, data.len()));
        // A source shorter than announced is an error, never a short "whole" file.
        let mut short = FileBody::new(&data[..10], 20);
        let first = std::future::poll_fn(|cx| Pin::new(&mut short).poll_frame(cx)).await;
        assert!(first.is_some_and(|f| f.is_ok()));
        let second = std::future::poll_fn(|cx| Pin::new(&mut short).poll_frame(cx)).await;
        assert!(second.is_some_and(|f| f.is_err()));
    }

    #[test]
    fn only_skipped_files_name_the_job() {
        let mut o = crate::scan::outcome(clamd::ScanReport {
            errors: vec![clamd::FileError {
                path: "/d/big.iso".into(),
                message: too_large(100 * 1024 * 1024),
            }],
            ok: 3,
            ..Default::default()
        });
        o = name_too_large(o);
        assert_eq!(o.error_code, Some(scan::RELAY_TOO_LARGE));
        assert_eq!(o.verdict, crate::db::jobs::ERROR, "never clean");
        assert!(o.errors[0].message.contains("100 MiB"));
        let o = name_too_large(crate::scan::outcome(clamd::ScanReport {
            ok: 1,
            ..Default::default()
        }));
        assert_eq!(o.error_code, None);
    }

    #[test]
    fn server_codes_map_back_to_outage_reasons() {
        let h = ClamdHealth::default();
        h.answered(0);
        for c in [
            scan::CLAMD_REFUSED,
            scan::CLAMD_TIMEOUT,
            scan::CLAMD_DISCONNECTED,
            scan::CLAMD_LOADING,
            scan::CLAMD_UNREACHABLE,
        ] {
            let e = unreachable(c);
            assert!(e.is_transient(), "{c}");
            assert_eq!(h.reason(0, &e), c);
        }
        // A broken link to the server is waited out, but never read as clamd crashing on a file.
        assert!(link_broke().is_transient());
        assert_ne!(link_broke().fault(), clamd::Fault::Disconnected);
        assert_eq!(
            unreachable(scan::CLAMD_DISCONNECTED).fault(),
            clamd::Fault::Disconnected
        );
        assert_eq!(known("CLAMD_CRASHED"), Some(scan::CLAMD_CRASHED));
        assert_eq!(known("RELAY_NOT_ALLOWED"), Some(scan::RELAY_NOT_ALLOWED));
        assert_eq!(known("<script>"), None);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn opened_files_must_really_be_inside_the_roots() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-rc-{}", crate::db::new_id()));
        let (root, out) = (base.join("root"), base.join("out"));
        std::fs::create_dir_all(root.join("d")).expect("mkdir");
        std::fs::create_dir_all(&out).expect("mkdir");
        std::fs::write(root.join("d/f"), b"in").expect("w");
        std::fs::write(out.join("f"), b"out").expect("w");
        std::os::unix::fs::symlink(out.join("f"), root.join("l")).expect("ln");
        let tls = crate::webhook::client_tls(None).expect("tls");
        // Nothing listens here: a file that passes the checks fails to connect instead.
        let url: Url = "https://127.0.0.1:1".parse().expect("url");
        let link = Link::new(&url, "t".into(), tls, vec![root.clone()]).expect("link");
        link.set_grant(Some(RelayGrant {
            allowed: true,
            code: None,
            max_bytes: 1024,
            concurrency: 1,
        }));
        let refused = |r: Result<Verdict, clamd::Error>| matches!(r, Err(clamd::Error::Input(_)));
        let inside = link.file(&root.join("d/f")).await;
        assert!(
            matches!(inside, Err(ref e) if e.is_transient()),
            "{inside:?}"
        );
        // A folder on the way swapped for a link to outside: refused, nothing sent.
        std::fs::rename(root.join("d"), base.join("d-old")).expect("mv");
        std::os::unix::fs::symlink(&out, root.join("d")).expect("ln");
        assert!(refused(link.file(&root.join("d/f")).await));
        // The file itself a link: never followed.
        assert!(refused(link.file(&root.join("l")).await));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proxy_errors_fail_one_file_not_the_job() {
        let w = Duration::from_secs(2);
        let none = || RelayReply::default();
        let with = |c: &str| RelayReply {
            report: None,
            code: Some(c.to_owned()),
        };
        for s in [502, 504, 500, 408, 413] {
            assert!(
                matches!(classify(s, none(), w), Ok(Sent::Done(Verdict::Http(x))) if x == s),
                "{s}"
            );
            assert!(http_text(s).contains("not scanned"));
        }
        // Only a 503 without a code (restarting, proxy without backend) is waited out.
        assert!(matches!(classify(503, none(), w), Err(e) if e.is_transient()));
        assert!(matches!(
            classify(502, with("CLAMD_BAD_REPLY"), w),
            Ok(Sent::Done(Verdict::Failed("CLAMD_BAD_REPLY")))
        ));
        assert!(matches!(
            classify(503, with("CLAMD_REFUSED"), w),
            Err(e) if e.is_transient()
        ));
        assert!(matches!(
            classify(413, with("RELAY_TOO_LARGE"), w),
            Ok(Sent::Done(Verdict::TooLarge))
        ));
        assert!(matches!(classify(429, none(), w), Ok(Sent::Busy(_))));
        assert!(matches!(
            classify(403, with("RELAY_NOT_ALLOWED"), w),
            Ok(Sent::Done(Verdict::Refused("RELAY_NOT_ALLOWED")))
        ));
    }

    /// A server that answers and closes before it has read the file, as a busy one does. The
    /// error's kind must say so even when every byte was already handed to the connection.
    #[tokio::test]
    async fn a_connection_closed_during_the_upload_is_a_cut_off() {
        use tokio::io::AsyncReadExt as _;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.expect("accept");
            let mut head = [0u8; 256];
            let _ = c.read(&mut head).await;
        });
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        // More than the sockets' buffers hold.
        let e = http
            .post(format!("http://{addr}/"))
            .body(vec![b'a'; 32 * 1024 * 1024])
            .send()
            .await
            .expect_err("closed");
        assert!(cut_off(&e), "{e:?}");
        server.await.expect("server");
        // Nobody listens there any more: no cut-off but a server that is away.
        let e = http
            .post(format!("http://{addr}/"))
            .body("a")
            .send()
            .await
            .expect_err("refused");
        assert!(!cut_off(&e) && e.is_connect(), "{e:?}");
    }

    #[test]
    fn busy_waits_grow_and_stay_capped() {
        let hint = Duration::from_secs(2);
        let w: Vec<f64> = (1..=8).map(|n| backoff(hint, n).as_secs_f64()).collect();
        assert!((1.6..=2.4).contains(&w[0]), "{w:?}");
        assert!((3.2..=4.8).contains(&w[1]), "{w:?}");
        assert!(w.iter().all(|s| *s <= 36.0), "{w:?}");
        assert!(w[7] >= 24.0, "{w:?}");
        assert!(
            BUSY_MAX > super::super::relay::TIMEOUT,
            "a slot always frees up in time"
        );
    }

    #[test]
    fn relay_needs_https() {
        let tls = crate::webhook::client_tls(None).expect("tls");
        let plain: Url = "http://s.example:8080".parse().expect("url");
        let e = Link::new(&plain, "t".into(), tls.clone(), Vec::new())
            .err()
            .expect("refused")
            .to_string();
        assert!(e.contains("AGENT_RELAY") && e.contains("https://"), "{e}");
        let secure: Url = "https://s.example:8080".parse().expect("url");
        assert!(Link::new(&secure, "t".into(), tls, Vec::new()).is_ok());
    }
}
