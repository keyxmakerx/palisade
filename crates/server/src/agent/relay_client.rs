//! Relay mode (C5), agent side: with `AGENT_RELAY=true` this host has no clamd.
//! The agent still checks every path against its own SCAN_ROOTS, reads files
//! itself and streams each one over its pinned HTTPS link to the server, which
//! scans it with its clamd. Nothing is sent unless the server's last poll answer
//! said relay is allowed, and never over plain HTTP.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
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
use crate::outage::{ClamdHealth, Failed, with_retry};
use crate::scan;

/// Bytes read from a file and sent at a time.
pub const CHUNK: usize = 64 * 1024;
/// How long a file waits for a busy server before it is given up.
const BUSY_MAX: Duration = Duration::from_secs(10 * 60);
/// Entries one path scan keeps; the rest are counted in a note.
const MAX_ENTRIES: usize = 40_000;
/// Starts the message of a file skipped for its size, so the server can name the job.
pub const TOO_LARGE_MARK: &str = "RELAY_TOO_LARGE:";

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
}

enum Sent {
    Done(Verdict),
    Busy(Duration),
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

    /// The opened file is the regular file looked at (no symlink swapped in since), and it
    /// really lies inside SCAN_ROOTS (no folder on the way swapped for a symlink).
    async fn opened_inside(
        &self,
        path: &Path,
        f: &tokio::fs::File,
        looked: &std::fs::Metadata,
    ) -> bool {
        let Ok(m) = f.metadata().await else {
            return false;
        };
        if !m.is_file() {
            return false;
        }
        #[cfg(unix)]
        let real = {
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::io::AsRawFd;
            if m.dev() != looked.dev() || m.ino() != looked.ino() {
                return false;
            }
            tokio::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
                .await
                .ok()
        };
        #[cfg(not(unix))]
        let real: Option<PathBuf> = {
            let _ = looked;
            None
        };
        let real = match real {
            Some(r) if r.is_absolute() => r,
            _ => match tokio::fs::canonicalize(path).await {
                Ok(r) => r,
                Err(_) => return false,
            },
        };
        for root in &self.roots {
            if let Ok(r) = tokio::fs::canonicalize(root).await
                && real.starts_with(&r)
            {
                return true;
            }
        }
        false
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

    /// Relay one regular file. The caller has checked it against SCAN_ROOTS.
    pub async fn file(&self, path: &Path) -> Result<Verdict, clamd::Error> {
        let max = match self.allowed()? {
            Ok(m) => m,
            Err(code) => return Ok(Verdict::Refused(code)),
        };
        let started = Instant::now();
        loop {
            let meta = tokio::fs::symlink_metadata(path)
                .await
                .map_err(clamd::Error::Input)?;
            if !meta.is_file() {
                return Err(clamd::Error::Input(std::io::Error::other(
                    "not a regular file",
                )));
            }
            let len = meta.len();
            if len > max {
                return Ok(Verdict::TooLarge);
            }
            let permit = self.slots().acquire_owned().await;
            let f = tokio::fs::File::open(path)
                .await
                .map_err(clamd::Error::Input)?;
            if !self.opened_inside(path, &f, &meta).await {
                tracing::warn!(event = "relay.path_changed", path = %path.display(), "file changed to a link or left SCAN_ROOTS while it was opened; not sent");
                return Err(clamd::Error::Input(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "the file left SCAN_ROOTS while it was opened; not scanned",
                )));
            }
            let body = reqwest::Body::wrap(FileBody::new(f, len));
            let sent = self.send(len, body).await;
            drop(permit);
            match sent? {
                Sent::Done(v) => return Ok(v),
                Sent::Busy(_) if started.elapsed() > BUSY_MAX => {
                    return Ok(Verdict::Failed(scan::RELAY_BUSY));
                }
                Sent::Busy(wait) => tokio::time::sleep(wait).await,
            }
        }
    }

    /// Relay bytes held in memory (the EICAR self-test).
    pub async fn bytes(&self, data: &[u8]) -> Result<Verdict, clamd::Error> {
        if let Err(code) = self.allowed()? {
            return Ok(Verdict::Refused(code));
        }
        let started = Instant::now();
        loop {
            let permit = self.slots().acquire_owned().await;
            let sent = self
                .send(data.len() as u64, reqwest::Body::from(data.to_vec()))
                .await;
            drop(permit);
            match sent? {
                Sent::Done(v) => return Ok(v),
                Sent::Busy(_) if started.elapsed() > BUSY_MAX => {
                    return Ok(Verdict::Failed(scan::RELAY_BUSY));
                }
                Sent::Busy(wait) => tokio::time::sleep(wait).await,
            }
        }
    }

    async fn send(&self, len: u64, body: reqwest::Body) -> Result<Sent, clamd::Error> {
        let r = self
            .http
            .post(self.url.clone())
            .bearer_auth(&self.token)
            .header(RELAY_HEADER, RELAY_VERSION.to_string())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest::header::CONTENT_LENGTH, len.to_string())
            .body(body)
            .send()
            .await
            .map_err(|e| send_error(&e))?;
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
        let code = reply.code.as_deref().and_then(known);
        Ok(Sent::Done(match (status, code) {
            (200, _) => match reply.report {
                Some(rep) => Verdict::Report(rep.into_report()),
                None => Verdict::Failed(scan::SCAN_FAILED),
            },
            (413, _) => Verdict::TooLarge,
            (429, _) => return Ok(Sent::Busy(wait)),
            (403, Some(c @ (scan::RELAY_NOT_ALLOWED | scan::RELAY_PLAINTEXT))) => {
                Verdict::Refused(c)
            }
            (404 | 405 | 426, _) => Verdict::Refused(scan::RELAY_UNSUPPORTED),
            (503, Some(scan::CONFIGURATION_UNAVAILABLE)) => {
                Verdict::Refused(scan::CONFIGURATION_UNAVAILABLE)
            }
            // The server's clamd is down: wait and retry like a local outage.
            (503, Some(c)) if scan::is_unreachable(c) => return Err(unreachable(c)),
            // The upload broke off on the way: the network, not clamd, so not a clamd crash.
            (400, Some(scan::SCAN_FAILED)) => return Err(link_broke()),
            (502, Some(c)) => Verdict::Failed(c),
            // Token refused or agent disabled: the poll loop says why; wait like for a server outage.
            (401 | 403, _) => {
                return Err(clamd::Error::Connect(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )));
            }
            // A proxy or the server itself is in trouble.
            (500..=599, _) => return Err(link_broke()),
            _ => Verdict::Failed(scan::SCAN_FAILED),
        }))
    }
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

/// A failed request: reading the file is final, the network passes.
fn send_error(e: &reqwest::Error) -> clamd::Error {
    use std::io::{Error, ErrorKind};
    if e.is_body() {
        return clamd::Error::Input(Error::other(e.to_string()));
    }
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

/// A file sent in [`CHUNK`]-sized frames, exactly `len` bytes: never held whole in memory.
pub struct FileBody<R> {
    src: R,
    left: u64,
    buf: Box<[u8]>,
}

impl<R: AsyncRead + Unpin> FileBody<R> {
    pub fn new(src: R, len: u64) -> Self {
        Self {
            src,
            left: len,
            buf: vec![0u8; CHUNK].into_boxed_slice(),
        }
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
        match Pin::new(&mut this.src).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    // Shorter than when it was measured: never send a cut file as if whole.
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the file shrank while it was read",
                    ))));
                }
                this.left -= n as u64;
                Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::copy_from_slice(
                    rb.filled(),
                )))))
            }
        }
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

/// Walk `root` (a folder or one file) and relay each regular file. Symlinks,
/// devices and pipes are skipped, so the walk never leaves the checked root.
/// Fails with a reason code when relay is refused or the server stays away.
pub async fn scan_tree(
    link: &Link,
    health: &ClamdHealth,
    max_wait: Duration,
    root: &Path,
    excluded: &(dyn Fn(&str) -> bool + Send + Sync),
) -> Result<clamd::ScanReport, &'static str> {
    let mut rep = clamd::ScanReport::default();
    let mut dropped: u64 = 0;
    let mut stack: Vec<PathBuf> = Vec::new();
    let meta = tokio::fs::symlink_metadata(root)
        .await
        .map_err(|_| scan::PATH_MISSING)?;
    let mut files: Vec<PathBuf> = Vec::new();
    if meta.is_dir() {
        stack.push(root.to_path_buf());
    } else if meta.is_file() {
        files.push(root.to_path_buf());
    }
    let max = link.grant().map_or(0, |g| g.max_bytes);
    let mut note = |rep: &mut clamd::ScanReport, path: &Path, message: String| {
        if rep.errors.len() + rep.detections.len() < MAX_ENTRIES {
            rep.errors.push(clamd::FileError {
                path: path.to_string_lossy().into_owned(),
                message,
            });
        } else {
            dropped += 1;
        }
    };
    loop {
        for f in files.drain(..) {
            let key = f.to_string_lossy().into_owned();
            match relay_one(link, health, max_wait, &f).await {
                Ok(Verdict::Report(r)) => {
                    rep.ok += r.ok;
                    for mut d in r.detections {
                        if !d.is_limit_exceeded() {
                            tracing::warn!(event = "scan.detected", path = %key, signature = %d.signature, "malware detected (relayed)");
                        }
                        d.path.clone_from(&key);
                        rep.detections.push(d);
                    }
                    for e in r.errors {
                        note(&mut rep, &f, e.message);
                    }
                }
                Ok(Verdict::TooLarge) => note(&mut rep, &f, too_large(max)),
                Ok(Verdict::Refused(code)) => return Err(code),
                Ok(Verdict::Failed(code)) => {
                    let text = scan::reason_text(code);
                    note(
                        &mut rep,
                        &f,
                        if text.is_empty() { code } else { text }.to_owned(),
                    );
                }
                Err(Failed::GaveUp(reason)) => return Err(reason),
                // This file takes the server's clamd down: say so and go on with the rest.
                Err(Failed::Crashed) => note(
                    &mut rep,
                    &f,
                    scan::reason_text(scan::CLAMD_CRASHED).to_owned(),
                ),
                Err(Failed::Final(clamd::Error::StreamTooLarge(_))) => {
                    note(&mut rep, &f, too_large(max))
                }
                Err(Failed::Final(e)) => note(&mut rep, &f, e.to_string()),
            }
        }
        let Some(dir) = stack.pop() else {
            break;
        };
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(r) => r,
            Err(e) => {
                note(&mut rep, &dir, format!("Can't open directory: {e}"));
                continue;
            }
        };
        loop {
            let ent = match rd.next_entry().await {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(e) => {
                    note(&mut rep, &dir, format!("Can't read directory: {e}"));
                    break;
                }
            };
            let p = ent.path();
            if excluded(&p.to_string_lossy()) {
                continue;
            }
            // file_type does not follow symlinks.
            match ent.file_type().await {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(t) if t.is_file() => files.push(p),
                _ => {}
            }
        }
        files.sort();
    }
    if dropped > 0 {
        rep.errors.push(clamd::FileError {
            path: String::new(),
            message: format!("{dropped} more result line(s) were dropped by the agent."),
        });
    }
    Ok(rep)
}

fn ok(r: Report) -> ResultRequest {
    ResultRequest {
        report: Some(r),
        failure: None,
        quarantine: None,
    }
}

fn fail(code: &str) -> ResultRequest {
    ResultRequest {
        report: None,
        failure: Some(Failure {
            code: code.to_owned(),
        }),
        quarantine: None,
    }
}

/// A path scan on a relay host: the agent walks the tree and relays file by file.
pub async fn scan_path(
    link: &Link,
    health: &ClamdHealth,
    max_wait: Duration,
    real: &Path,
    job: &str,
    excluded: &(dyn Fn(&str) -> bool + Send + Sync),
) -> ResultRequest {
    match scan_tree(link, health, max_wait, real, excluded).await {
        Ok(rep) => {
            tracing::info!(event = "agent.scan_finished", job_id = %job, relay = true, files = rep.ok, detections = rep.detections.len(), errors = rep.errors.len(), "scan finished");
            ok(Report::from_clamd(rep))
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
        Ok(Err(e)) => fail(scan::reason_of(&e)),
        Err(_) => fail(scan::CLAMD_TIMEOUT),
    }
}

/// Whether relayed clamd still finds `real` infected, for a quarantine move.
pub async fn still_infected(link: &Link, real: &Path) -> Result<bool, ()> {
    match link.file(real).await {
        Ok(Verdict::Report(r)) => Ok(r.detections.iter().any(|d| !d.is_limit_exceeded())),
        _ => Err(()),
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
        let base = std::env::temp_dir().join(format!("palisade-rc-{}", crate::db::new_id()));
        let (root, out) = (base.join("root"), base.join("out"));
        std::fs::create_dir_all(root.join("d")).expect("mkdir");
        std::fs::create_dir_all(&out).expect("mkdir");
        std::fs::write(root.join("d/f"), b"in").expect("w");
        std::fs::write(out.join("f"), b"out").expect("w");
        let tls = crate::webhook::client_tls(None).expect("tls");
        let url: Url = "https://s.example".parse().expect("url");
        let link = Link::new(&url, "t".into(), tls, vec![root.clone()]).expect("link");
        let check = |p: PathBuf| {
            let link = &link;
            async move {
                let meta = tokio::fs::symlink_metadata(&p).await.expect("meta");
                let f = tokio::fs::File::open(&p).await.expect("open");
                link.opened_inside(&p, &f, &meta).await
            }
        };
        assert!(check(root.join("d/f")).await);
        // A folder on the way swapped for a link to outside: refused.
        std::fs::rename(root.join("d"), base.join("d-old")).expect("mv");
        std::os::unix::fs::symlink(&out, root.join("d")).expect("ln");
        assert!(!check(root.join("d/f")).await);
        // The file looked at is not the one opened: refused.
        let meta = tokio::fs::symlink_metadata(base.join("d-old/f"))
            .await
            .expect("meta");
        let f = tokio::fs::File::open(out.join("f")).await.expect("open");
        assert!(!link.opened_inside(&out.join("f"), &f, &meta).await);
        let _ = std::fs::remove_dir_all(&base);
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
