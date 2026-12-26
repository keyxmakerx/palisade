//! The audit log beyond the database: forwarding to syslog (RFC 5424 over UDP,
//! TCP or TLS) and OTLP/HTTP (JSON logs), periodic hash-chain verification with
//! a health alert when it breaks, and the `palisade audit` command.
//!
//! Forwarding never blocks a request: each destination has a bounded queue,
//! and an event that does not fit is dropped and counted (`/metrics`). A worker
//! per destination sends in batches and retries with backoff. Every forwarded
//! event carries its row hash, and each verification (and each retention
//! checkpoint) sends the chain head, so an off-box copy can prove history.
//! Audit rows hold no secrets (the same rule as log lines); OTLP goes through
//! the webhook address checks.

use std::process::ExitCode;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::app::AppState;
use crate::config::{AuditAction, Config};
use crate::db::audit::{Anchor, AuditEntry, AuditSink, ChainedRow, Verification};
use crate::db::{Db, now_ms, redact_url};

/// Events waiting per destination before new ones are dropped.
pub const QUEUE: usize = 1000;
/// Events sent per OTLP request, or per syslog connection pass.
const BATCH: usize = 100;
/// Tries per batch before it is dropped (backoff 1, 2, 4, 8, 16 s between).
const ATTEMPTS: u32 = 6;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// First verification after start, then once a day.
const FIRST_VERIFY: Duration = Duration::from_secs(120);
const VERIFY_EVERY: Duration = Duration::from_secs(24 * 3600);
/// RFC 5424 facility: authpriv (security and authorization messages).
const FACILITY: u8 = 10;
/// The SD-ID of Palisade's structured data (32473 is the documentation enterprise number).
const SD_ID: &str = "palisade@32473";

// ---- destinations ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogUrl {
    pub proto: Proto,
    pub host: String,
    pub port: u16,
}

/// `udp://host[:514]`, `tcp://host[:514]` or `tls://host[:6514]`; nothing else.
pub fn parse_syslog_url(raw: &str) -> Result<SyslogUrl, String> {
    let u = url::Url::parse(raw.trim())
        .map_err(|_| "not a URL; use udp://host:514, tcp://host:514 or tls://host:6514")?;
    let (proto, default) = match u.scheme() {
        "udp" => (Proto::Udp, 514),
        "tcp" => (Proto::Tcp, 514),
        "tls" => (Proto::Tls, 6514),
        _ => return Err("the scheme must be udp://, tcp:// or tls://".into()),
    };
    if !u.username().is_empty() || u.password().is_some() {
        return Err("must not contain credentials".into());
    }
    if !matches!(u.path(), "" | "/") || u.query().is_some() || u.fragment().is_some() {
        return Err("must be only a host and a port".into());
    }
    let host = match u.host() {
        Some(url::Host::Domain(d)) if !d.is_empty() => d.to_owned(),
        Some(url::Host::Ipv4(a)) => a.to_string(),
        Some(url::Host::Ipv6(a)) => a.to_string(),
        _ => return Err("needs a host".into()),
    };
    Ok(SyslogUrl {
        proto,
        host,
        port: u.port().unwrap_or(default),
    })
}

/// Client TLS trusting only the certificates in `ca` (pinning), or the public roots.
fn syslog_tls(ca: Option<&std::path::Path>) -> anyhow::Result<rustls::ClientConfig> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let Some(p) = ca else {
        return crate::webhook::client_tls(None);
    };
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(p)
        .map_err(|e| anyhow::anyhow!("cannot read AUDIT_SYSLOG_CA_FILE {}: {e}", p.display()))?
    {
        let c = c.map_err(|e| anyhow::anyhow!("bad certificate in {}: {e}", p.display()))?;
        roots
            .add(c)
            .map_err(|e| anyhow::anyhow!("bad certificate in {}: {e}", p.display()))?;
    }
    if roots.is_empty() {
        anyhow::bail!("no certificates in AUDIT_SYSLOG_CA_FILE {}", p.display());
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow::anyhow!("TLS: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

/// The configured destinations, checked. An error names the setting and the fix.
pub struct Destinations {
    pub syslog: Option<(SyslogUrl, Option<Arc<rustls::ClientConfig>>)>,
    pub otlp: Option<crate::webhook::Target>,
}

impl Destinations {
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let syslog = match cfg.audit_syslog_url.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => {
                let u =
                    parse_syslog_url(raw).map_err(|e| anyhow::anyhow!("AUDIT_SYSLOG_URL: {e}"))?;
                if cfg.audit_syslog_ca_file.is_some() && u.proto != Proto::Tls {
                    anyhow::bail!("AUDIT_SYSLOG_CA_FILE is set but AUDIT_SYSLOG_URL is not tls://");
                }
                let tls = match u.proto {
                    Proto::Tls => Some(Arc::new(syslog_tls(cfg.audit_syslog_ca_file.as_deref())?)),
                    _ => None,
                };
                Some((u, tls))
            }
        };
        let otlp = match cfg.audit_otlp_url.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => {
                let token = match &cfg.audit_otlp_token_file {
                    Some(p) => Some(
                        crate::config::read_setting_file("AUDIT_OTLP_TOKEN_FILE", p)?
                            .trim()
                            .to_owned(),
                    ),
                    None => None,
                };
                let mut url = raw.to_owned();
                // A bare collector address gets the standard logs path.
                if let Ok(u) = url::Url::parse(raw)
                    && matches!(u.path(), "" | "/")
                    && u.query().is_none()
                {
                    url = format!("{}/v1/logs", raw.trim_end_matches('/'));
                }
                let policy = crate::webhook::Policy::from_config(cfg)?;
                Some(
                    crate::webhook::Target::build(
                        Some(crate::webhook::Format::Json),
                        &url,
                        token,
                        policy,
                    )
                    .map_err(|e| anyhow::anyhow!("AUDIT_OTLP_URL or AUDIT_OTLP_TOKEN_FILE: {e}"))?,
                )
            }
        };
        Ok(Self { syslog, otlp })
    }
}

// ---- formats ----

/// What goes out: a stored row, or a chain head or checkpoint.
#[derive(Debug, Clone)]
pub enum Item {
    Row(Arc<ChainedRow>),
    Anchor(Anchor),
}

fn warning(outcome: Option<&str>) -> bool {
    matches!(outcome, Some("FAILED" | "FAIL" | "DENIED" | "ALERT"))
}

/// An SD-PARAM value: `"`, `\` and `]` escaped (RFC 5424 section 6.3.3).
fn sd_value(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '"' | '\\' | ']') {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// One RFC 5424 message (without transport framing). Rows carry their id, sequence,
/// action, outcome and hashes as structured data and the whole row as JSON, so a
/// receiver can recompute the hash.
pub fn syslog_message(item: &Item, host: &str, pid: u32) -> String {
    match item {
        Item::Row(r) => {
            let sev = if warning(r.outcome.as_deref()) { 4 } else { 5 };
            format!(
                "<{}>1 {} {host} palisade {pid} audit [{SD_ID} id=\"{}\" seq=\"{}\" action=\"{}\" outcome=\"{}\" hash=\"{}\" prev=\"{}\"] {}",
                FACILITY * 8 + sev,
                crate::timefmt::rfc3339(r.at),
                r.id,
                r.seq,
                sd_value(&r.action),
                sd_value(r.outcome.as_deref().unwrap_or("")),
                r.hash,
                r.prev_hash,
                serde_json::to_string(r.as_ref()).unwrap_or_default()
            )
        }
        Item::Anchor(a) => {
            let sev = if a.status == "broken" { 4 } else { 5 };
            let broken = a
                .first_broken
                .map(|id| format!(" broken=\"{id}\""))
                .unwrap_or_default();
            format!(
                "<{}>1 {} {host} palisade {pid} audit-{} [{SD_ID} seq=\"{}\" hash=\"{}\" status=\"{}\"{broken}] audit chain {} {} {}",
                FACILITY * 8 + sev,
                crate::timefmt::rfc3339(a.at),
                a.kind,
                a.seq,
                a.hash,
                a.status,
                a.kind,
                a.seq,
                a.hash
            )
        }
    }
}

/// Octet-counting framing (RFC 6587, required for TLS by RFC 5425); UDP sends the message alone.
fn frame(proto: Proto, msg: &str) -> Vec<u8> {
    match proto {
        Proto::Udp => msg.as_bytes().to_vec(),
        Proto::Tcp | Proto::Tls => format!("{} {msg}", msg.len()).into_bytes(),
    }
}

fn kv(key: &str, v: Value) -> Value {
    json!({ "key": key, "value": v })
}

fn s(v: &str) -> Value {
    json!({ "stringValue": v })
}

/// OTLP JSON encodes 64-bit integers as strings.
fn int(v: i64) -> Value {
    json!({ "intValue": v.to_string() })
}

fn ns(ms: i64) -> String {
    (i128::from(ms) * 1_000_000).to_string()
}

fn otlp_record(item: &Item) -> Value {
    match item {
        Item::Row(r) => {
            let mut attrs = vec![
                kv("audit.id", int(r.id)),
                kv("audit.seq", int(r.seq)),
                kv("audit.at", int(r.at)),
                kv("audit.action", s(&r.action)),
            ];
            // Absent fields are left out, so absent and empty stay apart for the hash.
            for (k, v) in [
                ("audit.user", &r.user),
                ("audit.outcome", &r.outcome),
                ("audit.details", &r.details),
                ("audit.job_id", &r.job_id),
                ("audit.transport", &r.transport),
                ("audit.ip", &r.ip),
                ("audit.user_agent", &r.user_agent),
            ] {
                if let Some(v) = v {
                    attrs.push(kv(k, s(v)));
                }
            }
            if let Some(e) = r.endpoint_id {
                attrs.push(kv("audit.endpoint_id", int(e)));
            }
            attrs.push(kv("audit.prev_hash", s(&r.prev_hash)));
            attrs.push(kv("audit.hash", s(&r.hash)));
            let warn = warning(r.outcome.as_deref());
            json!({
                "timeUnixNano": ns(r.at),
                "observedTimeUnixNano": ns(now_ms()),
                "severityNumber": if warn { 13 } else { 9 },
                "severityText": if warn { "WARN" } else { "INFO" },
                "body": s(format!("{} {}", r.action, r.outcome.as_deref().unwrap_or("")).trim()),
                "attributes": attrs,
            })
        }
        Item::Anchor(a) => {
            let mut attrs = vec![
                kv("audit.anchor.kind", s(a.kind)),
                kv("audit.anchor.seq", int(a.seq)),
                kv("audit.anchor.hash", s(&a.hash)),
                kv("audit.anchor.status", s(a.status)),
            ];
            if let Some(id) = a.first_broken {
                attrs.push(kv("audit.anchor.first_broken", int(id)));
            }
            let warn = a.status == "broken";
            json!({
                "timeUnixNano": ns(a.at),
                "observedTimeUnixNano": ns(now_ms()),
                "severityNumber": if warn { 13 } else { 9 },
                "severityText": if warn { "WARN" } else { "INFO" },
                "body": s(&format!("audit chain {} {} {}", a.kind, a.seq, a.hash)),
                "attributes": attrs,
            })
        }
    }
}

/// An OTLP/HTTP JSON `ExportLogsServiceRequest` for `items`.
pub fn otlp_body(items: &[Item], host: &str) -> Value {
    let version = env!("CARGO_PKG_VERSION");
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [
                kv("service.name", s("palisade")),
                kv("service.version", s(version)),
                kv("host.name", s(host)),
            ]},
            "scopeLogs": [{
                "scope": { "name": "palisade.audit", "version": version },
                "logRecords": items.iter().map(otlp_record).collect::<Vec<_>>(),
            }],
        }]
    })
}

/// This machine's name for the syslog HOSTNAME field: printable ASCII, else `-`.
pub fn hostname() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .unwrap_or_default();
    let h = raw.trim();
    if h.is_empty() || h.len() > 255 || !h.bytes().all(|b| (33..=126).contains(&b)) {
        "-".to_owned()
    } else {
        h.to_owned()
    }
}

// ---- queues and workers ----

/// Counters for one destination.
#[derive(Default)]
pub struct Stats {
    pub sent: AtomicU64,
    /// Dropped because the queue was full.
    pub dropped_full: AtomicU64,
    /// Dropped after every retry failed.
    pub dropped_failed: AtomicU64,
    last_drop_log: AtomicI64,
    last_error: Mutex<Option<String>>,
}

impl Stats {
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    fn fail(&self, e: &str) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(e.to_owned());
        }
    }
}

/// One destination's queue.
pub struct Lane {
    /// `syslog` or `otlp`.
    pub name: &'static str,
    tx: mpsc::Sender<Item>,
    pub stats: Arc<Stats>,
}

impl Lane {
    fn push(&self, item: Item) {
        if self.tx.try_send(item).is_err() {
            let n = self.stats.dropped_full.fetch_add(1, Ordering::Relaxed) + 1;
            let now = now_ms();
            let last = self.stats.last_drop_log.load(Ordering::Relaxed);
            if now - last >= 60_000
                && self
                    .stats
                    .last_drop_log
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                tracing::warn!(
                    event = "audit.forward_dropped",
                    sink = self.name,
                    dropped = n,
                    "audit forwarding queue is full; events are dropped (they stay in the database)"
                );
            }
        }
    }

    /// Events waiting now.
    pub fn queued(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }
}

/// Every forwarding destination; set as the database's audit sink.
pub struct Forwarder {
    pub lanes: Vec<Lane>,
}

impl AuditSink for Forwarder {
    fn offer(&self, row: &ChainedRow) {
        let r = Arc::new(row.clone());
        for l in &self.lanes {
            l.push(Item::Row(r.clone()));
        }
    }

    fn anchor(&self, a: &Anchor) {
        for l in &self.lanes {
            l.push(Item::Anchor(a.clone()));
        }
    }
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_secs(1u64 << attempt.saturating_sub(1).min(4))
}

impl Forwarder {
    /// Start a worker per destination; `queue` events wait per destination at most.
    pub fn start(d: Destinations, host: String, queue: usize) -> Option<Arc<Self>> {
        let mut lanes = Vec::new();
        if let Some((url, tls)) = d.syslog {
            let (tx, rx) = mpsc::channel(queue.max(1));
            let stats = Arc::new(Stats::default());
            tokio::spawn(syslog_worker(url, tls, rx, stats.clone(), host.clone()));
            lanes.push(Lane {
                name: "syslog",
                tx,
                stats,
            });
        }
        if let Some(t) = d.otlp {
            let (tx, rx) = mpsc::channel(queue.max(1));
            let stats = Arc::new(Stats::default());
            tokio::spawn(otlp_worker(t, rx, stats.clone(), host));
            lanes.push(Lane {
                name: "otlp",
                tx,
                stats,
            });
        }
        (!lanes.is_empty()).then(|| Arc::new(Self { lanes }))
    }
}

/// Take one item, then whatever else is waiting, up to [`BATCH`].
async fn next_batch(rx: &mut mpsc::Receiver<Item>) -> Option<Vec<Item>> {
    let first = rx.recv().await?;
    let mut v = vec![first];
    while v.len() < BATCH {
        match rx.try_recv() {
            Ok(i) => v.push(i),
            Err(_) => break,
        }
    }
    Some(v)
}

enum Conn {
    Udp(UdpSocket),
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// The peer closed the connection (or sent something a syslog server never sends).
/// Reads through the TLS layer, so session tickets after the handshake are not data.
async fn peer_gone<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> bool {
    let mut b = [0u8; 1];
    // A zero timeout polls the read once: still pending means the connection is open.
    tokio::time::timeout(Duration::ZERO, s.read(&mut b))
        .await
        .is_ok()
}

async fn connect(url: &SyslogUrl, tls: Option<&Arc<rustls::ClientConfig>>) -> Result<Conn, String> {
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((url.host.as_str(), url.port)),
    )
    .await
    .map_err(|_| "DNS lookup timed out".to_owned())?
    .map_err(|e| format!("DNS lookup failed: {e}"))?
    .collect();
    let addr = *addrs.first().ok_or("host has no addresses")?;
    match url.proto {
        Proto::Udp => {
            let local: std::net::SocketAddr = if addr.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let s = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
            s.connect(addr).await.map_err(|e| e.to_string())?;
            Ok(Conn::Udp(s))
        }
        Proto::Tcp | Proto::Tls => {
            let s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| "connect timed out".to_owned())?
                .map_err(|e| e.to_string())?;
            let _ = s.set_nodelay(true);
            let Some(cfg) = tls else {
                return Ok(Conn::Tcp(s));
            };
            let name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|_| "not a valid TLS server name".to_owned())?;
            let t = tokio::time::timeout(
                CONNECT_TIMEOUT,
                tokio_rustls::TlsConnector::from(cfg.clone()).connect(name, s),
            )
            .await
            .map_err(|_| "TLS handshake timed out".to_owned())?
            .map_err(|e| format!("TLS: {e}"))?;
            Ok(Conn::Tls(Box::new(t)))
        }
    }
}

async fn send(conn: &mut Conn, data: &[u8]) -> Result<(), String> {
    let w = async {
        match conn {
            Conn::Udp(s) => s.send(data).await.map(|_| ()),
            Conn::Tcp(s) => {
                if peer_gone(s).await {
                    return Err(std::io::ErrorKind::ConnectionReset.into());
                }
                s.write_all(data).await
            }
            Conn::Tls(s) => {
                if peer_gone(s.as_mut()).await {
                    return Err(std::io::ErrorKind::ConnectionReset.into());
                }
                s.write_all(data).await?;
                s.flush().await
            }
        }
    };
    tokio::time::timeout(WRITE_TIMEOUT, w)
        .await
        .map_err(|_| "write timed out".to_owned())?
        .map_err(|e| e.to_string())
}

async fn syslog_worker(
    url: SyslogUrl,
    tls: Option<Arc<rustls::ClientConfig>>,
    mut rx: mpsc::Receiver<Item>,
    stats: Arc<Stats>,
    host: String,
) {
    let pid = std::process::id();
    let mut conn: Option<Conn> = None;
    while let Some(batch) = next_batch(&mut rx).await {
        let mut i = 0;
        let mut attempt = 0;
        while i < batch.len() {
            let data = frame(url.proto, &syslog_message(&batch[i], &host, pid));
            let r = match conn.as_mut() {
                Some(c) => send(c, &data).await,
                None => match connect(&url, tls.as_ref()).await {
                    Ok(mut c) => {
                        let r = send(&mut c, &data).await;
                        conn = Some(c);
                        r
                    }
                    Err(e) => Err(e),
                },
            };
            match r {
                Ok(()) => {
                    stats.sent.fetch_add(1, Ordering::Relaxed);
                    i += 1;
                    attempt = 0;
                }
                Err(e) => {
                    conn = None;
                    attempt += 1;
                    stats.fail(&e);
                    if attempt >= ATTEMPTS {
                        let n = (batch.len() - i) as u64;
                        stats.dropped_failed.fetch_add(n, Ordering::Relaxed);
                        tracing::warn!(event = "audit.forward_failed", sink = "syslog", host = %url.host, port = url.port, error = %e, dropped = n, "could not send audit events to syslog; dropped them (they stay in the database)");
                        break;
                    }
                    tokio::time::sleep(backoff(attempt)).await;
                }
            }
        }
    }
}

async fn otlp_worker(
    target: crate::webhook::Target,
    mut rx: mpsc::Receiver<Item>,
    stats: Arc<Stats>,
    host: String,
) {
    while let Some(batch) = next_batch(&mut rx).await {
        let body = otlp_body(&batch, &host);
        let mut attempt = 0;
        loop {
            match target.post_json(&body).await {
                Ok(_) => {
                    stats.sent.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    break;
                }
                Err(e) => {
                    attempt += 1;
                    stats.fail(&e);
                    // A client error other than 429 will not get better by retrying.
                    let final_answer = e.starts_with("HTTP 4") && e != "HTTP 429";
                    if final_answer || attempt >= ATTEMPTS {
                        stats
                            .dropped_failed
                            .fetch_add(batch.len() as u64, Ordering::Relaxed);
                        tracing::warn!(event = "audit.forward_failed", sink = "otlp", host = %target.host(), error = %e, dropped = batch.len(), "could not send audit events to the OTLP collector; dropped them (they stay in the database)");
                        break;
                    }
                    tokio::time::sleep(backoff(attempt)).await;
                }
            }
        }
    }
}

// ---- verification state ----

/// Audit state kept for the life of the process.
#[derive(Default)]
pub struct State {
    last: Mutex<Option<Verification>>,
    /// One verification at a time per instance.
    busy: tokio::sync::Mutex<()>,
    forwarder: OnceLock<Arc<Forwarder>>,
}

impl State {
    /// The latest verification on this instance.
    pub fn last(&self) -> Option<Verification> {
        self.last.lock().ok().and_then(|g| g.clone())
    }

    pub fn forwarder(&self) -> Option<&Arc<Forwarder>> {
        self.forwarder.get()
    }
}

/// Start forwarding as configured (none: nothing to do).
pub fn start(st: &AppState) -> anyhow::Result<()> {
    let mut d = Destinations::from_config(&st.cfg)?;
    if let Some(t) = &mut d.otlp {
        t.follow(st.notifier.policy());
    }
    let what: Vec<String> = [
        d.syslog
            .as_ref()
            .map(|(u, _)| format!("syslog {:?} {}:{}", u.proto, u.host, u.port)),
        d.otlp.as_ref().map(|t| format!("OTLP {}", t.host())),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Some(f) = Forwarder::start(d, hostname(), QUEUE) {
        st.db.set_audit_sink(f.clone());
        let _ = st.audit.forwarder.set(f);
        tracing::info!(event = "audit.forwarding", to = %what.join(", "), "forwarding audit events");
    }
    Ok(())
}

/// Verify the chain now, unless a verification is already running here (None).
/// Logs the result, keeps it for the UI and health alerts, and forwards the head.
pub async fn verify_now(st: &AppState) -> Option<Result<Verification, String>> {
    let _g = st.audit.busy.try_lock().ok()?;
    let v = match st.db.verify_audit_chain().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(event = "audit.verify_failed", error = %e, "could not read the audit log to verify it");
            return Some(Err(e.to_string()));
        }
    };
    if v.ok {
        tracing::info!(event = "audit.chain_ok", checked = v.checked, head_seq = v.head_seq, head = %v.head_hash, "audit log hash chain verified");
    } else {
        tracing::error!(
            event = "audit.chain_broken",
            row = v.first_broken.unwrap_or(0),
            reason = v.reason.as_deref().unwrap_or("-"),
            head_seq = v.head_seq,
            "audit log hash chain is broken: rows were changed, removed or reordered outside Palisade"
        );
    }
    if let Ok(mut g) = st.audit.last.lock() {
        *g = Some(v.clone());
    }
    if let Some(f) = st.audit.forwarder() {
        f.anchor(&Anchor {
            kind: "head",
            seq: v.head_seq,
            hash: v.head_hash.clone(),
            status: if v.ok { "ok" } else { "broken" },
            first_broken: v.first_broken,
            at: v.at,
        });
    }
    Some(Ok(v))
}

/// Verify a little after start, then once a day.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_VERIFY).await;
        loop {
            verify_now(&st).await;
            tokio::time::sleep(VERIFY_EVERY).await;
        }
    });
}

/// The health observation for the chain: bad while the last verification failed.
pub fn health_observation(st: &AppState) -> crate::health::Observation {
    let v = st.audit.last();
    let (row, reason) = v
        .as_ref()
        .map(|v| {
            (
                v.first_broken
                    .map(|id| format!(" at row {id}"))
                    .unwrap_or_default(),
                v.reason.clone().unwrap_or_default(),
            )
        })
        .unwrap_or_default();
    crate::health::Observation {
        key: "audit_chain".to_owned(),
        bad: v.map(|v| !v.ok),
        subject: "audit log".to_owned(),
        problem: format!(
            "The audit log hash chain is broken{row}: {reason}. Rows were changed, removed or reordered outside Palisade; see Activity > Audit log."
        ),
        recovery: "The audit log hash chain verifies again.".to_owned(),
    }
}

/// Series for `/metrics`.
pub(crate) fn metrics(st: &AppState, o: &mut crate::metrics::Out) {
    let lanes: &[Lane] = st.audit.forwarder().map_or(&[], |f| f.lanes.as_slice());
    o.head(
        "clamav_audit_forward_queued",
        "gauge",
        "Audit events waiting to be forwarded",
    );
    for l in lanes {
        o.line(
            "clamav_audit_forward_queued",
            &[("sink", l.name)],
            &l.queued().to_string(),
        );
    }
    o.head(
        "clamav_audit_forward_sent_total",
        "counter",
        "Audit events and chain anchors forwarded",
    );
    for l in lanes {
        o.line(
            "clamav_audit_forward_sent_total",
            &[("sink", l.name)],
            &l.stats.sent.load(Ordering::Relaxed).to_string(),
        );
    }
    o.head(
        "clamav_audit_forward_dropped_total",
        "counter",
        "Audit events not forwarded: queue full or every retry failed",
    );
    for l in lanes {
        for (reason, n) in [
            ("queue_full", &l.stats.dropped_full),
            ("send_failed", &l.stats.dropped_failed),
        ] {
            o.line(
                "clamav_audit_forward_dropped_total",
                &[("sink", l.name), ("reason", reason)],
                &n.load(Ordering::Relaxed).to_string(),
            );
        }
    }
    o.head(
        "clamav_audit_chain_ok",
        "gauge",
        "1 when the last audit hash chain verification passed, 0 when broken, -1 before the first",
    );
    let v = match st.audit.last() {
        Some(v) if v.ok => "1",
        Some(_) => "0",
        None => "-1",
    };
    o.line("clamav_audit_chain_ok", &[], v);
}

// ---- `palisade audit` ----

/// Read-only database URL: SQLite opened with `mode=ro`, so a copy is never changed.
fn read_only(url: &str) -> String {
    if url.starts_with("sqlite:") && !url.contains("mode=") && !url.contains(":memory:") {
        let sep = if url.contains('?') { '&' } else { '?' };
        format!("{url}{sep}mode=ro")
    } else {
        url.to_owned()
    }
}

fn print_verification(v: &Verification) {
    if v.ok {
        println!(
            "OK: {} chained event(s) verified ({} older event(s) not covered by the chain).",
            v.checked, v.unchecked
        );
    } else {
        match v.first_broken {
            Some(id) => println!("BROKEN at row {id}: {}", v.reason.as_deref().unwrap_or("")),
            None => println!("BROKEN: {}", v.reason.as_deref().unwrap_or("")),
        }
        println!(
            "{} event(s) before it verified. Compare with a forwarded copy (syslog, OTLP) or a backup to see what changed.",
            v.checked
        );
    }
    println!("Chain head: sequence {} hash {}", v.head_seq, v.head_hash);
}

/// `palisade audit verify` and `palisade audit reanchor`.
pub async fn cli(cfg: &Config, action: AuditAction) -> ExitCode {
    let url = match cfg.database_url() {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{e:#}");
            return ExitCode::from(2);
        }
    };
    match action {
        AuditAction::Verify => {
            let db = match Db::connect(&read_only(&url), 1).await {
                Ok(db) => db,
                Err(e) => {
                    eprintln!("cannot open the database {}: {e}", redact_url(&url));
                    return ExitCode::from(2);
                }
            };
            let r = db.verify_audit_chain().await;
            db.close().await;
            match r {
                Ok(v) => {
                    print_verification(&v);
                    if v.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!(
                        "cannot read the audit log in {} ({e}); a database from before the hash chain (migration 0012) has none",
                        redact_url(&url)
                    );
                    ExitCode::from(2)
                }
            }
        }
        AuditAction::Reanchor => {
            let db = match crate::backup::open_db(cfg, 1).await {
                Ok(db) => db,
                Err(e) => {
                    eprintln!("cannot open the database {}: {e:#}", redact_url(&url));
                    return ExitCode::from(2);
                }
            };
            let code = reanchor(&db).await;
            db.close().await;
            code
        }
    }
}

async fn reanchor(db: &Db) -> ExitCode {
    let v = match db.verify_audit_chain().await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("cannot read the audit log: {e}");
            return ExitCode::from(2);
        }
    };
    if v.ok {
        print_verification(&v);
        println!("The chain is intact; nothing to re-anchor.");
        return ExitCode::SUCCESS;
    }
    print_verification(&v);
    let a = match db.reanchor_audit_chain().await {
        Ok(a) => a,
        Err(e) => {
            eprintln!("re-anchor failed: {e}");
            return ExitCode::from(2);
        }
    };
    let what = format!(
        "chain was broken at row {} ({}); verification now starts after the newest row, from sequence {} hash {}",
        v.first_broken
            .map_or_else(|| "-".to_owned(), |id| id.to_string()),
        v.reason.as_deref().unwrap_or(""),
        a.seq,
        a.hash
    );
    tracing::warn!(event = "audit.reanchored", "{what}");
    db.audit(AuditEntry {
        action: "AUDIT_REANCHOR",
        outcome: "OK",
        details: Some(what),
        transport: Some("CLI"),
        ..Default::default()
    })
    .await;
    println!(
        "Re-anchored. Older events stay in the database but are no longer verified; keep the output above with your records."
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_urls() {
        let u = parse_syslog_url("udp://logs.lan").expect("udp");
        assert_eq!(
            (u.proto, u.host.as_str(), u.port),
            (Proto::Udp, "logs.lan", 514)
        );
        let u = parse_syslog_url("tls://[2001:db8::1]:6515").expect("tls");
        assert_eq!(
            (u.proto, u.host.as_str(), u.port),
            (Proto::Tls, "2001:db8::1", 6515)
        );
        assert_eq!(parse_syslog_url("tcp://10.0.0.5").expect("tcp").port, 514);
        assert_eq!(parse_syslog_url("tls://h").expect("tls").port, 6514);
        for bad in [
            "http://h",
            "udp://",
            "udp://u:p@h",
            "tcp://h/path",
            "tcp://h?x=1",
            "h:514",
        ] {
            assert!(parse_syslog_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sd_values_are_escaped() {
        assert_eq!(sd_value(r#"a"b\c]d"#), r#"a\"b\\c\]d"#);
    }

    #[test]
    fn framing() {
        assert_eq!(frame(Proto::Udp, "abc"), b"abc");
        assert_eq!(frame(Proto::Tcp, "abc"), b"3 abc");
        assert_eq!(frame(Proto::Tls, "é"), "2 é".as_bytes());
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(2), Duration::from_secs(2));
        assert_eq!(backoff(5), Duration::from_secs(16));
        assert_eq!(backoff(9), Duration::from_secs(16));
    }

    #[test]
    fn read_only_urls() {
        assert_eq!(read_only("sqlite:///d/p.db"), "sqlite:///d/p.db?mode=ro");
        assert_eq!(
            read_only("sqlite:///d/p.db?x=1"),
            "sqlite:///d/p.db?x=1&mode=ro"
        );
        assert_eq!(read_only("postgres://h/db"), "postgres://h/db");
    }
}
