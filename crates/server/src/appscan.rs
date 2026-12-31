//! Shared clamd for apps: an optional listener that speaks the clamd protocol
//! (PING, VERSION, VERSIONCOMMANDS, INSTREAM), so self-hosted apps such as
//! Nextcloud, mailcow's rspamd or Paperless point at Palisade instead of at
//! clamd. Each stream goes straight on to the configured clamd in small chunks
//! (never to disk, never to a log), the app gets clamd's answer in clamd's own
//! format, and Palisade keeps one row per scan: app, time, size, verdict,
//! signature and duration.
//!
//! The clamd protocol has no authentication, so apps are told apart by the
//! address they connect from: each app lists its networks in Scanners > Apps.
//! A connection from anywhere else is closed without a word (fail closed).
//! Path scans (SCAN, CONTSCAN, MULTISCAN, ...) are refused: they would let an
//! app read any file clamd can see. The listener is off unless
//! `APP_CLAMD_LISTEN` is set, and belongs on a private network.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::app::AppState;
use crate::db::apps::{App, NewAppScan};
use crate::db::endpoints::Endpoint;
use crate::db::jobs::{self, NewJob, Outcome};
use crate::scan;

/// Job kind of an app's detection, so it shows on Detections, the dashboard and alerts.
pub const KIND: &str = "APP";
/// Most apps an admin may add.
pub const MAX_APPS: i64 = 100;
/// Most networks one app may list.
pub const MAX_SOURCES: usize = 32;
/// Widest network an app may list: an IPv4 /8, an IPv6 /32.
pub const MIN_V4_BITS: u8 = 8;
pub const MIN_V6_BITS: u8 = 32;
/// Per-app defaults for the add form.
pub const DEFAULT_MAX_FILE_MB: u64 = 100;
pub const DEFAULT_PER_MINUTE: u32 = 600;
pub const DEFAULT_CONNECTIONS: u32 = 4;

/// Time an app has to send its command once connected.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for the next bytes of a stream.
const IDLE: Duration = Duration::from_secs(60);
/// Longest one scan may take, upload and verdict together.
const STREAM_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Time to write a reply.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest command line read; clamd's own commands are far shorter.
const MAX_COMMAND: usize = 1024;
/// Bytes held between the app and clamd at most.
const WINDOW: usize = 64 * 1024;
/// How often the app list is read again (changes in the UI apply at once anyway).
const REFRESH: Duration = Duration::from_secs(60);
/// One log line per refused address at most this often.
const NOTE_EVERY: Duration = Duration::from_secs(600);
/// "Last seen" is written at most this often per app.
const TOUCH_EVERY_MS: i64 = 60_000;

/// clamd's own reply when a stream is over its limit; apps know it.
const SIZE_LIMIT: &str = "INSTREAM size limit exceeded. ERROR";
const COMMANDS: &str = "PING VERSION VERSIONCOMMANDS INSTREAM";

// ---- networks ----

/// IPv4-mapped IPv6 addresses (a dual-stack listener) are judged as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// One network an app connects from, stored masked (`172.18.0.0/16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    bits: u8,
}

fn mask(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

impl Net {
    /// Parse an address or CIDR. Networks wider than an IPv4 /8 or an IPv6 /32 are refused,
    /// so "anyone" can never be allowed by mistake.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (ip, bits) = match s.split_once('/') {
            Some((ip, b)) => (ip, Some(b)),
            None => (s, None),
        };
        let ip: IpAddr = ip
            .trim()
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or CIDR"))?;
        let ip = canonical(ip);
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|b| *b <= max)
                .ok_or_else(|| format!("{s:?} is not an IP address or CIDR"))?,
            None => max,
        };
        let min = if ip.is_ipv4() {
            MIN_V4_BITS
        } else {
            MIN_V6_BITS
        };
        if bits < min {
            return Err(format!(
                "{s:?} is too wide; list the app's own network (at most an IPv4 /{MIN_V4_BITS} or IPv6 /{MIN_V6_BITS})"
            ));
        }
        if ip.is_unspecified() {
            return Err(format!("{s:?} is not an address an app connects from"));
        }
        Ok(Self {
            addr: mask(ip, bits),
            bits,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.bits) == self.addr
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.bits == max {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.bits)
        }
    }
}

/// Parse an app's sources: one per line or comma. Each is checked and written back masked.
pub fn parse_sources(raw: &str) -> Result<Vec<Net>, String> {
    let mut out: Vec<Net> = Vec::new();
    for s in raw
        .split(['\n', ',', ' ', '\t', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let n = Net::parse(s)?;
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.is_empty() {
        return Err("List at least one address or network the app connects from.".into());
    }
    if out.len() > MAX_SOURCES {
        return Err(format!("At most {MAX_SOURCES} networks per app."));
    }
    Ok(out)
}

/// One app as the listener sees it.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    pub nets: Vec<Net>,
    pub max_bytes: u64,
    pub per_minute: u32,
    pub connections: u32,
    pub enabled: bool,
}

impl Rule {
    pub fn from_app(a: &App) -> Self {
        Self {
            id: a.id,
            name: a.name.clone(),
            // Stored values were checked on save; one that no longer parses matches nothing.
            nets: a
                .sources
                .iter()
                .filter_map(|s| Net::parse(s).ok())
                .collect(),
            max_bytes: a.max_file_mb.saturating_mul(1024 * 1024),
            per_minute: a.requests_per_minute,
            connections: a.max_connections.max(1),
            enabled: a.enabled,
        }
    }

    /// The most specific of this app's networks that holds `ip`, as its prefix length.
    fn best(&self, ip: IpAddr) -> Option<u8> {
        self.nets
            .iter()
            .filter(|n| n.contains(ip))
            .map(|n| n.bits)
            .max()
    }
}

/// The first host address of `n` (`172.18.0.1` in `172.18.0.0/16`) when `n` is
/// wider than an IPv4 /31 or IPv6 /127: on a Docker network that is the bridge
/// gateway, and docker-proxy forwards connections to published ports from it for
/// any client, so it never stands for the app.
pub fn gateway(n: &Net) -> Option<IpAddr> {
    if n.addr.is_loopback() {
        // 127.0.0.0/8 has no gateway; 127.0.0.1 is the host itself.
        return None;
    }
    match n.addr {
        // Masked, so the low bits are zero and adding one cannot overflow.
        IpAddr::V4(a) if n.bits < 31 => Some(IpAddr::V4((u32::from(a) | 1).into())),
        IpAddr::V6(a) if n.bits < 127 => Some(IpAddr::V6((u128::from(a) | 1).into())),
        _ => None,
    }
}

/// Who a connection comes from.
#[derive(Debug)]
pub enum Source<'a> {
    App(&'a Rule),
    /// The first address of the app's network (see [`gateway`]): refused unless
    /// some app lists that address alone.
    Gateway(&'a Rule),
    Unknown,
}

/// The app `ip` belongs to: the most specific network wins. Two apps listing the same
/// network are ambiguous, so neither is chosen. A disabled app still claims its
/// addresses, so turning it off never hands them to a wider app.
pub fn identify(rules: &[Rule], ip: IpAddr) -> Option<&Rule> {
    match source(rules, ip) {
        Source::App(r) => Some(r),
        Source::Gateway(_) | Source::Unknown => None,
    }
}

/// As [`identify`], telling a network's gateway address apart. An app that lists
/// the address alone wins as the most specific, so that is the way to allow it.
pub fn source(rules: &[Rule], ip: IpAddr) -> Source<'_> {
    let ip = canonical(ip);
    let mut best: Option<(&Rule, u8)> = None;
    let mut tie = false;
    for r in rules {
        let Some(bits) = r.best(ip) else { continue };
        match best {
            Some((_, b)) if bits < b => {}
            Some((_, b)) if bits == b => tie = true,
            _ => {
                best = Some((r, bits));
                tie = false;
            }
        }
    }
    match best {
        None => Source::Unknown,
        Some(_) if tie => Source::Unknown,
        Some((r, bits))
            if gateway(&Net {
                addr: mask(ip, bits),
                bits,
            }) == Some(ip) =>
        {
            Source::Gateway(r)
        }
        Some((r, _)) => Source::App(r),
    }
}

/// Addresses among `nets` that the listener refuses as a network's gateway: those
/// that no app (`apps`, or `nets` themselves) lists alone. Shown when saving.
pub fn gateways(nets: &[Net], apps: &[App]) -> Vec<IpAddr> {
    let alone = |ip: IpAddr| {
        let single = |n: &Net| n.addr == ip && n.bits == if ip.is_ipv4() { 32 } else { 128 };
        nets.iter().any(single)
            || apps
                .iter()
                .flat_map(|a| a.sources.iter().filter_map(|s| Net::parse(s).ok()))
                .any(|n| single(&n))
    };
    nets.iter()
        .filter_map(gateway)
        .filter(|g| !alone(*g))
        .collect()
}

/// Another app that lists one of `nets` already (same network, same width), if any.
pub fn clash<'a>(apps: &'a [App], nets: &[Net], except: Option<i64>) -> Option<(&'a str, Net)> {
    for a in apps.iter().filter(|a| Some(a.id) != except) {
        for s in &a.sources {
            if let Ok(n) = Net::parse(s)
                && nets.contains(&n)
            {
                return Some((a.name.as_str(), n));
            }
        }
    }
    None
}

/// App names: letters, digits, space, `.`, `_` and `-`, up to 64; shown in logs, alerts and metrics.
pub fn valid_name(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty()
        && n.chars().count() <= 64
        && n.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
}

// ---- shared state ----

/// One app's connection slots and request window.
struct Gate {
    size: u32,
    slots: Arc<Semaphore>,
    window: Mutex<(Instant, u32)>,
}

impl Gate {
    fn new(size: u32) -> Self {
        Self {
            size,
            slots: Arc::new(Semaphore::new(size.max(1) as usize)),
            window: Mutex::new((Instant::now(), 0)),
        }
    }

    /// Count one request; false when the app is over `per_minute` (0 is no limit).
    fn allow(&self, per_minute: u32) -> bool {
        if per_minute == 0 {
            return true;
        }
        let Ok(mut w) = self.window.lock() else {
            return false;
        };
        let now = Instant::now();
        if now.duration_since(w.0) >= Duration::from_secs(60) {
            *w = (now, 0);
        }
        w.1 = w.1.saturating_add(1);
        w.1 <= per_minute
    }
}

/// Scans per app since start, for metrics.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    pub verdicts: BTreeMap<&'static str, u64>,
    pub bytes: u64,
}

/// Listener state shared by every connection.
#[derive(Default)]
pub struct Apps {
    /// None until the list was read once: until then every connection is refused.
    rules: RwLock<Option<Arc<Vec<Rule>>>>,
    global: OnceLock<Arc<Semaphore>>,
    gates: Mutex<HashMap<i64, Arc<Gate>>>,
    counts: Mutex<BTreeMap<String, Counts>>,
    refused: Mutex<BTreeMap<&'static str, u64>>,
    noted: Mutex<HashMap<IpAddr, Instant>>,
    touched: Mutex<HashMap<i64, i64>>,
    bound: OnceLock<SocketAddr>,
}

impl Apps {
    fn global(&self, cfg: &crate::config::Config) -> Arc<Semaphore> {
        self.global
            .get_or_init(|| Arc::new(Semaphore::new(cfg.app_clamd_max_connections.max(1) as usize)))
            .clone()
    }

    fn rules(&self) -> Option<Arc<Vec<Rule>>> {
        self.rules.read().ok().and_then(|g| g.clone())
    }

    /// Read the app list again. On a database error the last good list stays.
    pub async fn reload(&self, db: &crate::db::Db) -> bool {
        match db.list_apps().await {
            Ok(apps) => {
                let rules: Vec<Rule> = apps.iter().map(Rule::from_app).collect();
                if let Ok(mut g) = self.gates.lock() {
                    g.retain(|id, gate| {
                        rules
                            .iter()
                            .any(|r| r.id == *id && r.connections == gate.size)
                    });
                }
                if let Ok(mut g) = self.rules.write() {
                    *g = Some(Arc::new(rules));
                }
                true
            }
            Err(e) => {
                tracing::warn!(event = "appscan.reload_failed", error = %e, "could not read the app list; keeping the last one");
                false
            }
        }
    }

    fn gate(&self, r: &Rule) -> Option<Arc<Gate>> {
        let mut g = self.gates.lock().ok()?;
        Some(
            g.entry(r.id)
                .or_insert_with(|| Arc::new(Gate::new(r.connections)))
                .clone(),
        )
    }

    fn refuse(&self, reason: &'static str) {
        if let Ok(mut g) = self.refused.lock() {
            *g.entry(reason).or_insert(0) += 1;
        }
    }

    /// Whether to log a refusal from `ip` now (once per address per few minutes).
    fn note(&self, ip: IpAddr) -> bool {
        let Ok(mut g) = self.noted.lock() else {
            return false;
        };
        let now = Instant::now();
        if g.len() >= 1000 {
            g.retain(|_, t| now.duration_since(*t) < NOTE_EVERY);
            if g.len() >= 1000 {
                return false;
            }
        }
        match g.get(&ip) {
            Some(t) if now.duration_since(*t) < NOTE_EVERY => false,
            _ => {
                g.insert(ip, now);
                true
            }
        }
    }

    fn counted(&self, app: &str, verdict: &'static str, bytes: u64) {
        if let Ok(mut g) = self.counts.lock() {
            let c = g.entry(app.to_owned()).or_default();
            *c.verdicts.entry(verdict).or_insert(0) += 1;
            c.bytes = c.bytes.saturating_add(bytes);
        }
    }

    /// Scans per app since start.
    pub fn counts(&self) -> BTreeMap<String, Counts> {
        self.counts.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Refusals by reason since start.
    pub fn refusals(&self) -> BTreeMap<&'static str, u64> {
        self.refused.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Where the listener is bound, once it is.
    pub fn bound(&self) -> Option<SocketAddr> {
        self.bound.get().copied()
    }

    /// Whether "last seen" is due to be written for `app` at `now`.
    fn touch_due(&self, app: i64, now: i64) -> bool {
        let Ok(mut g) = self.touched.lock() else {
            return false;
        };
        match g.get(&app) {
            Some(t) if now - *t < TOUCH_EVERY_MS => false,
            _ => {
                g.insert(app, now);
                true
            }
        }
    }

    /// Forget a removed app's slots and counters.
    pub fn forget(&self, id: i64, name: &str) {
        if let Ok(mut g) = self.gates.lock() {
            g.remove(&id);
        }
        if let Ok(mut g) = self.counts.lock() {
            g.remove(name);
        }
        if let Ok(mut g) = self.touched.lock() {
            g.remove(&id);
        }
    }
}

// ---- listener ----

/// Bind `APP_CLAMD_LISTEN`, if set. A port that cannot be opened stops the start.
pub async fn bind(cfg: &crate::config::Config) -> anyhow::Result<Option<TcpListener>> {
    let Some(addr) = cfg.app_clamd_listen else {
        return Ok(None);
    };
    TcpListener::bind(addr).await.map(Some).map_err(|e| {
        anyhow::anyhow!(
            "cannot open APP_CLAMD_LISTEN {addr} ({e}); free that port, pick another, or unset APP_CLAMD_LISTEN"
        )
    })
}

/// Serve the clamd protocol on `listener` until the process ends.
pub fn spawn_on(st: Arc<AppState>, listener: TcpListener) {
    if let Ok(a) = listener.local_addr() {
        let _ = st.apps.bound.set(a);
        tracing::info!(event = "appscan.listening", listen = %a, "shared clamd for apps is listening; only apps listed in Scanners > Apps are served");
    }
    let refresher = st.clone();
    tokio::spawn(async move {
        loop {
            refresher.apps.reload(&refresher.db).await;
            tokio::time::sleep(REFRESH).await;
        }
    });
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((sock, peer)) => {
                    let st = st.clone();
                    tokio::spawn(async move { handle(st, sock, peer).await });
                }
                Err(e) => {
                    tracing::warn!(event = "appscan.accept_failed", error = %e, "could not accept an app connection");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
}

/// How a command ended, and so how each reply must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Term {
    /// `z` prefix: NUL.
    Nul,
    /// `n` prefix or none: newline.
    Line,
}

impl Term {
    fn byte(self) -> u8 {
        match self {
            Term::Nul => 0,
            Term::Line => b'\n',
        }
    }
}

/// Read one command: `zCMD\0`, `nCMD\n` or the old bare `CMD\n`.
async fn read_command<R: AsyncRead + Unpin>(r: &mut R) -> Option<(Term, String)> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await.ok()?;
    let (term, mut raw) = match first[0] {
        b'z' => (Term::Nul, Vec::new()),
        b'n' => (Term::Line, Vec::new()),
        b => (Term::Line, vec![b]),
    };
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b).await.ok()?;
        if b[0] == term.byte() {
            break;
        }
        if raw.len() >= MAX_COMMAND {
            return None;
        }
        raw.push(b[0]);
    }
    let s = String::from_utf8_lossy(&raw);
    Some((term, s.trim_end_matches('\r').to_owned()))
}

async fn reply<W: AsyncWrite + Unpin>(w: &mut W, term: Term, lines: &[String]) {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l.as_bytes());
        out.push(term.byte());
    }
    let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
        w.write_all(&out).await?;
        w.flush().await
    })
    .await;
}

/// The endpoint app files go to: APP_CLAMD_ENDPOINT by name, else the default.
async fn endpoint(st: &AppState) -> Option<Endpoint> {
    match &st.cfg.app_clamd_endpoint {
        Some(name) if !name.trim().is_empty() => st
            .db
            .list_endpoints()
            .await
            .ok()?
            .into_iter()
            .find(|e| e.enabled && e.name == name.trim()),
        _ => st.db.default_endpoint().await.ok().flatten(),
    }
}

fn error_line(msg: &str) -> String {
    format!("Palisade: {msg} ERROR")
}

async fn handle(st: Arc<AppState>, sock: TcpStream, peer: SocketAddr) {
    let ip = canonical(peer.ip());
    let Some(rules) = st.apps.rules() else {
        st.apps.refuse("not_ready");
        return;
    };
    // Unknown addresses get no answer at all.
    let rule = match source(&rules, ip) {
        Source::App(r) => r.clone(),
        Source::Gateway(r) => {
            st.apps.refuse("gateway");
            if st.apps.note(ip) {
                tracing::warn!(event = "appscan.refused", app = %r.name, ip = %ip, reason = "gateway", "connection from the first address of an app's network, usually the Docker bridge gateway that forwards published ports for any client; closed (list the address alone if the app really connects from it)");
            }
            return;
        }
        Source::Unknown => {
            st.apps.refuse("unknown_source");
            if st.apps.note(ip) {
                tracing::warn!(event = "appscan.refused", ip = %ip, reason = "unknown_source", "connection from an address no app lists; closed (add the app in Scanners > Apps)");
            }
            return;
        }
    };
    if !rule.enabled {
        st.apps.refuse("disabled");
        if st.apps.note(ip) {
            tracing::warn!(event = "appscan.refused", app = %rule.name, ip = %ip, reason = "disabled", "connection from a disabled app; closed");
        }
        return;
    }
    let Ok(_all) = st.apps.global(&st.cfg).try_acquire_owned() else {
        st.apps.refuse("busy");
        if st.apps.note(ip) {
            tracing::warn!(event = "appscan.refused", app = %rule.name, ip = %ip, reason = "busy", max = st.cfg.app_clamd_max_connections, "too many app connections at once (APP_CLAMD_MAX_CONNECTIONS); closed");
        }
        return;
    };
    let Some(gate) = st.apps.gate(&rule) else {
        return;
    };
    let Ok(_mine) = gate.slots.clone().try_acquire_owned() else {
        st.apps.refuse("app_busy");
        if st.apps.note(ip) {
            tracing::warn!(event = "appscan.refused", app = %rule.name, ip = %ip, reason = "app_busy", max = rule.connections, "too many connections from this app at once; closed");
        }
        return;
    };
    let (rd, mut wr) = sock.into_split();
    let mut rd = BufReader::new(rd);
    let Ok(Some((term, cmd))) = tokio::time::timeout(COMMAND_TIMEOUT, read_command(&mut rd)).await
    else {
        return;
    };
    let now = crate::db::now_ms();
    if st.apps.touch_due(rule.id, now)
        && let Err(e) = st.db.touch_app(rule.id, &ip.to_string(), now).await
    {
        tracing::warn!(error = %e, app = %rule.name, "could not record when the app was last seen");
    }
    if !gate.allow(rule.per_minute) {
        st.apps.refuse("rate");
        if st.apps.note(ip) {
            tracing::warn!(event = "appscan.refused", app = %rule.name, ip = %ip, reason = "rate", per_minute = rule.per_minute, "app sends more requests per minute than allowed; refused");
        }
        reply(
            &mut wr,
            term,
            &[error_line(
                "too many requests from this app, try again later.",
            )],
        )
        .await;
        return;
    }
    let word = cmd.split_whitespace().next().unwrap_or("").to_owned();
    match word.as_str() {
        "PING" => {
            let r = match forward(&st, |c| async move {
                c.ping().await.map(|()| "PONG".to_owned())
            })
            .await
            {
                Ok(s) => s,
                Err(m) => error_line(m),
            };
            reply(&mut wr, term, &[r]).await;
        }
        "VERSION" | "VERSIONCOMMANDS" => {
            let r = match forward(&st, |c| async move { c.version().await }).await {
                Ok(v) if word == "VERSIONCOMMANDS" => format!("{v}| COMMANDS: {COMMANDS}"),
                Ok(v) => v,
                Err(m) => error_line(m),
            };
            reply(&mut wr, term, &[r]).await;
        }
        "INSTREAM" => {
            instream(&st, &rule, ip, term, &mut rd, &mut wr).await;
        }
        // Path scans would let an app read any file clamd can see; the rest is admin-only.
        "SCAN" | "CONTSCAN" | "MULTISCAN" | "ALLMATCHSCAN" | "FILDES" | "STATS" | "RELOAD"
        | "SHUTDOWN" | "IDSESSION" | "END" => {
            st.apps.refuse("command");
            tracing::info!(event = "appscan.command_refused", app = %rule.name, ip = %ip, command = %word, "clamd command not offered to apps; refused");
            reply(&mut wr, term, &["COMMAND UNAVAILABLE".to_owned()]).await;
        }
        _ => {
            st.apps.refuse("command");
            reply(&mut wr, term, &["UNKNOWN COMMAND".to_owned()]).await;
        }
    }
}

/// Run a short command on the app endpoint's clamd.
async fn forward<F, Fut>(st: &AppState, f: F) -> Result<String, &'static str>
where
    F: FnOnce(clamd::Client) -> Fut,
    Fut: std::future::Future<Output = Result<String, clamd::Error>>,
{
    let Some(ep) = endpoint(st).await else {
        return Err("no clamd endpoint is set up.");
    };
    let Ok(addr) = ep.parsed() else {
        return Err("the clamd endpoint address is invalid.");
    };
    match f(st.clamd(addr)).await {
        Ok(s) => {
            st.runner.health.answered(ep.id);
            Ok(s)
        }
        Err(e) => {
            tracing::warn!(event = "appscan.clamd_failed", endpoint = %ep.name, error = %e, "clamd did not answer an app's command");
            Err("clamd did not answer.")
        }
    }
}

/// What happened to one stream, for the reply and the record.
#[derive(Debug)]
struct Done {
    lines: Vec<String>,
    verdict: &'static str,
    code: Option<&'static str>,
    signature: Option<String>,
    report: Option<clamd::ScanReport>,
}

impl Done {
    fn error(line: String, code: &'static str) -> Self {
        Self {
            lines: vec![line],
            verdict: jobs::ERROR,
            code: Some(code),
            signature: None,
            report: None,
        }
    }
}

/// clamd's report in clamd's own words: what clamd itself would have answered.
fn report_lines(r: &clamd::ScanReport) -> Vec<String> {
    let mut v: Vec<String> = r
        .detections
        .iter()
        .map(|d| format!("{}: {} FOUND", d.path, d.signature))
        .collect();
    v.extend(
        r.errors
            .iter()
            .map(|e| format!("{}: {} ERROR", e.path, e.message)),
    );
    if v.is_empty() {
        v.push("stream: OK".to_owned());
    }
    v
}

/// Why reading the app's stream stopped early.
#[derive(Debug)]
enum FeedError {
    TooLarge,
    Stalled,
    Broken,
}

/// Read the app's INSTREAM chunks (4-byte big-endian length, then that many bytes,
/// until a zero length) into `w`, counting and hashing. Content is never kept.
async fn feed<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rd: &mut R,
    mut w: W,
    max: u64,
) -> Result<(u64, String), FeedError> {
    let mut hasher = Sha256::new();
    let mut sent: u64 = 0;
    let mut buf = vec![0u8; WINDOW];
    let mut clamd_gone = false;
    loop {
        let mut len = [0u8; 4];
        match tokio::time::timeout(IDLE, rd.read_exact(&mut len)).await {
            Err(_) => return Err(FeedError::Stalled),
            Ok(Err(_)) => return Err(FeedError::Broken),
            Ok(Ok(_)) => {}
        }
        let n = u64::from(u32::from_be_bytes(len));
        if n == 0 {
            break;
        }
        if sent.saturating_add(n) > max {
            return Err(FeedError::TooLarge);
        }
        let mut left = n;
        while left > 0 {
            let want = usize::try_from(left.min(WINDOW as u64)).unwrap_or(WINDOW);
            let got = match tokio::time::timeout(IDLE, rd.read(&mut buf[..want])).await {
                Err(_) => return Err(FeedError::Stalled),
                Ok(Err(_) | Ok(0)) => return Err(FeedError::Broken),
                Ok(Ok(g)) => g,
            };
            hasher.update(&buf[..got]);
            left -= got as u64;
            sent += got as u64;
            // clamd stopped reading (its own limit or an error); its reply says why.
            if !clamd_gone && w.write_all(&buf[..got]).await.is_err() {
                clamd_gone = true;
            }
        }
    }
    drop(w);
    Ok((sent, format!("{:x}", hasher.finalize())))
}

async fn instream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    st: &Arc<AppState>,
    rule: &Rule,
    ip: IpAddr,
    term: Term,
    rd: &mut R,
    wr: &mut W,
) {
    let started = Instant::now();
    let at = crate::db::now_ms();
    let max = rule.max_bytes.min(
        st.live()
            .clamd_max_stream_mb
            .max(1)
            .saturating_mul(1024 * 1024),
    );
    let mut size = 0u64;
    let mut sha = None;
    let mut ep_used: Option<Endpoint> = None;
    let done = match endpoint(st).await {
        None => Done::error(
            error_line("no clamd endpoint is set up."),
            scan::CONFIGURATION_UNAVAILABLE,
        ),
        Some(ep) => match (ep.parsed(), st.runner.health.outage(ep.id)) {
            (Err(_), _) => Done::error(
                error_line("the clamd endpoint address is invalid."),
                scan::CONFIGURATION_UNAVAILABLE,
            ),
            // Known down: answer at once instead of making the app wait for a timeout.
            (_, Some(o)) => Done::error(error_line("clamd is not reachable."), o.reason),
            (Ok(addr), None) => {
                let limits = clamd::Limits {
                    max_stream_bytes: max,
                    scan_timeout: st.live().clamd_scan_timeout().min(STREAM_TIMEOUT),
                    chunk_bytes: WINDOW,
                    ..clamd::Limits::default()
                };
                let client = clamd::Client::new(addr, limits);
                let r = tokio::time::timeout(STREAM_TIMEOUT, relay(st, &ep, &client, rd, max))
                    .await
                    .unwrap_or_else(|_| {
                        (
                            Done::error(error_line("the scan took too long."), scan::CLAMD_TIMEOUT),
                            0,
                            None,
                        )
                    });
                ep_used = Some(ep);
                size = r.1;
                sha = r.2;
                r.0
            }
        },
    };
    // The app gets its answer first; the records follow.
    reply(wr, term, &done.lines).await;
    let ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    record(st, rule, ip, at, size, ms, done, sha, ep_used).await;
}

/// Stream the app's data into clamd; returns the outcome, the bytes read and their SHA-256.
async fn relay<R: AsyncRead + Unpin>(
    st: &AppState,
    ep: &Endpoint,
    client: &clamd::Client,
    rd: &mut R,
    max: u64,
) -> (Done, u64, Option<String>) {
    let (w, r) = tokio::io::duplex(WINDOW);
    let fed = feed(rd, w, max);
    let scanned = client.instream(r);
    tokio::pin!(fed);
    tokio::pin!(scanned);
    let mut fed_result = None;
    let mut scan_result = None;
    // Read both to the end, but stop at once when the app's side fails: the scan then
    // saw a cut-off stream and its verdict must not be used.
    while fed_result.is_none() || scan_result.is_none() {
        tokio::select! {
            f = &mut fed, if fed_result.is_none() => {
                let failed = f.is_err();
                fed_result = Some(f);
                if failed {
                    break;
                }
            }
            s = &mut scanned, if scan_result.is_none() => {
                // clamd gave up before the app finished: only an error or a hit can be true.
                let early = fed_result.is_none();
                let stop = early && !matches!(&s, Ok(r) if !r.detections.is_empty());
                scan_result = Some(s);
                if stop {
                    break;
                }
            }
        }
    }
    let (size, sha) = match &fed_result {
        Some(Ok((n, h))) => (*n, Some(h.clone())),
        _ => (0, None),
    };
    let fed_ok = sha.is_some();
    let done = match (fed_result, scan_result) {
        (Some(Err(FeedError::TooLarge)), _) | (_, Some(Err(clamd::Error::StreamTooLarge(_)))) => {
            Done::error(SIZE_LIMIT.to_owned(), scan::LIMIT_EXCEEDED)
        }
        (Some(Err(FeedError::Stalled)), _) => {
            Done::error(error_line("the stream stalled."), scan::SCAN_FAILED)
        }
        (Some(Err(FeedError::Broken)), _) => {
            Done::error(error_line("the stream broke off."), scan::SCAN_FAILED)
        }
        (_, Some(Ok(report))) if !report.detections.is_empty() || fed_ok => {
            st.runner.health.answered(ep.id);
            let o = scan::outcome(report.clone());
            let signature = report
                .detections
                .iter()
                .find(|d| !d.is_limit_exceeded())
                .or_else(|| report.detections.first())
                .map(|d| d.signature.clone());
            Done {
                lines: report_lines(&report),
                verdict: o.verdict,
                code: o.error_code,
                signature,
                report: Some(report),
            }
        }
        (_, Some(Ok(_))) => Done::error(
            error_line("clamd answered before the stream ended."),
            scan::CLAMD_BAD_REPLY,
        ),
        (_, Some(Err(e))) => {
            let code = if e.is_transient() && crate::outage::connect_phase(&e) {
                st.runner.health.failed(ep.id, &e)
            } else if e.is_transient() {
                st.runner.health.reason(ep.id, &e)
            } else {
                if matches!(e, clamd::Error::Clamd(_) | clamd::Error::Protocol(_)) {
                    st.runner.health.answered(ep.id);
                }
                scan::reason_of(&e)
            };
            tracing::warn!(event = "appscan.clamd_failed", endpoint = %ep.name, reason = code, error = %e, "clamd did not scan an app's stream");
            let line = match e {
                clamd::Error::Clamd(m) => format!("{m} ERROR"),
                _ => error_line("clamd did not answer."),
            };
            Done::error(line, code)
        }
        (_, None) => Done::error(error_line("the scan did not finish."), scan::SCAN_FAILED),
    };
    (done, size, sha)
}

#[allow(clippy::too_many_arguments)]
async fn record(
    st: &Arc<AppState>,
    rule: &Rule,
    ip: IpAddr,
    at: i64,
    size: u64,
    ms: i64,
    done: Done,
    sha: Option<String>,
    ep: Option<Endpoint>,
) {
    st.apps.counted(&rule.name, done.verdict, size);
    let mut o = match &done.report {
        Some(r) => scan::outcome(r.clone()),
        None => Outcome {
            verdict: jobs::ERROR,
            error_code: done.code,
            error_message: done.lines.first().cloned(),
            ..Outcome::default()
        },
    };
    st.metrics.record_kind(KIND, &o, Some(ms as f64 / 1000.0));
    let mut job_id = None;
    if done.verdict == jobs::VIRUS_FOUND {
        // The file never had a name here; the detection carries the app's.
        let path = format!("app:{}", rule.name);
        o.detections = std::mem::take(&mut o.detections)
            .into_values()
            .map(|sigs| (path.clone(), sigs))
            .collect();
        for e in &mut o.errors {
            e.path = path.clone();
        }
        o.sha256 = sha;
        o.size_bytes = i64::try_from(size).ok();
        let by = format!("app:{}", rule.name);
        let ep_name = ep.as_ref().map_or("", |e| e.name.as_str()).to_owned();
        match st
            .db
            .create_job(NewJob {
                kind: KIND,
                target: &rule.name,
                endpoint_id: ep.as_ref().map(|e| e.id),
                schedule_id: None,
                agent_id: None,
                submitted_by: Some(&by),
                transport: "CLAMD",
                running: true,
                skip: None,
            })
            .await
        {
            Ok(job) => {
                scan::finish(st, &job, &ep_name, o).await;
                job_id = Some(job.id);
            }
            Err(e) => {
                // Logs are the alert path even when the database is down.
                tracing::error!(event = "scan.detected", kind = KIND, app = %rule.name, ip = %ip, signature = done.signature.as_deref().unwrap_or(""), error = %e, "malware detected in a file from an app; could not store it");
            }
        }
    } else if done.verdict == jobs::ERROR {
        tracing::warn!(event = "appscan.failed", app = %rule.name, ip = %ip, reason = done.code.unwrap_or(""), bytes = size, "an app's file was not scanned");
    } else {
        tracing::debug!(event = "appscan.scanned", app = %rule.name, bytes = size, ms, "app file scanned");
    }
    let row = NewAppScan {
        app_id: rule.id,
        at,
        size_bytes: i64::try_from(size).unwrap_or(i64::MAX),
        verdict: done.verdict,
        signature: done.signature.as_deref(),
        error_code: done.code,
        duration_ms: ms,
        job_id: job_id.as_deref(),
    };
    if let Err(e) = st.db.record_app_scan(&row).await {
        tracing::warn!(event = "appscan.store_failed", app = %rule.name, error = %e, "could not store an app's scan");
    }
}

// ---- metrics ----

/// Per-app series for `/metrics`.
pub(crate) fn metrics(st: &AppState, o: &mut crate::metrics::Out) {
    o.head(
        "clamav_app_listener_up",
        "gauge",
        "1 when the shared clamd listener for apps is on",
    );
    o.line(
        "clamav_app_listener_up",
        &[],
        if st.apps.bound().is_some() { "1" } else { "0" },
    );
    let counts = st.apps.counts();
    o.head(
        "clamav_app_scans_total",
        "counter",
        "Streams apps sent through the shared clamd listener, by app and verdict",
    );
    for (app, c) in &counts {
        for (v, n) in &c.verdicts {
            o.line(
                "clamav_app_scans_total",
                &[("app", app), ("verdict", &v.to_ascii_lowercase())],
                &n.to_string(),
            );
        }
    }
    o.head(
        "clamav_app_scan_bytes_total",
        "counter",
        "Bytes apps sent through the shared clamd listener",
    );
    for (app, c) in &counts {
        o.line(
            "clamav_app_scan_bytes_total",
            &[("app", app)],
            &c.bytes.to_string(),
        );
    }
    o.head(
        "clamav_app_refused_total",
        "counter",
        "App connections or requests refused, by reason",
    );
    for (r, n) in st.apps.refusals() {
        o.line("clamav_app_refused_total", &[("reason", r)], &n.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: i64, name: &str, nets: &[&str], enabled: bool) -> Rule {
        Rule {
            id,
            name: name.into(),
            nets: nets.iter().map(|n| Net::parse(n).expect("net")).collect(),
            max_bytes: 1024,
            per_minute: 10,
            connections: 1,
            enabled,
        }
    }

    #[test]
    fn networks_parse_masked_and_refuse_wide_ones() {
        assert_eq!(
            Net::parse("172.18.0.5/16").expect("net").to_string(),
            "172.18.0.0/16"
        );
        assert_eq!(Net::parse("10.0.0.7").expect("ip").to_string(), "10.0.0.7");
        assert_eq!(
            Net::parse("::ffff:10.1.2.3").expect("mapped").to_string(),
            "10.1.2.3"
        );
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "fd00::/8",
            "0.0.0.0",
            "::",
            "host",
            "10.0.0.0/33",
            "",
        ] {
            assert!(Net::parse(bad).is_err(), "{bad} must be refused");
        }
        let n = Net::parse("172.18.0.0/16").expect("net");
        assert!(n.contains("172.18.4.2".parse().expect("ip")));
        assert!(n.contains("::ffff:172.18.4.2".parse().expect("ip")));
        assert!(!n.contains("172.19.0.1".parse().expect("ip")));
        assert!(!n.contains("fd00::1".parse().expect("ip")));
        assert!(parse_sources("  \n").is_err());
        assert_eq!(
            parse_sources("10.0.0.1, 10.0.0.1\n172.18.0.0/16")
                .expect("list")
                .len(),
            2
        );
    }

    #[test]
    fn the_most_specific_network_names_the_app_and_ties_name_none() {
        let rules = vec![
            rule(1, "wide", &["172.18.0.0/16"], true),
            rule(2, "nextcloud", &["172.18.0.5"], true),
            rule(3, "off", &["10.9.0.0/24"], false),
            rule(4, "a", &["192.168.5.0/24"], true),
            rule(5, "b", &["192.168.5.0/24"], true),
        ];
        let who = |ip: &str| identify(&rules, ip.parse().expect("ip")).map(|r| r.name.as_str());
        assert_eq!(who("172.18.0.5"), Some("nextcloud"));
        assert_eq!(who("172.18.0.6"), Some("wide"));
        assert_eq!(
            who("10.9.0.2"),
            Some("off"),
            "disabled apps still claim their own"
        );
        assert_eq!(
            who("192.168.5.2"),
            None,
            "two apps with one network: neither"
        );
        assert_eq!(who("8.8.8.8"), None);
    }

    #[test]
    fn a_networks_gateway_address_is_not_the_app() {
        let mut rules = vec![
            rule(1, "wide", &["172.18.0.0/16"], true),
            rule(2, "v6", &["fd00:1::/64"], true),
            rule(3, "link", &["10.0.0.0/31"], true),
            rule(4, "host", &["192.168.1.1"], true),
        ];
        let src = |rules: &[Rule], ip: &str| match source(rules, ip.parse().expect("ip")) {
            Source::App(r) => format!("app {}", r.name),
            Source::Gateway(r) => format!("gateway {}", r.name),
            Source::Unknown => "unknown".into(),
        };
        // docker-proxy forwards published ports from the bridge gateway, for any client.
        assert_eq!(src(&rules, "172.18.0.1"), "gateway wide");
        assert_eq!(src(&rules, "::ffff:172.18.0.1"), "gateway wide");
        assert_eq!(src(&rules, "172.18.0.2"), "app wide");
        assert_eq!(src(&rules, "fd00:1::1"), "gateway v6");
        assert_eq!(src(&rules, "fd00:1::2"), "app v6");
        // A /31 (or /32), and loopback, have no gateway to tell apart.
        assert_eq!(src(&rules, "10.0.0.1"), "app link");
        assert_eq!(
            src(&[rule(6, "local", &["127.0.0.0/8"], true)], "127.0.0.1"),
            "app local"
        );
        assert_eq!(src(&rules, "192.168.1.1"), "app host");
        assert!(identify(&rules, "172.18.0.1".parse().expect("ip")).is_none());
        // Listed alone by an app, the address is that app's.
        rules.push(rule(5, "on-gateway", &["172.18.0.1"], true));
        assert_eq!(src(&rules, "172.18.0.1"), "app on-gateway");

        let nets =
            parse_sources("172.18.0.0/16, fd00:1::/64, 10.0.0.0/31, 192.168.1.1").expect("nets");
        let found = gateways(&nets, &[]);
        assert_eq!(
            found,
            vec![
                "172.18.0.1".parse::<IpAddr>().expect("ip"),
                "fd00:1::1".parse().expect("ip")
            ]
        );
        let with_gw = parse_sources("172.18.0.0/16, 172.18.0.1").expect("nets");
        assert!(gateways(&with_gw, &[]).is_empty());
        let other = App {
            id: 9,
            name: "gw".into(),
            sources: vec!["fd00:1::1".into()],
            max_file_mb: 1,
            requests_per_minute: 1,
            max_connections: 1,
            enabled: true,
            created_at: 0,
            created_by: None,
            last_seen_at: None,
            last_ip: None,
        };
        assert_eq!(gateways(&nets, &[other]).len(), 1);
    }

    #[test]
    fn names_are_plain() {
        assert!(valid_name("Nextcloud"));
        assert!(valid_name("mailcow rspamd-1.2_x"));
        assert!(!valid_name(""));
        assert!(!valid_name("a\"b"));
        assert!(!valid_name("a\nb"));
        assert!(!valid_name(&"x".repeat(65)));
    }

    #[test]
    fn the_request_window_counts_per_minute() {
        let g = Gate::new(1);
        assert!(g.allow(2) && g.allow(2));
        assert!(!g.allow(2));
        assert!(g.allow(0), "0 is no limit");
    }

    #[test]
    fn replies_read_like_clamd() {
        let ok = clamd::parse_scan(b"stream: OK\0", "stream").expect("ok");
        assert_eq!(report_lines(&ok), vec!["stream: OK"]);
        let hit =
            clamd::parse_scan(b"stream: Eicar-Test-Signature FOUND\0", "stream").expect("hit");
        assert_eq!(
            report_lines(&hit),
            vec!["stream: Eicar-Test-Signature FOUND"]
        );
    }

    #[tokio::test]
    async fn commands_end_as_their_prefix_says() {
        let mut r: &[u8] = b"zINSTREAM\0rest";
        assert_eq!(
            read_command(&mut r).await,
            Some((Term::Nul, "INSTREAM".into()))
        );
        assert_eq!(r, b"rest");
        let mut r: &[u8] = b"nPING\n";
        assert_eq!(
            read_command(&mut r).await,
            Some((Term::Line, "PING".into()))
        );
        let mut r: &[u8] = b"PING\r\n";
        assert_eq!(
            read_command(&mut r).await,
            Some((Term::Line, "PING".into()))
        );
        let long = vec![b'z'; MAX_COMMAND + 10];
        let mut r: &[u8] = &long;
        assert_eq!(read_command(&mut r).await, None);
        let mut r: &[u8] = b"zPING";
        assert_eq!(read_command(&mut r).await, None, "no terminator");
    }
}
