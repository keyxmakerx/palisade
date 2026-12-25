//! Extra signature sets (Sanesecurity, URLhaus, your own `.ndb` or YARA rules) for
//! clamd, with false-positive counts.
//!
//! Palisade embeds no YARA engine: clamd loads these files itself from its database
//! folder. Palisade downloads or takes an upload, checks the file ([`format`]),
//! keeps it in `DATA_DIR/signatures`, writes the enabled sets into `SIGNATURES_DIR`
//! (clamd's folder, shared with it), asks clamd to reload and proves with a marker
//! signature that clamd loaded them, putting the last good sets back when it did not
//! ([`install`]). Agents with `AGENT_SIGNATURES_DIR` fetch the same files over
//! their own link and install them the same way ([`agent`]).
//!
//! Rules an admin switches off are left out of the copy clamd gets; the kept set is
//! never edited. No `.ign2` is written: clamd matches those names across every
//! database, so a set could name a rule like an official one and switch both off.
//! Sets can only add detections: types that allow or ignore are refused.

pub mod agent;
pub mod fetch;
pub mod format;
pub mod install;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::db::now_ms;
use crate::db::sigsets::SigSet;
use install::{Applier, File, Generation};

/// Most sets one server keeps.
pub const MAX_SETS: i64 = 20;
/// Most rules switched off.
pub const MAX_IGNORES: usize = 1000;
const TICK: Duration = Duration::from_secs(300);
/// A download in the background or from a button waits at most this long.
/// How long a generation clamd refused waits before it is tried again.
const RETRY_FAILED_MS: i64 = 3_600_000;
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(330);
/// Agent downloads served at once; more are told to come back (503, Retry-After).
pub const MAX_DOWNLOADS: usize = 4;
/// What a busy server asks agents to wait, in seconds.
pub const BUSY_RETRY_SECS: u64 = 10;

/// A free set an admin can add with one click. Never added or turned on by itself.
#[derive(Debug, Clone, Copy)]
pub struct Preset {
    pub key: &'static str,
    pub name: &'static str,
    pub vendor: &'static str,
    pub url: &'static str,
}

/// Built-in presets: off until an admin adds and turns one on.
pub const PRESETS: [Preset; 5] = [
    Preset {
        key: "sanesecurity-phish",
        name: "Sanesecurity phishing",
        vendor: "sanesecurity",
        url: "https://mirror.rollernet.us/sanesecurity/phish.ndb",
    },
    Preset {
        key: "sanesecurity-scam",
        name: "Sanesecurity scam",
        vendor: "sanesecurity",
        url: "https://mirror.rollernet.us/sanesecurity/scam.ndb",
    },
    Preset {
        key: "sanesecurity-badmacro",
        name: "Sanesecurity bad macros",
        vendor: "sanesecurity",
        url: "https://mirror.rollernet.us/sanesecurity/badmacro.ndb",
    },
    Preset {
        key: "sanesecurity-rogue",
        name: "Sanesecurity malware hashes",
        vendor: "sanesecurity",
        url: "https://mirror.rollernet.us/sanesecurity/rogue.hdb",
    },
    Preset {
        key: "urlhaus",
        name: "URLhaus malware URLs",
        vendor: "abusech",
        url: "https://urlhaus.abuse.ch/downloads/urlhaus.ndb",
    },
];

pub fn preset(key: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.key == key)
}

/// A set's name: letters, digits, spaces, dots, dashes or underscores, up to 64.
pub fn valid_set_name(n: &str) -> bool {
    !n.trim().is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c))
}

/// The file list an agent fetches: the generation the server wants now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub hash: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

impl Manifest {
    pub fn of(g: &Generation) -> Self {
        Self {
            hash: g.hash.clone(),
            files: g
                .files
                .iter()
                .map(|f| ManifestFile {
                    name: f.name.clone(),
                    sha256: f.sha256.clone(),
                    bytes: f.bytes,
                })
                .collect(),
        }
    }
}

/// What an agent that opted in reports about its own clamd.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReport {
    /// The generation its clamd runs, confirmed by the marker.
    #[serde(default)]
    pub applied: Option<String>,
    /// The last attempt's problem; None when it worked.
    #[serde(default)]
    pub error: Option<String>,
    /// When it last tried (ms).
    #[serde(default)]
    pub at: i64,
}

impl AgentReport {
    /// Fields clipped to what the server keeps.
    pub fn cleaned(mut self) -> Self {
        let clip = |s: String, n: usize| s.chars().filter(|c| !c.is_control()).take(n).collect();
        self.applied = self
            .applied
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        self.error = self.error.map(|e| clip(e, 300));
        self
    }
}

/// The last apply on this server's clamd.
#[derive(Debug, Clone, Default)]
pub struct Status {
    /// The generation clamd confirmed last.
    pub applied: Option<String>,
    pub applied_at: Option<i64>,
    /// The last attempt and its problem, if it failed.
    pub tried_at: Option<i64>,
    pub error: Option<String>,
    pub error_since: Option<i64>,
    pub rolled_back: bool,
    /// The generation clamd refused last: not tried again for an hour unless something changes.
    pub failed: Option<String>,
}

/// Extra-signature state shared by the page, the background task and the agent routes.
#[derive(Default)]
pub struct Central {
    status: Mutex<Status>,
    /// What each agent that opted in last reported, by agent id (memory only).
    agents: Mutex<HashMap<i64, AgentReport>>,
    /// The generation the server wants, once built.
    current: Mutex<Option<Generation>>,
    wake: tokio::sync::Notify,
    /// One build or apply at a time.
    busy: tokio::sync::Mutex<()>,
    /// Detection names found in the set files: (key of the files, name to set id).
    names: Mutex<(String, HashMap<String, Option<i64>>)>,
    /// Copies without switched-off rules, by set id: (key of set and rules off, the file).
    filtered: Mutex<HashMap<i64, (String, Option<File>)>>,
    /// Agent downloads running now.
    downloads: Downloads,
}

/// A cap on agent downloads served at once.
pub struct Downloads(Arc<tokio::sync::Semaphore>);

impl Default for Downloads {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(MAX_DOWNLOADS)))
    }
}

impl Central {
    pub fn status(&self) -> Status {
        self.status.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// The hash of the generation the server wants, once known.
    pub fn current_hash(&self) -> Option<String> {
        self.current.lock().ok()?.as_ref().map(|g| g.hash.clone())
    }

    pub fn current(&self) -> Option<Generation> {
        self.current.lock().ok()?.clone()
    }

    /// Something changed (a set, an ignore): rebuild and apply soon.
    pub fn changed(&self) {
        self.wake.notify_one();
    }

    pub fn note_agent(&self, id: i64, r: AgentReport) {
        if let Ok(mut g) = self.agents.lock() {
            g.insert(id, r.cleaned());
        }
    }

    pub fn agent(&self, id: i64) -> Option<AgentReport> {
        self.agents.lock().ok()?.get(&id).cloned()
    }

    /// A download slot, if one is free.
    pub fn download_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.downloads.0.clone().try_acquire_owned().ok()
    }
}

/// `DATA_DIR/signatures`.
pub fn base(st: &AppState) -> PathBuf {
    st.cfg.data_dir.join("signatures")
}

/// Where a set's checked content is kept.
pub fn content_path(st: &AppState, s: &SigSet) -> PathBuf {
    base(st)
        .join("sets")
        .join(format!("set{}.{}", s.id, format::extension(&s.kind)))
}

/// A set's file name in clamd's folder.
pub fn file_name(s: &SigSet) -> String {
    format!(
        "{}set{}.{}",
        install::PREFIX,
        s.id,
        format::extension(&s.kind)
    )
}

/// The set id behind one of our file names.
pub fn set_of_file(name: &str) -> Option<i64> {
    name.strip_prefix(install::PREFIX)?
        .strip_prefix("set")?
        .split('.')
        .next()?
        .parse()
        .ok()
}

pub fn max_bytes(st: &AppState) -> u64 {
    st.cfg.signatures_max_mb.saturating_mul(1024 * 1024)
}

/// Keep checked content for set `s` and record it.
pub async fn store(st: &AppState, s: &SigSet, v: &format::Validated) -> Result<(), String> {
    let p = content_path(st, s);
    crate::agent::client::write_atomic(&p, &v.content, 0o600)
        .map_err(|e| format!("cannot keep the file in {}: {e}", p.display()))?;
    st.db
        .sigset_stored(
            s.id,
            &v.sha256,
            i64::try_from(v.content.len()).unwrap_or(i64::MAX),
            i64::try_from(v.rules).unwrap_or(i64::MAX),
            now_ms(),
        )
        .await
        .map_err(|_| "Service unavailable.".to_owned())?;
    Ok(())
}

/// Download and check a URL set; the old content stays when this fails.
pub async fn refresh(st: &AppState, s: &SigSet) -> Result<u64, String> {
    let Some(url) = s.url.as_deref() else {
        return Err("This set was uploaded; upload a new file instead.".into());
    };
    let max = max_bytes(st);
    let r = match tokio::time::timeout(
        FETCH_TIMEOUT,
        fetch::fetch(url, s.pin_sha256.as_deref(), max),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Err("The download took too long.".to_owned()),
    }
    .and_then(|body| format::validate(&s.kind, &body, max));
    match r {
        Ok(v) => {
            store(st, s, &v).await?;
            tracing::info!(event = "signatures.updated", set = %s.name, rules = v.rules, sha256 = %v.sha256, "extra signature set downloaded and checked");
            Ok(v.rules)
        }
        Err(e) => {
            let _ = st.db.sigset_failed(s.id, &e, now_ms()).await;
            tracing::warn!(event = "signatures.update_failed", set = %s.name, error = %e, "extra signature set not updated; the previous copy stays");
            Err(e)
        }
    }
}

/// The generation the server wants: every enabled set with content, each without the
/// rules switched off.
pub async fn build(st: &AppState) -> Result<Generation, String> {
    let sets = st
        .db
        .list_sigsets()
        .await
        .map_err(|_| "database unavailable".to_owned())?;
    // An ignore list from an older version is not used any more.
    let _ = std::fs::remove_file(base(st).join("sets").join(install::LEGACY_IGNORE_FILE));
    let mut off: Vec<String> = st
        .db
        .list_signature_ignores()
        .await
        .map_err(|_| "database unavailable".to_owned())?
        .into_iter()
        .map(|i| format::base_name(&i.signature).to_owned())
        .collect();
    off.sort();
    off.dedup();
    let off_key = format::sha256_hex(off.join("\n").as_bytes());
    let off: std::collections::HashSet<String> = off.into_iter().collect();
    let mut files = Vec::new();
    for s in sets.iter().filter(|s| s.enabled) {
        let (Some(sha), Some(bytes)) = (&s.content_sha256, s.content_bytes) else {
            continue;
        };
        let src = content_path(st, s);
        if !src.is_file() {
            tracing::warn!(event = "signatures.content_missing", set = %s.name, path = %src.display(), "the kept copy of this set is missing; it is left out until it downloads again");
            continue;
        }
        let whole = File {
            name: file_name(s),
            sha256: sha.clone(),
            bytes: u64::try_from(bytes).unwrap_or(0),
            src,
        };
        if off.is_empty() {
            files.push(whole);
            continue;
        }
        if let Some(f) = without_off(st, s, whole, &off, &off_key).await? {
            files.push(f);
        }
    }
    // Copies for sets no longer in use go.
    if let Ok(mut c) = st.sigsets.filtered.lock() {
        c.retain(|id, _| sets.iter().any(|s| s.id == *id && s.enabled));
    }
    let g = Generation::new(files);
    let moved = match st.sigsets.current.lock() {
        Ok(mut c) => {
            let moved = c.as_ref().is_some_and(|o| o.hash != g.hash);
            *c = Some(g.clone());
            moved
        }
        Err(_) => false,
    };
    // Agents waiting in a long poll hear about the new generation now, not in 25 s.
    if moved {
        st.agents.poke();
    }
    Ok(g)
}

/// Set `s`'s file for clamd without the rules in `off`: the kept file itself when none of
/// them is in it, a filtered copy otherwise, and None when no rule is left.
async fn without_off(
    st: &AppState,
    s: &SigSet,
    whole: File,
    off: &std::collections::HashSet<String>,
    off_key: &str,
) -> Result<Option<File>, String> {
    let key = format!("{}:{off_key}", whole.sha256);
    if let Ok(c) = st.sigsets.filtered.lock()
        && let Some((k, f)) = c.get(&s.id)
        && *k == key
        && f.as_ref().is_none_or(|f| f.src.is_file())
    {
        return Ok(f.clone());
    }
    let out_dir = base(st).join("out");
    let (kind, name, off) = (s.kind.clone(), s.name.clone(), off.clone());
    let dst = out_dir.join(&whole.name);
    let r = tokio::task::spawn_blocking(move || -> Result<Option<File>, String> {
        let body = std::fs::read(&whole.src)
            .map_err(|e| format!("cannot read {}: {e}", whole.src.display()))?;
        let f = format::without(&kind, &body, &off).map_err(|e| format!("{name}: {e}"))?;
        if !f.kept.is_empty() {
            tracing::warn!(event = "signatures.rule_kept", set = %name, rules = %f.kept.join(","), "these switched-off YARA rules stay: other rules in the set use them");
        }
        if f.dropped == 0 {
            let _ = std::fs::remove_file(&dst);
            return Ok(Some(whole));
        }
        if f.rules == 0 {
            let _ = std::fs::remove_file(&dst);
            tracing::info!(event = "signatures.set_all_off", set = %name, "every rule of this set is switched off; it is left out");
            return Ok(None);
        }
        install::private_dir(&out_dir).map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;
        crate::agent::client::write_atomic(&dst, &f.content, 0o600)
            .map_err(|e| format!("cannot write {}: {e}", dst.display()))?;
        Ok(Some(File {
            name: whole.name,
            sha256: format::sha256_hex(&f.content),
            bytes: f.content.len() as u64,
            src: dst,
        }))
    })
    .await
    .map_err(|_| "the filter task failed".to_owned())??;
    if let Ok(mut c) = st.sigsets.filtered.lock() {
        c.insert(s.id, (key, r.clone()));
    }
    Ok(r)
}

/// The installer for this server's clamd, when SIGNATURES_DIR is set.
pub async fn applier(st: &AppState) -> Option<Result<Applier, String>> {
    let dir = st.cfg.signatures_dir.clone()?;
    let eps = match st.db.list_endpoints().await {
        Ok(e) => e,
        Err(_) => return Some(Err("database unavailable".into())),
    };
    let ep = match st.cfg.signatures_endpoint.as_deref().map(str::trim) {
        Some(n) if !n.is_empty() => eps.into_iter().find(|e| e.name == n),
        _ => eps.into_iter().find(|e| e.is_default),
    };
    let Some(ep) = ep else {
        return Some(Err(
            "no clamd endpoint for SIGNATURES_ENDPOINT (or no default endpoint)".into(),
        ));
    };
    let ep = match ep.parsed() {
        Ok(p) => p,
        Err(e) => return Some(Err(format!("endpoint {}: {e}", ep.name))),
    };
    Some(Ok(Applier {
        dir,
        good: base(st).join("good"),
        clamd: st.clamd(ep),
        timeout: Duration::from_secs(st.cfg.signatures_reload_secs),
        every: Duration::from_secs(2),
    }))
}

/// Build the wanted generation and, with SIGNATURES_DIR, make this server's clamd run it.
/// With `check` false a generation already confirmed is not looked at again.
pub async fn sync(st: &AppState, check: bool) {
    let _busy = st.sigsets.busy.lock().await;
    let g = match build(st).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(event = "signatures.build_failed", error = %e, "could not put the extra signatures together");
            return;
        }
    };
    let Some(ap) = applier(st).await else {
        return;
    };
    let now = now_ms();
    let st_now = st.sigsets.status();
    if !check && st_now.applied.as_deref() == Some(g.hash.as_str()) && st_now.error.is_none() {
        return;
    }
    // Each try makes clamd reload everything twice; a set it refused waits an hour.
    if st_now.failed.as_deref() == Some(g.hash.as_str())
        && st_now.tried_at.is_some_and(|t| now - t < RETRY_FAILED_MS)
    {
        return;
    }
    let r = match ap {
        Ok(ap) => {
            if st_now.applied.as_deref() == Some(g.hash.as_str())
                && (g.is_empty() || ap.confirmed(&g.hash).await)
            {
                Ok(install::Outcome::Unchanged)
            } else {
                ap.apply(&g).await
            }
        }
        Err(e) => Err(install::ApplyError {
            reason: e,
            rolled_back: false,
        }),
    };
    let Ok(mut s) = st.sigsets.status.lock() else {
        return;
    };
    s.tried_at = Some(now);
    match r {
        Ok(o) => {
            if o == install::Outcome::Applied {
                tracing::info!(event = "signatures.applied", hash = %g.hash, files = g.files.len(), "clamd loaded the extra signatures");
            }
            s.applied = Some(g.hash.clone());
            s.applied_at = Some(now);
            s.error = None;
            s.error_since = None;
            s.rolled_back = false;
            s.failed = None;
        }
        Err(e) => {
            tracing::error!(event = "signatures.apply_failed", error = %e.reason, rolled_back = e.rolled_back, "clamd did not take the extra signatures");
            s.error = Some(e.reason);
            s.error_since.get_or_insert(now);
            s.rolled_back = e.rolled_back;
            // Only a generation clamd answered for and refused; an unreachable clamd is tried every round.
            s.failed = e.rolled_back.then(|| g.hash.clone());
        }
    }
}

/// URL sets that are due: enabled, and not downloaded for SIGNATURES_UPDATE_HOURS
/// (or one hour after a failure).
async fn refresh_due(st: &AppState) {
    let Ok(sets) = st.db.list_sigsets().await else {
        return;
    };
    let now = now_ms();
    let every = i64::try_from(st.live().signatures_update_hours)
        .unwrap_or(24)
        .saturating_mul(3_600_000);
    for s in sets.iter().filter(|s| s.enabled && s.url.is_some()) {
        let last_try = s.checked_at.unwrap_or(0);
        let due = match s.error {
            Some(_) => now - last_try >= 3_600_000,
            None => now - s.fetched_at.unwrap_or(0) >= every,
        };
        if due {
            let _ = refresh(st, s).await;
        }
    }
}

/// Download due sets and keep clamd in step, every few minutes and after each change.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        if let Some(dir) = &st.cfg.signatures_dir {
            install::remove_legacy(dir);
        }
        // Let clamd start first.
        tokio::time::sleep(Duration::from_secs(20)).await;
        loop {
            refresh_due(&st).await;
            sync(&st, true).await;
            let woke = tokio::time::timeout(TICK, st.sigsets.wake.notified())
                .await
                .is_ok();
            if woke {
                // Several clicks in a row make one apply.
                tokio::time::sleep(Duration::from_secs(1)).await;
                sync(&st, false).await;
            }
        }
    });
}

/// Which set each detection name (without `.UNOFFICIAL`) comes from, by reading the kept
/// files once per change of the sets. Names in no set map to None.
pub async fn attribute(
    st: &AppState,
    sets: &[SigSet],
    names: &[String],
) -> HashMap<String, Option<i64>> {
    let key: String = sets
        .iter()
        .map(|s| format!("{}:{};", s.id, s.content_sha256.as_deref().unwrap_or("")))
        .collect();
    let mut out = HashMap::new();
    let mut missing = Vec::new();
    if let Ok(c) = st.sigsets.names.lock() {
        for n in names {
            match c.1.get(n) {
                Some(v) if c.0 == key => {
                    out.insert(n.clone(), *v);
                }
                _ => missing.push(n.clone()),
            }
        }
    }
    if missing.is_empty() {
        return out;
    }
    let files: Vec<(i64, String, PathBuf)> = sets
        .iter()
        .map(|s| (s.id, s.kind.clone(), content_path(st, s)))
        .collect();
    let want: std::collections::HashSet<String> = missing.iter().cloned().collect();
    let found = tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        let mut found: HashMap<String, i64> = HashMap::new();
        for (id, kind, p) in files {
            if kind == "yara" {
                let Ok(text) = std::fs::read_to_string(&p) else {
                    continue;
                };
                for n in format::names_in(&kind, &text) {
                    if want.contains(&n) {
                        found.entry(n).or_insert(id);
                    }
                }
                continue;
            }
            let Ok(f) = std::fs::File::open(&p) else {
                continue;
            };
            for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
                if let Some(n) = format::names_in_line(&kind, &line)
                    && want.contains(&n)
                {
                    found.entry(n).or_insert(id);
                }
            }
        }
        found
    })
    .await
    .unwrap_or_default();
    if let Ok(mut c) = st.sigsets.names.lock() {
        if c.0 != key {
            *c = (key, HashMap::new());
        }
        for n in missing {
            let v = found.get(&n).copied();
            c.1.insert(n.clone(), v);
            out.insert(n, v);
        }
    }
    out
}

/// `GET /agent/v1/signatures` and `/agent/v1/signatures/files/{name}`, for agents.
pub fn agent_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/agent/v1/signatures", get(manifest))
        .route("/agent/v1/signatures/files/{name}", get(file))
}

async fn wanted(st: &AppState) -> Option<Generation> {
    match st.sigsets.current() {
        Some(g) => Some(g),
        None => {
            let _busy = st.sigsets.busy.lock().await;
            build(st).await.ok()
        }
    }
}

async fn manifest(State(st): State<Arc<AppState>>, c: crate::agent::Caller) -> Response {
    let Some(g) = wanted(&st).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "unavailable").into_response();
    };
    tracing::debug!(agent = %c.agent().name, hash = %g.hash, "agent asked for the extra signatures");
    (
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(Manifest::of(&g)),
    )
        .into_response()
}

async fn file(
    State(st): State<Arc<AppState>>,
    c: crate::agent::Caller,
    Path(name): Path<String>,
) -> Response {
    let Some(g) = wanted(&st).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "unavailable").into_response();
    };
    // Only files of the current generation, by exact name: never a path.
    let Some(f) = g.files.iter().find(|f| f.name == name) else {
        return (StatusCode::NOT_FOUND, "no such file").into_response();
    };
    // A new generation reaches every agent at once: serve a few, ask the rest to come back.
    let Some(slot) = st.sigsets.download_slot() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                (header::RETRY_AFTER, BUSY_RETRY_SECS.to_string()),
                (header::CACHE_CONTROL, "no-store".to_owned()),
            ],
            "busy",
        )
            .into_response();
    };
    let (src, sha) = (f.src.clone(), f.sha256.clone());
    // Hash the open file, then send that same file: a copy renamed into place meanwhile
    // does not mix in. The file is read in pieces, never held whole.
    let opened =
        tokio::task::spawn_blocking(move || -> std::io::Result<Option<(std::fs::File, u64)>> {
            use sha2::Digest;
            use std::io::{Read, Seek};
            let mut file = std::fs::File::open(&src)?;
            let mut h = sha2::Sha256::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut n: u64 = 0;
            loop {
                let k = file.read(&mut buf)?;
                if k == 0 {
                    break;
                }
                h.update(&buf[..k]);
                n += k as u64;
            }
            if format::hex(&h.finalize()) != sha {
                return Ok(None);
            }
            file.rewind()?;
            Ok(Some((file, n)))
        })
        .await;
    match opened {
        Ok(Ok(Some((file, n)))) => {
            tracing::info!(event = "signatures.agent_download", agent = %c.agent().name, file = %f.name, bytes = n, "agent fetched an extra signature file");
            (
                [
                    (header::CONTENT_TYPE, "application/octet-stream"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                axum::body::Body::new(FileBody {
                    file: tokio::fs::File::from_std(file),
                    left: n,
                    buf: vec![0u8; 64 * 1024],
                    _slot: slot,
                }),
            )
                .into_response()
        }
        // Changed under us: the agent asks again after the next poll.
        _ => (StatusCode::CONFLICT, "changed").into_response(),
    }
}

/// A file sent in pieces; holds its download slot until the last piece is out or the
/// agent hangs up.
struct FileBody {
    file: tokio::fs::File,
    left: u64,
    buf: Vec<u8>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl http_body::Body for FileBody {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        use std::task::Poll;
        use tokio::io::AsyncRead;
        let this = &mut *self;
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.left).map_or(this.buf.len(), |l| l.min(this.buf.len()));
        let mut rb = tokio::io::ReadBuf::new(&mut this.buf[..want]);
        match std::pin::Pin::new(&mut this.file).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Ok(())) => {
                let got = rb.filled();
                if got.is_empty() {
                    return Poll::Ready(Some(Err(std::io::ErrorKind::UnexpectedEof.into())));
                }
                this.left -= got.len() as u64;
                let chunk = axum::body::Bytes::copy_from_slice(got);
                Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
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

/// Protection-status input for one set.
#[derive(Debug, Clone)]
pub struct SetHealth {
    pub name: String,
    pub enabled: bool,
    pub error: Option<String>,
    pub error_since: Option<i64>,
}

pub fn health_of(sets: &[SigSet]) -> Vec<SetHealth> {
    sets.iter()
        .map(|s| SetHealth {
            name: s.name.clone(),
            enabled: s.enabled,
            error: s.error.clone(),
            error_since: s.error_since,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_files() {
        assert!(valid_set_name("Sanesecurity phishing"));
        assert!(valid_set_name("my_rules-2.v1"));
        assert!(!valid_set_name(""));
        assert!(!valid_set_name("   "));
        assert!(!valid_set_name("../etc"));
        assert!(!valid_set_name(&"a".repeat(65)));
        assert_eq!(set_of_file("palisade-set12.ndb"), Some(12));
        assert_eq!(set_of_file(install::LEGACY_IGNORE_FILE), None);
        for p in PRESETS {
            assert!(fetch::check_url(p.url).is_ok(), "{}", p.key);
            assert!(format::kind_from_name(p.url).is_some(), "{}", p.key);
            assert!(valid_set_name(p.name), "{}", p.key);
        }
    }

    #[test]
    fn agent_reports_are_clipped() {
        let r = AgentReport {
            applied: Some("not a hash".into()),
            error: Some(format!("bad\u{7}{}", "x".repeat(500))),
            at: 1,
        }
        .cleaned();
        assert_eq!(r.applied, None);
        assert_eq!(r.error.as_deref().map(str::len), Some(300));
    }
}
