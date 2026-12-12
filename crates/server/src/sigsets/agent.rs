//! The agent side: a host that set AGENT_SIGNATURES_DIR installs the extra
//! signatures enabled on the server into its own clamd's folder.
//!
//! The server only says which generation it wants (a hash in the poll answer). The
//! agent fetches the file list and each file over its own pinned link, checks every
//! file's size and SHA-256 against the list and the list against the hash, checks
//! each file again as a signature file, and installs them with the same marker check
//! and rollback as the server. A host without AGENT_SIGNATURES_DIR fetches nothing.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use reqwest::Url;

use super::install::{self, Applier, File, Generation, IGNORE_FILE};
use super::{AgentReport, Manifest, format};
use crate::db::now_ms;

/// After a failure, try the same generation again after this long.
const RETRY: Duration = Duration::from_secs(600);
/// Check that clamd still runs the generation this often.
const RECHECK: Duration = Duration::from_secs(1800);
/// One file download, at most.
const FILE_TIMEOUT: Duration = Duration::from_secs(600);
/// Most files in one generation.
const MAX_FILES: usize = super::MAX_SETS as usize + 1;

/// How the agent reaches the server.
#[derive(Clone)]
pub struct Link {
    pub http: reqwest::Client,
    pub base: Url,
    pub token: String,
}

/// Extra signatures on this host.
pub struct Sync {
    link: Link,
    applier: Applier,
    staging: PathBuf,
    max: u64,
    want: tokio::sync::watch::Sender<Option<String>>,
    report: Mutex<AgentReport>,
}

impl Sync {
    pub fn new(
        link: Link,
        dir: PathBuf,
        clamd: clamd::Client,
        max_mb: u64,
        reload: Duration,
    ) -> Self {
        Self {
            link,
            staging: dir.join(".palisade-staging"),
            applier: Applier {
                good: dir.join(".palisade-good"),
                dir,
                clamd,
                timeout: reload,
                every: Duration::from_secs(2),
            },
            max: max_mb.saturating_mul(1024 * 1024),
            want: tokio::sync::watch::channel(None).0,
            report: Mutex::new(AgentReport::default()),
        }
    }

    /// The generation the server asked for in its last poll answer.
    pub fn want(&self, hash: Option<String>) {
        self.want.send_if_modified(|cur| {
            let changed = *cur != hash && hash.is_some();
            if changed {
                *cur = hash;
            }
            changed
        });
    }

    /// What to tell the server in the next poll.
    pub fn report(&self) -> AgentReport {
        self.report.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn url(&self, path: &str) -> Result<Url, String> {
        self.link
            .base
            .join(path)
            .map_err(|_| "AGENT_SERVER_URL is not usable".to_owned())
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, String> {
        let r = self
            .link
            .http
            .get(self.url(path)?)
            .bearer_auth(&self.link.token)
            .timeout(FILE_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("cannot reach the server: {}", e.without_url()))?;
        if !r.status().is_success() {
            return Err(format!("the server answered HTTP {}", r.status().as_u16()));
        }
        if r.content_length().is_some_and(|n| n > self.max) {
            return Err("a file is larger than SIGNATURES_MAX_MB on this host".into());
        }
        let mut r = r;
        let mut out = Vec::new();
        while let Some(c) = r
            .chunk()
            .await
            .map_err(|e| format!("the download broke off: {}", e.without_url()))?
        {
            super::fetch::push_capped(&mut out, &c, self.max)
                .map_err(|e| format!("{e} (SIGNATURES_MAX_MB on this host)"))?;
        }
        Ok(out)
    }

    /// Fetch, check and stage generation `hash`; then install it.
    async fn fetch(&self, hash: &str) -> Result<Generation, String> {
        let raw = self.get("agent/v1/signatures").await?;
        let m: Manifest = serde_json::from_slice(&raw)
            .map_err(|_| "the server's file list is not readable".to_owned())?;
        if m.hash != hash {
            return Err("the server changed its signatures meanwhile; trying again".into());
        }
        if m.files.len() > MAX_FILES {
            return Err("the server's file list is too long".into());
        }
        if install::hash_of(m.files.iter().map(|f| (f.name.as_str(), f.sha256.as_str()))) != m.hash
        {
            return Err("the server's file list does not match its hash".into());
        }
        install::shared_dir(&self.staging)
            .map_err(|e| format!("cannot create {}: {e}", self.staging.display()))?;
        let mut files = Vec::new();
        for f in &m.files {
            if !install::valid_file_name(&f.name) {
                return Err(format!("refused a file name from the server: {}", f.name));
            }
            let body = self
                .get(&format!("agent/v1/signatures/files/{}", f.name))
                .await?;
            if format::sha256_hex(&body) != f.sha256 || body.len() as u64 != f.bytes {
                return Err(format!("{} does not match the server's file list", f.name));
            }
            check(&f.name, &body, self.max)?;
            let src = self.staging.join(&f.name);
            crate::agent::client::write_atomic(&src, &body, 0o644)
                .map_err(|e| format!("cannot write {}: {e}", src.display()))?;
            files.push(File {
                name: f.name.clone(),
                sha256: f.sha256.clone(),
                bytes: f.bytes,
                src,
            });
        }
        Ok(Generation::new(files))
    }

    /// Make this host's clamd run `hash`, and remember how it went.
    pub async fn run_once(&self, hash: &str) -> Result<(), String> {
        let r = match self.fetch(hash).await {
            Ok(g) if g.hash == hash => self.applier.apply(&g).await.map(|_| ()).map_err(|e| {
                if e.rolled_back {
                    format!("{}; the previous signatures are back", e.reason)
                } else {
                    e.reason
                }
            }),
            Ok(_) => {
                Err("the downloaded files do not make up the generation the server named".into())
            }
            Err(e) => Err(e),
        };
        // Staged copies are not needed once installed or refused.
        let _ = std::fs::remove_dir_all(&self.staging);
        if let Ok(mut rep) = self.report.lock() {
            rep.at = now_ms();
            match &r {
                Ok(()) => {
                    rep.applied = Some(hash.to_owned());
                    rep.error = None;
                }
                Err(e) => rep.error = Some(e.clone()),
            }
        }
        match &r {
            Ok(()) => {
                tracing::info!(event = "signatures.applied", hash = %hash, "this host's clamd loaded the extra signatures from the server")
            }
            Err(e) => {
                tracing::warn!(event = "signatures.apply_failed", error = %e, "extra signatures from the server were not installed on this host")
            }
        }
        r
    }

    /// Follow the server's wishes until the agent stops.
    pub async fn run(self: std::sync::Arc<Self>) {
        let mut rx = self.want.subscribe();
        loop {
            let want = rx.borrow_and_update().clone();
            if let Some(h) = want {
                let done = self.report().applied.as_deref() == Some(h.as_str())
                    && self.applier.confirmed_or_empty(&h).await;
                let wait = if done {
                    RECHECK
                } else if self.run_once(&h).await.is_ok() {
                    RECHECK
                } else {
                    RETRY
                };
                let _ = tokio::time::timeout(wait, rx.changed()).await;
            } else if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Check a file from the server as the server did: by its type, or as an ignore list.
pub fn check(name: &str, body: &[u8], max: u64) -> Result<(), String> {
    if name == IGNORE_FILE {
        let text = std::str::from_utf8(body).map_err(|_| format!("{name} is not text"))?;
        let names: Vec<String> = text.lines().map(str::to_owned).collect();
        if names.len() > super::MAX_IGNORES * 2 || format::ign2(&names) != body {
            return Err(format!("{name} is not a list of signature names"));
        }
        return Ok(());
    }
    let kind = format::kind_from_name(name).ok_or_else(|| format!("{name}: type not accepted"))?;
    let v = format::validate(kind, body, max).map_err(|e| format!("{name}: {e}"))?;
    if v.content != body {
        return Err(format!("{name} is not in the form the server keeps"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_from_the_server_are_checked_again() {
        assert!(check("palisade-set1.ndb", b"Local.A:0:*:4142\n", 1 << 20).is_ok());
        assert!(
            check("palisade-set1.ndb", b"Local.A:0:*:4142\r\n", 1 << 20).is_err(),
            "not normalised"
        );
        assert!(check("palisade-set1.ndb", b"<html>\n", 1 << 20).is_err());
        assert!(check("palisade-set1.fp", b"x\n", 1 << 20).is_err());
        assert!(check(IGNORE_FILE, b"Local.A\n", 1 << 20).is_ok());
        assert!(check(IGNORE_FILE, b"Local A\n", 1 << 20).is_err());
        assert!(check(IGNORE_FILE, b"Palisade.Marker.x\n", 1 << 20).is_err());
    }
}
