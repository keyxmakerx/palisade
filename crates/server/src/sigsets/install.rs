//! Installing a set of signature files into clamd's database folder, and proving
//! that clamd loaded them.
//!
//! Each file is written next to its final name and renamed into place, so clamd
//! never reads half a file. Palisade only ever touches files named `palisade-*`.
//! After a RELOAD, a marker signature made for this exact generation must match a
//! marker file streamed to clamd: only then is the generation kept as the last good
//! one. If clamd does not load it in time (a broken file, a clamd that cannot read
//! the folder), the last good generation is put back and clamd reloads that.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::format::{RESERVED_PREFIX, sha256_hex};

/// Every file Palisade writes into clamd's folder starts with this.
pub const PREFIX: &str = "palisade-";
/// The switched-off rules.
pub const IGNORE_FILE: &str = "palisade-ignore.ign2";
/// The load marker of the current generation.
pub const MARKER_FILE: &str = "palisade-marker.hsb";

/// One file of a generation: its name in clamd's folder, where its bytes are now, and their hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
    pub src: PathBuf,
}

/// The files that should be in clamd's folder, and a hash that names them all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Generation {
    pub files: Vec<File>,
    pub hash: String,
}

/// Whether `name` is one Palisade may write: `palisade-` plus letters, digits, `-`
/// and `_`, and one known extension.
pub fn valid_file_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((stem, ext)) = rest.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && stem.len() <= 64
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && (super::format::known_kind(ext).is_some() || ext == "ign2")
        && name != MARKER_FILE
}

/// The hash of a list of (name, sha256): the same on the server and every agent.
pub fn hash_of<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut lines: Vec<String> = files
        .into_iter()
        .map(|(n, h)| format!("{n}\t{h}\n"))
        .collect();
    lines.sort();
    sha256_hex(lines.concat().as_bytes())
}

impl Generation {
    pub fn new(mut files: Vec<File>) -> Self {
        files.sort_by(|a, b| a.name.cmp(&b.name));
        files.dedup_by(|a, b| a.name == b.name);
        let hash = hash_of(files.iter().map(|f| (f.name.as_str(), f.sha256.as_str())));
        Self { files, hash }
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// No files at all: Palisade's files leave clamd's folder.
    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    /// The marker's detection name, the bytes that match it, and its `.hsb` line.
    pub fn marker(&self) -> (String, Vec<u8>, String) {
        marker(&self.hash)
    }

    /// Read a folder of files kept by [`Applier::apply`] as the last good generation.
    pub fn from_dir(dir: &Path) -> std::io::Result<Self> {
        let mut files = Vec::new();
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new(files)),
            Err(e) => return Err(e),
        };
        for e in rd {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !valid_file_name(&name) || !e.file_type()?.is_file() {
                continue;
            }
            let bytes = std::fs::read(e.path())?;
            files.push(File {
                name,
                sha256: sha256_hex(&bytes),
                bytes: bytes.len() as u64,
                src: e.path(),
            });
        }
        Ok(Self::new(files))
    }
}

/// The marker of generation `hash`: a SHA-256 hash signature that matches only the
/// marker bytes, which no real file holds.
pub fn marker(hash: &str) -> (String, Vec<u8>, String) {
    let name = format!("{RESERVED_PREFIX}Marker.{}", &hash[..hash.len().min(16)]);
    let bytes = format!("PALISADE-SIGNATURE-MARKER {hash}\n").into_bytes();
    let line = format!("{}:{}:{name}\n", sha256_hex(&bytes), bytes.len());
    (name, bytes, line)
}

/// Why an apply did not take, and whether the last good generation was put back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyError {
    pub reason: String,
    pub rolled_back: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// clamd already runs this generation.
    Unchanged,
    /// Written, reloaded and confirmed.
    Applied,
}

/// Puts generations into one clamd's database folder.
#[derive(Debug, Clone)]
pub struct Applier {
    /// clamd's database folder, as this process sees it.
    pub dir: PathBuf,
    /// Copies of the last generation clamd confirmed.
    pub good: PathBuf,
    pub clamd: clamd::Client,
    /// How long clamd may take to load a generation.
    pub timeout: Duration,
    /// How often to look while it loads.
    pub every: Duration,
}

/// A folder for Palisade's own copies: group-writable and setgid on Unix, so it stays
/// usable when clamd's image hands its folder (and this one inside it) to its own user.
pub fn shared_dir(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o2775));
    }
    Ok(())
}

/// Copy `src` to `dst` through a temporary file in `dst`'s folder, with `mode`.
fn copy_atomic(src: &Path, dst: &Path, mode: u32) -> std::io::Result<()> {
    let data = std::fs::read(src)?;
    crate::agent::client::write_atomic(dst, &data, mode)
}

/// Write `data` to `dst` in clamd's folder through a temporary file, readable by clamd
/// (0644) whatever the umask (a systemd agent runs with 0077).
fn put_readable(dst: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = dst.parent().unwrap_or(Path::new("."));
    let name = dst
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.tmp", crate::db::new_id()));
    let r = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        readable(&f)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dst)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

#[cfg(unix)]
fn readable(f: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    f.set_permissions(std::fs::Permissions::from_mode(0o644))
}

#[cfg(not(unix))]
fn readable(_: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

/// A file already in place but left unreadable to clamd (an older umask) is opened up.
fn keep_readable(p: &Path) {
    if let Ok(f) = std::fs::File::open(p) {
        let _ = readable(&f);
    }
}

fn file_matches(path: &Path, sha: &str) -> bool {
    std::fs::read(path).is_ok_and(|b| sha256_hex(&b) == sha)
}

impl Applier {
    /// Whether clamd runs generation `hash` right now: its marker is found.
    pub async fn confirmed(&self, hash: &str) -> bool {
        let (name, bytes, _) = marker(hash);
        matches!(self.clamd.instream(&bytes[..]).await, Ok(r) if r.detections.iter().any(|d| super::format::base_name(&d.signature) == name))
    }

    /// Whether clamd runs `hash`; the empty generation has no marker to find.
    pub async fn confirmed_or_empty(&self, hash: &str) -> bool {
        hash == Generation::empty().hash || self.confirmed(hash).await
    }

    /// Install `g`, reload clamd and wait until it runs `g`. On failure put back the
    /// last good generation.
    pub async fn apply(&self, g: &Generation) -> Result<Outcome, ApplyError> {
        let fail = |reason: String| ApplyError {
            reason,
            rolled_back: false,
        };
        let meta = std::fs::metadata(&self.dir).map_err(|e| {
            fail(format!(
                "cannot open SIGNATURES_DIR {}: {e}",
                self.dir.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(fail(format!(
                "SIGNATURES_DIR {} is not a folder",
                self.dir.display()
            )));
        }
        if self.in_place(g) && (g.is_empty() || self.confirmed(&g.hash).await) {
            return Ok(Outcome::Unchanged);
        }
        if let Err(e) = self.write(g) {
            let reason = format!(
                "cannot write to {}: {e}; the folder must be writable by Palisade",
                self.dir.display()
            );
            return Err(self.roll_back(reason).await);
        }
        // Reload even when the files were already there: clamd may not have read them yet.
        if let Err(e) = self.clamd.reload().await {
            return Err(self.roll_back(format!("clamd refused RELOAD: {e}")).await);
        }
        if g.is_empty() {
            self.keep_as_good(g)
                .map_err(|e| fail(format!("cannot keep a copy: {e}")))?;
            return Ok(Outcome::Applied);
        }
        if !self.wait_for(&g.hash, self.timeout).await {
            let reason = format!(
                "clamd did not load the new signatures within {} s (a file it cannot read, OfficialDatabaseOnly, or SIGNATURES_DIR is not its DatabaseDirectory); see clamd's log",
                self.timeout.as_secs()
            );
            return Err(self.roll_back(reason).await);
        }
        self.keep_as_good(g).map_err(|e| {
            fail(format!(
                "clamd loaded them, but a copy could not be kept: {e}"
            ))
        })?;
        Ok(Outcome::Applied)
    }

    async fn wait_for(&self, hash: &str, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if self.confirmed(hash).await {
                return true;
            }
            if tokio::time::Instant::now() + self.every > deadline {
                return false;
            }
            tokio::time::sleep(self.every).await;
        }
    }

    /// Every file of `g`, and its marker, already in clamd's folder, and nothing else of ours.
    fn in_place(&self, g: &Generation) -> bool {
        let ours = self.ours();
        let mut want: Vec<String> = g.files.iter().map(|f| f.name.clone()).collect();
        if !g.is_empty() {
            want.push(MARKER_FILE.to_owned());
        }
        want.sort();
        if ours != want {
            return false;
        }
        let (_, _, line) = g.marker();
        g.files
            .iter()
            .all(|f| file_matches(&self.dir.join(&f.name), &f.sha256))
            && (g.is_empty()
                || file_matches(&self.dir.join(MARKER_FILE), &sha256_hex(line.as_bytes())))
    }

    /// Names of the `palisade-*` files in clamd's folder (and our leftover temporary files).
    fn ours(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with(PREFIX))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    /// Write `g` into clamd's folder: set files first, stale files out, marker last.
    /// True when anything changed.
    fn write(&self, g: &Generation) -> std::io::Result<bool> {
        let mut changed = false;
        for f in &g.files {
            let dst = self.dir.join(&f.name);
            if file_matches(&dst, &f.sha256) {
                keep_readable(&dst);
            } else {
                put_readable(&dst, &std::fs::read(&f.src)?)?;
                if !file_matches(&dst, &f.sha256) {
                    return Err(std::io::Error::other(format!(
                        "{} changed while it was copied",
                        f.name
                    )));
                }
                changed = true;
            }
        }
        for n in self.ours() {
            let keep = g.files.iter().any(|f| f.name == n) || (n == MARKER_FILE && !g.is_empty());
            if !keep {
                std::fs::remove_file(self.dir.join(&n))?;
                changed = true;
            }
        }
        if !g.is_empty() {
            let (_, _, line) = g.marker();
            let dst = self.dir.join(MARKER_FILE);
            if !file_matches(&dst, &sha256_hex(line.as_bytes())) {
                put_readable(&dst, line.as_bytes())?;
                changed = true;
            }
        }
        if let Ok(d) = std::fs::File::open(&self.dir) {
            let _ = d.sync_all();
        }
        Ok(changed)
    }

    /// Replace the kept copies with `g`.
    fn keep_as_good(&self, g: &Generation) -> std::io::Result<()> {
        shared_dir(&self.good)?;
        for f in &g.files {
            let dst = self.good.join(&f.name);
            if f.src != dst && !file_matches(&dst, &f.sha256) {
                copy_atomic(&f.src, &dst, 0o644)?;
            }
        }
        for e in std::fs::read_dir(&self.good)?.filter_map(Result::ok) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !g.files.iter().any(|f| f.name == n) {
                let _ = std::fs::remove_file(e.path());
            }
        }
        Ok(())
    }

    /// Put the last good generation back and reload it; returns the error to report.
    async fn roll_back(&self, reason: String) -> ApplyError {
        let good = match Generation::from_dir(&self.good) {
            Ok(g) => g,
            Err(e) => {
                tracing::error!(event = "signatures.rollback_failed", error = %e, "cannot read the last good signatures; removing Palisade's files so clamd can start");
                Generation::empty()
            }
        };
        let restored = match self.write(&good) {
            Ok(_) => {
                let _ = self.clamd.reload().await;
                good.is_empty() || self.wait_for(&good.hash, self.timeout).await
            }
            Err(e) => {
                tracing::error!(event = "signatures.rollback_failed", error = %e, dir = %self.dir.display(), "could not put the last good signatures back");
                false
            }
        };
        if restored {
            tracing::warn!(event = "signatures.rolled_back", reason = %reason, files = good.files.len(), "clamd did not take the new signatures; the last good set is back");
        }
        ApplyError {
            reason,
            rolled_back: restored,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A clamd that loads `.hsb` lines from `dir` on RELOAD, like the real one does with
    /// concurrent reloads: a file holding `POISON` fails the load and the old signatures stay.
    pub async fn loading_clamd(dir: PathBuf) -> (u16, Arc<Mutex<u32>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("addr").port();
        let engine: Arc<Mutex<HashMap<String, String>>> = Arc::default();
        let reloads: Arc<Mutex<u32>> = Arc::default();
        let r2 = reloads.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (engine, dir, reloads) = (engine.clone(), dir.clone(), r2.clone());
                tokio::spawn(async move {
                    let mut cmd = Vec::new();
                    let mut b = [0u8; 1];
                    while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                        cmd.push(b[0]);
                    }
                    let reply = match cmd.as_slice() {
                        b"zPING" => "PONG".to_owned(),
                        b"zRELOAD" => {
                            *reloads.lock().expect("lock") += 1;
                            let mut next = HashMap::new();
                            let mut broken = false;
                            for e in std::fs::read_dir(&dir).expect("dir").filter_map(Result::ok) {
                                let n = e.file_name().to_string_lossy().into_owned();
                                if n.ends_with(".tmp") || e.path().is_dir() {
                                    continue;
                                }
                                let text = std::fs::read_to_string(e.path()).unwrap_or_default();
                                broken |= text.contains("POISON");
                                if n.ends_with(".hsb") {
                                    for l in text.lines() {
                                        let f: Vec<&str> = l.split(':').collect();
                                        if f.len() >= 3 {
                                            next.insert(f[0].to_owned(), f[2].to_owned());
                                        }
                                    }
                                }
                            }
                            if !broken {
                                *engine.lock().expect("lock") = next;
                            }
                            "RELOADING".to_owned()
                        }
                        b"zINSTREAM" => {
                            let mut data = Vec::new();
                            loop {
                                let mut len = [0u8; 4];
                                if s.read_exact(&mut len).await.is_err() {
                                    return;
                                }
                                let n = u32::from_be_bytes(len) as usize;
                                if n == 0 {
                                    break;
                                }
                                let mut c = vec![0u8; n];
                                if s.read_exact(&mut c).await.is_err() {
                                    return;
                                }
                                data.extend_from_slice(&c);
                            }
                            match engine.lock().expect("lock").get(&sha256_hex(&data)) {
                                Some(n) => format!("stream: {n}.UNOFFICIAL FOUND"),
                                None => "stream: OK".to_owned(),
                            }
                        }
                        _ => "UNKNOWN COMMAND".to_owned(),
                    };
                    let _ = s.write_all(format!("{reply}\0").as_bytes()).await;
                });
            }
        });
        (port, reloads)
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("palisade-sigs-{tag}-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    fn file(dir: &Path, name: &str, body: &str) -> File {
        let src = dir.join(format!("src-{name}"));
        std::fs::write(&src, body).expect("write");
        File {
            name: name.into(),
            sha256: sha256_hex(body.as_bytes()),
            bytes: body.len() as u64,
            src,
        }
    }

    fn applier(dir: &Path, good: &Path, port: u16) -> Applier {
        Applier {
            dir: dir.to_path_buf(),
            good: good.to_path_buf(),
            clamd: clamd::Client::new(
                clamd::Endpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                },
                clamd::Limits::default(),
            ),
            timeout: Duration::from_millis(600),
            every: Duration::from_millis(50),
        }
    }

    #[test]
    fn file_names_are_ours_only() {
        assert!(valid_file_name("palisade-set1.ndb"));
        assert!(valid_file_name(IGNORE_FILE));
        assert!(!valid_file_name(MARKER_FILE));
        assert!(!valid_file_name("main.cvd"));
        assert!(!valid_file_name("palisade-../x.ndb"));
        assert!(!valid_file_name("palisade-x.cvd"));
        assert!(!valid_file_name("palisade-.ndb"));
    }

    #[test]
    fn the_hash_names_every_file_and_the_marker_follows_it() {
        let a = hash_of([("palisade-set1.ndb", "aa"), ("palisade-set2.hsb", "bb")]);
        let b = hash_of([("palisade-set2.hsb", "bb"), ("palisade-set1.ndb", "aa")]);
        assert_eq!(a, b, "order does not matter");
        assert_ne!(
            a,
            hash_of([("palisade-set1.ndb", "ab"), ("palisade-set2.hsb", "bb")])
        );
        let (name, bytes, line) = marker(&a);
        assert_eq!(name, format!("Palisade.Marker.{}", &a[..16]));
        assert!(line.starts_with(&sha256_hex(&bytes)));
        assert!(
            super::super::format::validate("hsb", line.as_bytes(), 1 << 20).is_err(),
            "the reserved name is refused in sets"
        );
    }

    #[tokio::test]
    async fn applies_atomically_confirms_and_rolls_back_a_set_clamd_refuses() {
        let (dir, good, src) = (tmp("db"), tmp("good"), tmp("src"));
        std::fs::write(dir.join("main.cvd"), "official").expect("official");
        let (port, reloads) = loading_clamd(dir.clone()).await;
        let ap = applier(&dir, &good, port);

        let g1 = Generation::new(vec![file(
            &src,
            "palisade-set1.ndb",
            "Local.A:0:*:414243\n",
        )]);
        assert_eq!(ap.apply(&g1).await, Ok(Outcome::Applied));
        assert!(ap.confirmed(&g1.hash).await);
        assert_eq!(
            std::fs::read_to_string(dir.join("palisade-set1.ndb")).expect("read"),
            "Local.A:0:*:414243\n"
        );
        assert!(
            good.join("palisade-set1.ndb").exists(),
            "kept as the last good set"
        );
        assert_eq!(*reloads.lock().expect("lock"), 1);
        // The same generation again: nothing written, no reload.
        assert_eq!(ap.apply(&g1).await, Ok(Outcome::Unchanged));
        assert_eq!(*reloads.lock().expect("lock"), 1);

        // clamd refuses a file: the previous set is back and confirmed, the bad one gone.
        let bad = Generation::new(vec![
            file(&src, "palisade-set1.ndb", "Local.A:0:*:414243\n"),
            file(&src, "palisade-set2.ndb", "POISON.A:0:*:4142\n"),
        ]);
        let e = ap.apply(&bad).await.expect_err("refused");
        assert!(e.rolled_back, "{e:?}");
        assert!(e.reason.contains("did not load"), "{}", e.reason);
        assert!(!dir.join("palisade-set2.ndb").exists());
        assert!(ap.confirmed(&g1.hash).await);
        assert!(
            dir.join("main.cvd").exists(),
            "other files are never touched"
        );
        assert!(
            std::fs::read_dir(&dir)
                .expect("ls")
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")),
            "no temporary files are left"
        );

        // A set and an ignore file, then nothing at all: our files leave, clamd reloads.
        let g2 = Generation::new(vec![
            file(&src, "palisade-set1.ndb", "Local.B:0:*:4142\n"),
            file(&src, IGNORE_FILE, "Local.A\n"),
        ]);
        assert_eq!(ap.apply(&g2).await, Ok(Outcome::Applied));
        assert_eq!(
            std::fs::read_to_string(dir.join(IGNORE_FILE)).expect("ign2"),
            "Local.A\n"
        );
        assert_eq!(ap.apply(&Generation::empty()).await, Ok(Outcome::Applied));
        let left: Vec<String> = std::fs::read_dir(&dir)
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["main.cvd"]);
        for d in [dir, good, src] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[tokio::test]
    async fn a_clamd_that_is_down_leaves_the_last_good_set_in_place() {
        let (dir, good, src) = (tmp("db"), tmp("good"), tmp("src"));
        let free = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind")
            .local_addr()
            .expect("a")
            .port();
        let ap = applier(&dir, &good, free);
        let g = Generation::new(vec![file(&src, "palisade-set1.ndb", "Local.A:0:*:4142\n")]);
        let e = ap.apply(&g).await.expect_err("down");
        assert!(e.reason.contains("RELOAD"), "{}", e.reason);
        // Nothing was good before, so nothing of ours stays for clamd to trip over on its next start.
        assert!(!dir.join("palisade-set1.ndb").exists());
        // A folder that does not exist is named.
        let gone = applier(&dir.join("nope"), &good, free);
        assert!(
            gone.apply(&g)
                .await
                .expect_err("missing")
                .reason
                .contains("SIGNATURES_DIR")
        );
        for d in [dir, good, src] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn files_in_clamds_folder_are_readable_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, good, src) = (tmp("db"), tmp("good"), tmp("src"));
        let (port, _) = loading_clamd(dir.clone()).await;
        let ap = applier(&dir, &good, port);
        let g = Generation::new(vec![file(&src, "palisade-set1.ndb", "Local.A:0:*:4142\n")]);
        // Left behind at 0600 with the right content (an agent under UMask=0077).
        std::fs::write(dir.join("palisade-set1.ndb"), "Local.A:0:*:4142\n").expect("w");
        std::fs::set_permissions(
            dir.join("palisade-set1.ndb"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod");
        assert_eq!(ap.apply(&g).await, Ok(Outcome::Applied));
        for n in ["palisade-set1.ndb", MARKER_FILE] {
            let m = std::fs::metadata(dir.join(n))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o644, "{n}");
        }
        for d in [dir, good, src] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
