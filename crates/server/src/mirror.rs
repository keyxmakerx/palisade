//! The outside package check: each host names the package, version and MD5 of
//! its key programs (examples/host-checks/mirror-facts), and this server fetches
//! the same package from Debian's or Ubuntu's own archive over HTTPS and compares
//! with the MD5s inside it. A host that rewrote both a program and its own dpkg
//! database still shows up here, because the expected hash never comes from it.
//!
//! It runs when an admin asks (Host Checks) and after an AIDE or rkhunter alert
//! on that host. Only the package's control part is read (it comes before the
//! files), so a check downloads kilobytes per package, not the whole package.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::integrity::Report;

pub const TOOL: &str = "mirror";
const START: &str = "Palisade mirror facts ";
pub const DONE: &str = "Palisade mirror facts done";
const MAX_FILES: usize = 100;
/// Bytes of a package read before its control part must have ended.
const MAX_HEAD: usize = 8 * 1024 * 1024;
/// At most one automatic run per host in this time, whatever alerts.
const AUTO_EVERY_MS: i64 = 6 * 3600 * 1000;

/// One program as the host sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub path: String,
    pub package: String,
    pub version: String,
    pub arch: String,
    pub source: String,
    /// MD5 of the file on disk.
    pub disk: String,
    /// MD5 in the host's own dpkg database; None when it has none.
    pub db: Option<String>,
}

/// A package to look up in the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub package: String,
    pub version: String,
    pub arch: String,
    pub source: String,
}

impl Fact {
    fn wanted(&self) -> Wanted {
        Wanted {
            package: self.package.clone(),
            version: self.version.clone(),
            arch: self.arch.clone(),
            source: self.source.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub os: String,
    pub codename: String,
    pub like: String,
    pub manager: String,
    pub files: Vec<Fact>,
}

fn md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Package names, versions and architectures as Debian policy allows them.
pub(crate) fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.:~_".contains(&b))
}

pub fn parse(raw: &str) -> Option<Facts> {
    let run = crate::integrity::last_run(raw, START, DONE)?;
    let mut f = Facts::default();
    for line in run.lines() {
        if let Some(rest) = line.strip_prefix("os ") {
            let mut w = rest.split_whitespace();
            f.os = w.next().unwrap_or_default().to_ascii_lowercase();
            f.codename = w.next().unwrap_or_default().to_owned();
            f.like = w.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        } else if let Some(m) = line.strip_prefix("manager ") {
            f.manager = m.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("f\t") {
            let c: Vec<&str> = rest.split('\t').collect();
            if c.len() != 7 || f.files.len() >= MAX_FILES {
                continue;
            }
            let fact = Fact {
                path: c[0].to_owned(),
                package: c[1].to_owned(),
                version: c[2].to_owned(),
                arch: c[3].to_owned(),
                source: if c[4].is_empty() { c[1] } else { c[4] }.to_owned(),
                disk: c[5].to_ascii_lowercase(),
                db: md5_hex(c[6]).then(|| c[6].to_ascii_lowercase()),
            };
            let ok = fact.path.starts_with('/')
                && fact.path.len() < 512
                && !fact.path.contains("/../")
                && [&fact.package, &fact.version, &fact.arch, &fact.source]
                    .iter()
                    .all(|t| token(t))
                && md5_hex(&fact.disk);
            if ok {
                f.files.push(fact);
            }
        }
    }
    Some(f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distro {
    Debian,
    Ubuntu,
}

impl Distro {
    pub fn of(f: &Facts) -> Option<Self> {
        Self::named(&f.os, &f.like)
    }

    /// From `ID` and `ID_LIKE` in the host's os-release.
    pub fn named(os: &str, like: &str) -> Option<Self> {
        let like = |w: &str| os == w || like.split_whitespace().any(|l| l == w);
        // Ubuntu first: its derivatives also name debian.
        if like("ubuntu") {
            Some(Self::Ubuntu)
        } else if like("debian") {
            Some(Self::Debian)
        } else {
            None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Debian => "Debian",
            Self::Ubuntu => "Ubuntu",
        }
    }
}

/// The only hosts this check fetches from, redirects included.
pub const HOSTS: [&str; 8] = [
    "deb.debian.org",
    "security.debian.org",
    "snapshot.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "ports.ubuntu.com",
    "launchpad.net",
    "launchpadlibrarian.net",
];

/// Where a package may be, most likely first.
pub fn urls(d: Distro, f: &Wanted) -> Vec<String> {
    let src = &f.source;
    let prefix = if src.len() > 3 && src.starts_with("lib") {
        &src[..4]
    } else {
        &src[..1]
    };
    // File names leave the epoch out.
    let ver = f
        .version
        .split_once(':')
        .map_or(f.version.as_str(), |(_, v)| v);
    let file = format!("{}_{ver}_{}.deb", f.package, f.arch);
    let (bases, comps): (Vec<&str>, &[&str]) = match d {
        Distro::Debian => (
            vec![
                "https://deb.debian.org/debian/pool",
                "https://security.debian.org/debian-security/pool/updates",
            ],
            &["main", "contrib", "non-free", "non-free-firmware"],
        ),
        Distro::Ubuntu if matches!(f.arch.as_str(), "amd64" | "i386" | "all") => (
            vec![
                "https://archive.ubuntu.com/ubuntu/pool",
                "https://security.ubuntu.com/ubuntu/pool",
            ],
            &["main", "universe", "restricted", "multiverse"],
        ),
        Distro::Ubuntu => (
            vec!["https://ports.ubuntu.com/ubuntu-ports/pool"],
            &["main", "universe", "restricted", "multiverse"],
        ),
    };
    let mut v = Vec::new();
    for b in bases {
        for c in comps {
            v.push(format!("{b}/{c}/{prefix}/{src}/{file}"));
        }
    }
    // Launchpad keeps every file Ubuntu ever published, superseded ones too.
    if d == Distro::Ubuntu {
        v.push(format!(
            "https://launchpad.net/ubuntu/+archive/primary/+files/{file}"
        ));
    }
    v
}

/// Debian's snapshot archive keeps every version; it names the file by its SHA-1.
fn snapshot_index(f: &Wanted) -> String {
    format!(
        "https://snapshot.debian.org/mr/binary/{}/{}/binfiles",
        f.package,
        f.version
            .replace(':', "%3A")
            .replace('+', "%2B")
            .replace('~', "%7E")
    )
}

async fn fetch_snapshot(c: &reqwest::Client, f: &Wanted) -> Result<Sums, String> {
    #[derive(serde::Deserialize)]
    struct Bin {
        hash: String,
        architecture: String,
    }
    #[derive(serde::Deserialize)]
    struct Index {
        result: Vec<Bin>,
    }
    let r = c
        .get(snapshot_index(f))
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !r.status().is_success() {
        return Err(format!("snapshot.debian.org: HTTP {}", r.status().as_u16()));
    }
    let idx: Index = r.json().await.map_err(|e| e.without_url().to_string())?;
    let Some(b) = idx.result.iter().find(|b| {
        b.architecture == f.arch
            && b.hash.len() == 40
            && b.hash.bytes().all(|c| c.is_ascii_hexdigit())
    }) else {
        return Err("not on snapshot.debian.org".into());
    };
    fetch(c, &[format!("https://snapshot.debian.org/file/{}", b.hash)]).await
}

/// Why the control part could not be read yet.
#[derive(Debug, PartialEq, Eq)]
pub enum Need {
    More,
    Bad(String),
}

/// The `md5sums` of a package from its first bytes: `ar` holds debian-binary,
/// then control.tar(.gz|.xz|.zst), then the files, so the head is enough.
pub fn md5sums(head: &[u8]) -> Result<Sums, Need> {
    let bad = |m: &str| Need::Bad(m.to_owned());
    if head.len() < 8 {
        return Err(Need::More);
    }
    if &head[..8] != b"!<arch>\n" {
        return Err(bad("not a Debian package"));
    }
    let mut at: usize = 8;
    loop {
        let hdr_end = at.checked_add(60).ok_or_else(|| bad("a damaged package"))?;
        let Some(h) = head.get(at..hdr_end) else {
            return Err(Need::More);
        };
        if &h[58..60] != b"`\n" {
            return Err(bad("a damaged package header"));
        }
        let name = String::from_utf8_lossy(&h[..16])
            .trim_end()
            .trim_end_matches('/')
            .to_owned();
        let size: usize = std::str::from_utf8(&h[48..58])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| bad("a damaged package size"))?;
        let body = hdr_end;
        let end = body
            .checked_add(size)
            .ok_or_else(|| bad("a damaged package size"))?;
        if name.starts_with("data.tar") {
            return Err(bad("no control part before the files"));
        }
        if name.starts_with("control.tar") {
            if size > MAX_HEAD {
                return Err(bad("a control part too large"));
            }
            let Some(data) = head.get(body..end) else {
                return Err(Need::More);
            };
            let tar = decompress(&name, data).map_err(Need::Bad)?;
            let sums = tar_file(&tar, "md5sums").ok_or_else(|| bad("no md5sums in the package"))?;
            let files = String::from_utf8_lossy(sums)
                .lines()
                .filter_map(|l| {
                    let (h, p) = l.split_once("  ")?;
                    md5_hex(h).then(|| {
                        (
                            format!("/{}", p.trim_start_matches('/')),
                            h.to_ascii_lowercase(),
                        )
                    })
                })
                .collect();
            return Ok(Sums {
                files,
                sha256: Sha256::digest(sums)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            });
        }
        at = end
            .checked_add(size % 2)
            .ok_or_else(|| bad("a damaged package size"))?;
    }
}

fn decompress(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    decompress_capped(name, data, MAX_HEAD * 4)
}

/// Collects output and fails once it would pass `left` bytes, so no archive can inflate without bound.
struct Capped {
    out: Vec<u8>,
    left: usize,
}

impl std::io::Write for Capped {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.left {
            return Err(std::io::Error::other("it unpacks to more than allowed"));
        }
        self.left -= buf.len();
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn decompress_capped(name: &str, data: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut w = Capped {
        out: Vec::new(),
        left: cap,
    };
    let r = match name.rsplit('.').next() {
        Some("tar") => std::io::Write::write_all(&mut w, data),
        Some("gz") => std::io::copy(&mut flate2::read::GzDecoder::new(data), &mut w).map(|_| ()),
        Some("zst") => ruzstd::decoding::StreamingDecoder::new(data)
            .map_err(|e| std::io::Error::other(e.to_string()))
            .and_then(|mut d| std::io::copy(&mut d, &mut w).map(|_| ())),
        Some("xz") => {
            let mut input = std::io::BufReader::new(data);
            lzma_rs::xz_decompress(&mut input, &mut w)
                .map_err(|e| std::io::Error::other(e.to_string()))
        }
        _ => return Err(format!("an unknown control part {name}")),
    };
    r.map_err(|e| format!("could not unpack {name}: {e}"))?;
    Ok(w.out)
}

/// One regular file from a tar archive, by its name without a leading `./`.
fn tar_file<'a>(tar: &'a [u8], want: &str) -> Option<&'a [u8]> {
    let mut at: usize = 0;
    while let Some(h) = tar.get(at..at.checked_add(512)?) {
        if h.iter().all(|b| *b == 0) {
            return None;
        }
        let field = |r: std::ops::Range<usize>| {
            let f = &h[r];
            let n = f.iter().position(|b| *b == 0).unwrap_or(f.len());
            String::from_utf8_lossy(&f[..n]).into_owned()
        };
        let mut name = field(0..100);
        if &h[257..262] == b"ustar" {
            let p = field(345..500);
            if !p.is_empty() {
                name = format!("{p}/{name}");
            }
        }
        let size = usize::from_str_radix(field(124..136).trim(), 8).ok()?;
        let body = at + 512; // `tar.get` above proved this fits
        if matches!(h[156], b'0' | 0) && name.trim_start_matches("./") == want {
            return tar.get(body..body.checked_add(size)?);
        }
        at = body.checked_add(size.div_ceil(512).checked_mul(512)?)?;
    }
    None
}

pub(crate) fn client() -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|a| {
        let ok = a.previous().len() < 3
            && a.url().scheme() == "https"
            && a.url().host_str().is_some_and(|h| HOSTS.contains(&h));
        if ok { a.follow() } else { a.stop() }
    });
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(policy)
        .user_agent(concat!("palisade/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(
            crate::webhook::client_tls(None).map_err(|e| format!("tls: {e}"))?,
        )
        .build()
        .map_err(|e| format!("client: {e}"))
}

/// The first URL that serves the package, read only as far as its md5sums.
async fn fetch(c: &reqwest::Client, urls: &[String]) -> Result<Sums, String> {
    let mut last = "not on the mirror".to_owned();
    for u in urls {
        let mut r = match c.get(u).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => continue,
            Ok(r) => {
                last = format!("HTTP {}", r.status().as_u16());
                continue;
            }
            Err(e) => {
                last = e.without_url().to_string();
                continue;
            }
        };
        let mut head = Vec::new();
        loop {
            match md5sums(&head) {
                Ok(m) => return Ok(m),
                Err(Need::Bad(m)) => return Err(m),
                Err(Need::More) => {}
            }
            if head.len() > MAX_HEAD {
                return Err("the control part did not end in time".into());
            }
            match r.chunk().await {
                Ok(Some(b)) => head.extend_from_slice(&b),
                Ok(None) => return Err("the package ended early".into()),
                Err(e) => return Err(e.without_url().to_string()),
            }
        }
    }
    Err(last)
}

/// A package's own list of its files' MD5s.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sums {
    pub files: HashMap<String, String>,
    /// SHA-256 of the list as the package holds it; dpkg keeps the same bytes on the host.
    pub sha256: String,
}

/// Packages already read, by (distro, package, version, arch); versions never change.
fn cache() -> &'static Mutex<HashMap<String, Sums>> {
    static C: OnceLock<Mutex<HashMap<String, Sums>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// The package's list from the archive, fetched once per version.
pub async fn lookup(c: &reqwest::Client, d: Distro, w: &Wanted) -> Result<Sums, String> {
    let key = format!("{} {} {} {}", d.name(), w.package, w.version, w.arch);
    if let Some(s) = cache().lock().ok().and_then(|m| m.get(&key).cloned()) {
        return Ok(s);
    }
    let mut r = fetch(c, &urls(d, w)).await;
    if r.is_err() && d == Distro::Debian {
        r = fetch_snapshot(c, w).await;
    }
    if let (Ok(s), Ok(mut m)) = (&r, cache().lock()) {
        if m.len() > 500 {
            m.clear();
        }
        m.insert(key, s.clone());
    }
    r
}

/// Compare what the host reported with what the archive holds.
pub fn compare(
    d: Distro,
    facts: &Facts,
    got: &HashMap<String, Result<Sums, String>>,
    ran_at: i64,
) -> Report {
    let mut findings = Vec::new();
    let (mut matched, mut missing) = (0, Vec::new());
    for f in &facts.files {
        let key = format!("{} {} {}", f.package, f.version, f.arch);
        let sums = match got.get(&key) {
            Some(Ok(s)) => s,
            Some(Err(_)) | None => {
                if !missing.contains(&key) {
                    missing.push(key);
                }
                continue;
            }
        };
        let Some(want) = sums.files.get(&f.path) else {
            continue;
        };
        if &f.disk != want {
            findings.push(format!(
                "differs from {}'s own package: {} ({} {})",
                d.name(),
                f.path,
                f.package,
                f.version
            ));
        } else {
            matched += 1;
        }
        if f.db.as_ref().is_some_and(|h| h != want) {
            findings.push(format!(
                "this host's package database holds a rewritten hash for {} ({} {})",
                f.path, f.package, f.version
            ));
        }
    }
    let mut summary = format!(
        "{matched} of {} program(s) match {}'s own packages",
        facts.files.len(),
        d.name()
    );
    if !missing.is_empty() {
        summary.push_str(&format!(
            "; {} package(s) could not be fetched ({})",
            missing.len(),
            missing
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Report {
        tool: TOOL.into(),
        ran_at,
        ok: findings.is_empty(),
        summary,
        findings,
        baseline: None,
    }
}

/// Fetch, compare, store and alert. `agent` None is this server.
pub async fn record(st: &AppState, agent: Option<i64>, host: &str, raw: &str, ran_at: i64) {
    if !st.live().mirror_check {
        return;
    }
    let Some(facts) = parse(raw) else {
        return;
    };
    let Some(d) = Distro::of(&facts).filter(|_| facts.manager == "dpkg") else {
        let r = Report {
            tool: TOOL.into(),
            ran_at,
            ok: true,
            summary: format!(
                "not compared: only Debian and Ubuntu hosts are checked against their archive (this one is {})",
                if facts.os.is_empty() {
                    "unknown"
                } else {
                    &facts.os
                }
            ),
            findings: Vec::new(),
            baseline: None,
        };
        crate::integrity::record_as(st, agent, host, r, false).await;
        return;
    };
    let c = match client() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "mirror check: no HTTP client");
            return;
        }
    };
    let mut got: HashMap<String, Result<Sums, String>> = HashMap::new();
    for f in &facts.files {
        let key = format!("{} {} {}", f.package, f.version, f.arch);
        if got.contains_key(&key) {
            continue;
        }
        let r = lookup(&c, d, &f.wanted()).await;
        if let Err(e) = &r {
            tracing::info!(event = "mirror.unavailable", host = %host, package = %key, error = %e, "package not compared");
        }
        got.insert(key, r);
    }
    let r = compare(d, &facts, &got, ran_at);
    let notify = !r.ok;
    crate::integrity::record_as(st, agent, host, r, notify).await;
}

/// After an AIDE or rkhunter alert, ask that host for fresh facts (at most every few hours).
pub async fn after_alert(st: &AppState, agent: Option<i64>) {
    static LAST: OnceLock<Mutex<HashMap<i64, i64>>> = OnceLock::new();
    if !st.live().mirror_check {
        return;
    }
    let now = crate::db::now_ms();
    let key = agent.unwrap_or(0);
    {
        let Ok(mut m) = LAST.get_or_init(Default::default).lock() else {
            return;
        };
        if m.get(&key).is_some_and(|t| now - t < AUTO_EVERY_MS) {
            return;
        }
        m.insert(key, now);
    }
    let Some(act) = crate::hostchecks::action("mirror.facts") else {
        return;
    };
    match agent {
        None => {
            tokio::spawn(async move {
                if let Err(e) = crate::hostchecks::run(act).await {
                    tracing::debug!(error = %e.message, "mirror facts unit did not start");
                }
            });
        }
        Some(id) => {
            let job = st
                .db
                .create_job(crate::db::jobs::NewJob {
                    kind: crate::hostchecks::KIND,
                    target: act.name,
                    endpoint_id: None,
                    schedule_id: None,
                    agent_id: Some(id),
                    submitted_by: Some("palisade"),
                    transport: "INTEGRITY",
                    running: false,
                    skip: None,
                })
                .await;
            if job.is_ok() {
                st.agents.poke();
            }
        }
    }
    tracing::info!(
        event = "mirror.requested",
        agent = key,
        "asked for a mirror check after an integrity alert"
    );
}

/// Watch this server's facts file.
pub fn spawn(st: Arc<AppState>) {
    let host = crate::canary::hostname();
    crate::drift::watch(st.cfg.mirror_facts.clone(), DONE, move |raw, at| {
        let (st, host) = (st.clone(), host.clone());
        async move { record(&st, None, &host, &raw, at).await }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const FACTS: &str = "Palisade mirror facts x\nos ubuntu noble debian\nmanager dpkg\n\
f\t/usr/bin/sudo\tsudo\t1.9.15p5-3ubuntu5\tamd64\tsudo\tf0b62a4899afa82761c0da7168c009c3\tf0b62a4899afa82761c0da7168c009c3\n\
f\t/usr/bin/login\tlogin\t1:4.13+dfsg1-4ubuntu3.2\tamd64\tshadow\t810e21e04351963c67ef5f1884b00e3c\t-\n\
f\t/usr/bin/x\tbad name\t1\tamd64\tx\t810e21e04351963c67ef5f1884b00e3c\t-\n\
Palisade mirror facts done\n";

    #[test]
    fn facts_and_where_their_packages_live() {
        let f = parse(FACTS).expect("facts");
        assert_eq!(f.files.len(), 2, "the bad name is dropped");
        assert_eq!(Distro::of(&f), Some(Distro::Ubuntu));
        assert_eq!(f.files[1].db, None);
        let u = urls(Distro::Ubuntu, &f.files[1].wanted());
        assert_eq!(
            u[0],
            "https://archive.ubuntu.com/ubuntu/pool/main/s/shadow/login_4.13+dfsg1-4ubuntu3.2_amd64.deb"
        );
        let mut lib = f.files[0].wanted();
        lib.source = "libpam".into();
        lib.arch = "arm64".into();
        assert!(
            urls(Distro::Ubuntu, &lib)[0]
                .starts_with("https://ports.ubuntu.com/ubuntu-ports/pool/main/libp/libpam/")
        );
        assert!(urls(Distro::Debian, &lib).iter().all(|u| {
            let h = url::Url::parse(u).expect("url");
            HOSTS.contains(&h.host_str().expect("host"))
        }));
        assert!(parse("Palisade mirror facts x\nos debian bookworm\n").is_none());
    }

    fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut v = b"!<arch>\n".to_vec();
        for (n, d) in members {
            v.extend_from_slice(
                format!(
                    "{n:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    0,
                    0,
                    0,
                    100644,
                    d.len()
                )
                .as_bytes(),
            );
            v.extend_from_slice(d);
            if d.len() % 2 == 1 {
                v.push(b'\n');
            }
        }
        v
    }

    fn tar(name: &str, body: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        h[156] = b'0';
        let mut v = h;
        v.extend_from_slice(body);
        v.resize(512 + body.len().div_ceil(512) * 512, 0);
        v
    }

    #[test]
    fn md5sums_come_from_the_control_part_alone() {
        use std::io::Write;
        let sums = b"f0b62a4899afa82761c0da7168c009c3  usr/bin/sudo\n";
        let t = [
            tar("./control", b"Package: sudo\n"),
            tar("./md5sums", sums),
            vec![0; 1024],
        ]
        .concat();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&t).expect("gz");
        let gz = gz.finish().expect("gz");
        let deb = ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &gz),
            ("data.tar.xz", b"never read"),
        ]);
        // Every prefix shorter than the control part asks for more.
        let end = 8 + 60 + 4 + 60 + gz.len();
        for n in [0, 7, 8, 30, 70, end - 1] {
            assert_eq!(md5sums(&deb[..n]), Err(Need::More), "{n}");
        }
        let m = md5sums(&deb[..end]).expect("sums");
        assert_eq!(m.files["/usr/bin/sudo"], "f0b62a4899afa82761c0da7168c009c3");
        let list: String = Sha256::digest(sums)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(m.sha256, list);
        assert!(matches!(md5sums(b"<html>oops</html>"), Err(Need::Bad(_))));
        let data_first = ar(&[("debian-binary", b"2.0\n"), ("data.tar.xz", b"x")]);
        assert!(matches!(md5sums(&data_first), Err(Need::Bad(_))));
    }

    #[test]
    fn compares_disk_and_database_with_the_archive() {
        let f = parse(FACTS).expect("facts");
        let mut got = HashMap::new();
        let sums = |files: HashMap<String, String>| Sums {
            files,
            sha256: String::new(),
        };
        let sudo: HashMap<String, String> = [(
            "/usr/bin/sudo".to_owned(),
            "f0b62a4899afa82761c0da7168c009c3".to_owned(),
        )]
        .into();
        got.insert("sudo 1.9.15p5-3ubuntu5 amd64".to_owned(), Ok(sums(sudo)));
        got.insert(
            "login 1:4.13+dfsg1-4ubuntu3.2 amd64".to_owned(),
            Err("not on the mirror".to_owned()),
        );
        let r = compare(Distro::Ubuntu, &f, &got, 1);
        assert!(r.ok, "{r:?}");
        assert!(r.summary.starts_with(
            "1 of 2 program(s) match Ubuntu's own packages; 1 package(s) could not be fetched"
        ));
        let evil: HashMap<String, String> = [(
            "/usr/bin/sudo".to_owned(),
            "00000000000000000000000000000000".to_owned(),
        )]
        .into();
        got.insert("sudo 1.9.15p5-3ubuntu5 amd64".to_owned(), Ok(sums(evil)));
        let r = compare(Distro::Ubuntu, &f, &got, 1);
        assert_eq!(
            r.findings,
            vec![
                "differs from Ubuntu's own package: /usr/bin/sudo (sudo 1.9.15p5-3ubuntu5)",
                "this host's package database holds a rewritten hash for /usr/bin/sudo (sudo 1.9.15p5-3ubuntu5)"
            ]
        );
    }

    /// Against the real archive: `MIRROR_LIVE_FACTS=/path/to/mirror.txt cargo test -- --ignored live`.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn live_archive() {
        let raw = std::fs::read_to_string(std::env::var("MIRROR_LIVE_FACTS").expect("env"))
            .expect("read");
        let f = parse(&raw).expect("facts");
        let d = Distro::of(&f).expect("distro");
        let c = client().expect("client");
        let mut got = HashMap::new();
        for x in &f.files {
            let key = format!("{} {} {}", x.package, x.version, x.arch);
            if let std::collections::hash_map::Entry::Vacant(e) = got.entry(key) {
                let r = fetch(&c, &urls(d, &x.wanted())).await;
                eprintln!("{}: {:?}", e.key(), r.as_ref().map(|s| s.files.len()));
                e.insert(r);
            }
        }
        let r = compare(d, &f, &got, 1);
        eprintln!("{}\n{:#?}", r.summary, r.findings);
        assert!(r.ok);
    }

    #[test]
    fn unpacking_stops_at_the_cap() {
        let big = vec![0u8; 64 * 1024];
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(&big), &mut xz).expect("xz");
        assert_eq!(
            decompress_capped("control.tar.xz", &xz, big.len())
                .expect("fits")
                .len(),
            big.len()
        );
        assert!(decompress_capped("control.tar.xz", &xz, 1024).is_err());
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut gz, &big).expect("gz");
        let gz = gz.finish().expect("gz");
        assert!(gz.len() < 1024, "a real bomb: small in, large out");
        assert!(decompress_capped("control.tar.gz", &gz, 1024).is_err());
        assert!(decompress_capped("control.tar", &big, 1024).is_err());
    }

    #[test]
    fn huge_sizes_do_not_wrap() {
        // An ar member claiming usize::MAX bytes, as a 32-bit build would read it.
        let mut deb = b"!<arch>\n".to_vec();
        deb.extend_from_slice(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "debian-binary", 0, 0, 0, 100644, 9_999_999_999u64
            )
            .as_bytes(),
        );
        let r = md5sums(&deb);
        assert!(r == Err(Need::More) || matches!(r, Err(Need::Bad(_))));
        let mut h = vec![0u8; 512];
        h[..9].copy_from_slice(b"./control");
        h[124..136].copy_from_slice(b"77777777777\0");
        h[156] = b'0';
        assert_eq!(tar_file(&h, "md5sums"), None);
    }
}
