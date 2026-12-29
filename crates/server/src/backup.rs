//! `palisade backup` and `palisade restore`: a consistent copy of the SQLite
//! database (`VACUUM INTO`, safe while the server runs), the key that opens its
//! sealed values, and the TLS files agents pin, in a new mode-0700 folder with a
//! manifest of SHA-256 hashes.
//!
//! Restore checks everything first (hashes, `integrity_check`, schema not newer
//! than this build, the key opens the sealed values) and changes nothing
//! without `--yes`. It then renames the current files aside, never deletes
//! them, and ends every sign-in session. Nothing here prints key material.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{BackupArgs, Config, RestoreArgs};
use crate::db::{Db, redact_url};

const FORMAT: u32 = 1;
const MANIFEST: &str = "manifest.json";
const DB_NAME: &str = "palisade.db";
const KEY_NAME: &str = "secret.key";
/// TLS files kept in DATA_DIR/tls: agents pin this certificate, and learn the next key.
const TLS_FILES: [&str; 4] = ["cert.pem", "key.pem", "names", crate::tls::NEXT_KEY];

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    palisade_version: String,
    created_at: String,
    schema_version: i64,
    sealed_values: usize,
    /// Set on the copies [`open_db`] makes; only those are ever pruned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before_migration: Option<i64>,
    files: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    name: String,
    size: u64,
    sha256: String,
}

/// The only names a manifest may list, so a crafted one cannot reach outside the folder.
fn allowed(name: &str) -> bool {
    name == DB_NAME
        || name == KEY_NAME
        || name
            .strip_prefix("tls/")
            .is_some_and(|f| TLS_FILES.contains(&f))
}

/// The file behind a SQLite URL; None for other databases and in-memory ones.
pub fn sqlite_path(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("sqlite:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let path = rest.split('?').next().unwrap_or_default();
    if path.is_empty() || path.contains(":memory:") {
        return None;
    }
    Some(PathBuf::from(path))
}

fn sqlite_url(path: &Path, read_only: bool) -> String {
    let mode = if read_only { "ro" } else { "rwc" };
    format!("sqlite://{}?mode={mode}", path.display())
}

fn key_path(cfg: &Config) -> PathBuf {
    cfg.secret_key_file
        .clone()
        .unwrap_or_else(|| cfg.data_dir.join(KEY_NAME))
}

fn external_db(url: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "this command copies the SQLite database only, and DATABASE_URL is {}. Back that database up \
         with its own tools (pg_dump, mysqldump) and keep {KEY_NAME} with it (see docs/CONFIGURATION.md#data-volume-and-backups)",
        redact_url(url)
    )
}

fn stamp() -> String {
    jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string()
}

#[cfg(unix)]
fn private_dir(path: &Path, recursive: bool) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(recursive)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn private_dir(path: &Path, recursive: bool) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(recursive).create(path)
}

#[cfg(unix)]
fn set_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private(_: &Path) -> std::io::Result<()> {
    Ok(())
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Copy `src` to a new file `dst` (mode 0600, never overwrites), returning its size and SHA-256.
fn copy_private(src: &Path, dst: &Path) -> std::io::Result<(u64, String)> {
    let mut input = std::fs::File::open(src)?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut out = o.open(dst)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        size += n as u64;
    }
    out.sync_all()?;
    Ok((size, format!("{:x}", h.finalize())))
}

fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, format!("{:x}", h.finalize())))
}

/// `PRAGMA integrity_check` and the schema version of a SQLite copy.
async fn check_copy(db: &Db) -> anyhow::Result<i64> {
    let r: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(db.pool())
        .await
        .context("cannot run integrity_check")?;
    if r != "ok" {
        bail!("the database copy fails SQLite's integrity_check: {r}");
    }
    let v = db
        .applied_migration()
        .await
        .context("cannot read the schema version (is this a Palisade database?)")?;
    if v > db.latest_migration() {
        bail!(
            "the database is at schema version {v}, newer than this Palisade ({}, schema {}); use that release or newer",
            env!("CARGO_PKG_VERSION"),
            db.latest_migration()
        );
    }
    Ok(v)
}

pub async fn backup(cfg: &Config, args: &BackupArgs) -> ExitCode {
    match run_backup(cfg, args).await {
        Ok(out) => {
            println!("Backup written to {}", out.display());
            if args.without_keys {
                println!(
                    "{KEY_NAME} and the TLS files were left out: keep the current {KEY_NAME} to restore this."
                );
            } else {
                println!(
                    "It holds {KEY_NAME}, which opens stored 2FA secrets and alert URLs: keep the folder private."
                );
            }
            println!(
                "With Docker, copy it to the host: docker compose cp palisade:{} ./palisade-backup",
                out.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("backup failed: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run_backup(cfg: &Config, args: &BackupArgs) -> anyhow::Result<PathBuf> {
    let url = cfg.database_url()?;
    let src = sqlite_path(&url).ok_or_else(|| external_db(&url))?;
    if !src.is_file() {
        bail!("no database at {}", src.display());
    }
    let out = match &args.out {
        Some(p) => p.clone(),
        None => cfg
            .data_dir
            .join("backups")
            .join(format!("palisade-{}", stamp())),
    };
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        private_dir(parent, true).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    // A new folder only: never write into one that exists.
    private_dir(&out, false).with_context(|| format!("cannot create {}", out.display()))?;
    let r = write_backup(cfg, args.without_keys, None, &url, &out).await;
    if r.is_err() {
        // Only the folder this run created, never anything else.
        let _ = std::fs::remove_dir_all(&out);
    }
    r.map(|()| out)
}

async fn write_backup(
    cfg: &Config,
    without_keys: bool,
    before_migration: Option<i64>,
    url: &str,
    out: &Path,
) -> anyhow::Result<()> {
    let copy = out.join(DB_NAME);
    let live = Db::connect(url, 1)
        .await
        .with_context(|| format!("cannot open the database {}", redact_url(url)))?;
    // VACUUM INTO writes one consistent snapshot, also while the server writes.
    let r = sqlx::query("VACUUM INTO ?")
        .bind(copy.display().to_string())
        .execute(live.pool())
        .await;
    live.close().await;
    r.context("VACUUM INTO failed")?;
    set_private(&copy)?;

    let db = Db::connect(&sqlite_url(&copy, true), 1)
        .await
        .context("cannot open the copy")?;
    let schema = check_copy(&db).await;
    let key = key_path(cfg);
    let sealed = if without_keys {
        crate::auth::sealed::sealed_values(&db)
            .await
            .map(|v| v.len())
            .map_err(|e| anyhow::anyhow!("cannot read sealed values: {e}"))
    } else {
        crate::auth::sealed::check_key_file(&db, &key)
            .await
            .map_err(anyhow::Error::msg)
    };
    db.close().await;
    let (schema, sealed) = (schema?, sealed?);

    let mut files = vec![{
        let (size, sha256) = hash_file(&copy)?;
        Entry {
            name: DB_NAME.into(),
            size,
            sha256,
        }
    }];
    if !without_keys {
        if key.is_file() {
            let (size, sha256) = copy_private(&key, &out.join(KEY_NAME))
                .with_context(|| format!("cannot copy {}", key.display()))?;
            files.push(Entry {
                name: KEY_NAME.into(),
                size,
                sha256,
            });
        }
        let tls = cfg.data_dir.join("tls");
        for f in TLS_FILES {
            let p = tls.join(f);
            if !p.is_file() {
                continue;
            }
            private_dir(&out.join("tls"), true)?;
            let (size, sha256) = copy_private(&p, &out.join("tls").join(f))
                .with_context(|| format!("cannot copy {}", p.display()))?;
            files.push(Entry {
                name: format!("tls/{f}"),
                size,
                sha256,
            });
        }
    }
    let m = Manifest {
        format: FORMAT,
        palisade_version: env!("CARGO_PKG_VERSION").into(),
        created_at: jiff::Timestamp::now().to_string(),
        schema_version: schema,
        sealed_values: sealed,
        before_migration,
        files,
    };
    let tmp = out.join(format!("{MANIFEST}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&m)?)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, out.join(MANIFEST))?;
    if out.join("tls").is_dir() {
        sync_dir(&out.join("tls"))?;
    }
    sync_dir(out)?;
    Ok(())
}

// ---- before a migration ----

/// Copies made before a migration: how many are kept.
const KEEP_BEFORE: usize = 3;
const BEFORE: &str = "before-migration-";
const PARTIAL: &str = ".partial";
/// Room asked for beyond the database's own size.
const HEADROOM: u64 = 32 * 1024 * 1024;

/// The migration was not run because there is no backup of the data it would change.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NoBackup(String);

/// A newer Palisade upgraded this database; nothing was changed in it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NewerDatabase(String);

/// The setting with the version that last ran on this database.
pub const LAST_VERSION: &str = "last_version";

/// Say what the way back is when a newer Palisade upgraded this database.
async fn refuse_newer(cfg: &Config, url: &str, db: &Db) -> anyhow::Result<()> {
    let to = db.latest_migration();
    if !db.has_column("_sqlx_migrations", "version").await? {
        return Ok(());
    }
    let at = db.applied_migration().await?;
    if at <= to {
        return Ok(());
    }
    // Versions up to 0.5.1 did not leave their number.
    let by = match db.setting(LAST_VERSION).await {
        Ok(Some(v)) => {
            let v: String = v
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(40)
                .collect();
            format!("Palisade {v}")
        }
        _ => "a newer Palisade".to_owned(),
    };
    let back = if sqlite_path(url).is_some() {
        format!(
            "restore the copy made before that upgrade, in {}: docker compose run --rm palisade restore --yes <folder>",
            cfg.data_dir.join("backups").display()
        )
    } else {
        "restore your own backup from before that upgrade".to_owned()
    };
    bail!(NewerDatabase(format!(
        "the database was upgraded by {by} (schema {at}) and this is {} (schema {to}), which cannot use it. \
         Nothing was changed. Run that version or a newer one again, or to stay on this one, {back}. \
         What was added since that copy is lost",
        crate::VERSION
    )))
}

/// Connect and bring the schema up to date. Data an upgrade would change is backed up
/// first; when that fails nothing is migrated, unless MIGRATE_WITHOUT_BACKUP names
/// exactly this upgrade.
pub async fn open_db(cfg: &Config, max_connections: u32) -> anyhow::Result<Db> {
    let url = cfg.database_url()?;
    let db = Db::connect(&url, max_connections).await?;
    let r = migrate_safely(cfg, &url, &db).await;
    if let Err(e) = r {
        db.close().await;
        return Err(e);
    }
    Ok(db)
}

async fn migrate_safely(cfg: &Config, url: &str, db: &Db) -> anyhow::Result<()> {
    refuse_newer(cfg, url, db).await?;
    let pending = db.pending_on_existing().await?;
    let from = if pending.is_empty() {
        0
    } else {
        db.applied_migration().await?
    };
    let to = db.latest_migration();
    if pending.is_empty() {
        return Ok(db.migrate().await?);
    }
    let made = if cfg.migrate_without_backup == Some(to) {
        tracing::warn!(
            event = "db.migrate_without_backup",
            from,
            to,
            "MIGRATE_WITHOUT_BACKUP={to}: upgrading the database without a backup by Palisade; remove the variable now"
        );
        None
    } else {
        Some(before_migration(cfg, url, db, from, to).await.map_err(|e| {
            let stale = cfg.migrate_without_backup.map_or_else(String::new, |v| {
                format!(" (it is {v} now, which does not name this upgrade)")
            });
            anyhow::Error::new(NoBackup(format!(
                "the database was not upgraded from schema {from} to {to}, and nothing was changed: {e:#}. \
                 Fix that and start again, or go back to the image you ran before. If you have made your own backup, \
                 set MIGRATE_WITHOUT_BACKUP={to}{stale}"
            )))
        })?)
    };
    db.migrate().await.with_context(|| match &made {
        Some(p) => format!(
            "the upgrade from schema {from} to {to} failed; the data as it was is in {}",
            p.display()
        ),
        None => format!("the upgrade from schema {from} to {to} failed"),
    })?;
    if let Some(p) = made {
        tracing::info!(
            event = "db.migrated",
            from,
            to,
            backup = %p.display(),
            "database upgraded. To go back: stop Palisade, set the image to the version you ran before, then: docker compose run --rm palisade restore --yes {}",
            p.display()
        );
        db.audit(crate::db::audit::AuditEntry {
            action: "BACKUP_CREATED",
            outcome: "OK",
            details: Some(format!(
                "before the database upgrade from schema {from} to {to}: {}",
                p.display()
            )),
            transport: Some("SYSTEM"),
            ..Default::default()
        })
        .await;
    }
    Ok(())
}

/// A checked copy of the database as it is now, in DATA_DIR/backups.
async fn before_migration(
    cfg: &Config,
    url: &str,
    db: &Db,
    from: i64,
    to: i64,
) -> anyhow::Result<PathBuf> {
    let Some(src) = sqlite_path(url) else {
        bail!(
            "Palisade can only back up SQLite itself, and DATABASE_URL is {}. Back it up with pg_dump or mysqldump, together with {KEY_NAME}",
            redact_url(url)
        );
    };
    let dir = cfg.data_dir.join("backups");
    private_dir(&dir, true).with_context(|| format!("cannot create {}", dir.display()))?;
    let link = std::fs::symlink_metadata(&dir)?.file_type().is_symlink();
    if !link {
        // What an interrupted start left behind.
        for (p, n) in own_dirs(&dir) {
            if n.partial {
                remove_own(&p);
            }
        }
    }
    let need = db_size(db, &src).await?.saturating_add(HEADROOM);
    let free = free_bytes(&dir).with_context(|| format!("cannot check {}", dir.display()))?;
    if free < need {
        bail!(
            "the backup needs {} MiB free in {} and there are {} MiB",
            need.div_ceil(1024 * 1024),
            dir.display(),
            free / (1024 * 1024)
        );
    }
    let name = format!("{BEFORE}{from}-to-{to}-{}", stamp());
    let tmp = dir.join(format!("{name}{PARTIAL}"));
    private_dir(&tmp, false).with_context(|| format!("cannot create {}", tmp.display()))?;
    // A key lost for good can't open the old values, and this start is about to delete them.
    let lost = cfg.sealed_key_reset && !key_path(cfg).exists();
    let r = write_backup(cfg, lost, Some(to), url, &tmp).await;
    let out = dir.join(name);
    let r = r.and_then(|()| {
        read_manifest(&tmp).context("the backup does not match its own manifest")?;
        std::fs::rename(&tmp, &out).with_context(|| format!("cannot name {}", out.display()))?;
        sync_dir(&dir)?;
        Ok(())
    });
    if let Err(e) = r {
        remove_own(&tmp);
        return Err(e.context("the backup before the upgrade failed"));
    }
    tracing::info!(event = "db.backup", from, to, path = %out.display(), "backed up the database before upgrading it");
    if !link {
        prune(&dir, &out);
    }
    Ok(out)
}

/// What the database takes now, with changes still in its -wal file.
async fn db_size(db: &Db, src: &Path) -> anyhow::Result<u64> {
    let pages: i64 = sqlx::query_scalar("SELECT page_count FROM pragma_page_count()")
        .fetch_one(db.pool())
        .await
        .context("cannot read the database's size")?;
    let size: i64 = sqlx::query_scalar("SELECT page_size FROM pragma_page_size()")
        .fetch_one(db.pool())
        .await
        .context("cannot read the database's size")?;
    let file = std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    let used = u64::try_from(pages.saturating_mul(size)).unwrap_or(0);
    Ok(used.max(file))
}

/// Bytes this process may still write in `dir`.
#[cfg(unix)]
fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    let s = rustix::fs::statvfs(dir)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

#[cfg(not(unix))]
fn free_bytes(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

#[derive(Debug, PartialEq, Eq, Clone)]
struct OwnName {
    from: i64,
    to: i64,
    at: String,
    partial: bool,
}

/// `before-migration-<from>-to-<to>-<time>[.partial]`, exactly.
fn own_name(name: &str) -> Option<OwnName> {
    let (name, partial) = match name.strip_suffix(PARTIAL) {
        Some(n) => (n, true),
        None => (name, false),
    };
    let mut parts = name.strip_prefix(BEFORE)?.split('-');
    let (from, word, to, at) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let time = at.len() == 16
        && at.as_bytes()[8] == b'T'
        && at.ends_with('Z')
        && digits(&at[..8])
        && digits(&at[9..15]);
    if parts.next().is_some() || word != "to" || !digits(from) || !digits(to) || !time {
        return None;
    }
    Some(OwnName {
        from: from.parse().ok()?,
        to: to.parse().ok()?,
        at: at.to_owned(),
        partial,
    })
}

/// Real folders in `dir` named by [`before_migration`].
fn own_dirs(dir: &Path) -> Vec<(PathBuf, OwnName)> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| Some((e.path(), own_name(e.file_name().to_str()?)?)))
        .collect()
}

/// Delete a copy this module made: only the files it writes, and the folder once empty.
/// A folder that holds anything else is left alone.
fn remove_own(dir: &Path) {
    let ours = |p: &Path, names: &[&str]| {
        std::fs::read_dir(p).is_ok_and(|mut l| {
            l.all(|e| e.is_ok_and(|e| e.file_name().to_str().is_some_and(|n| names.contains(&n))))
        })
    };
    let tmp = format!("{MANIFEST}.tmp");
    let journal = format!("{DB_NAME}-journal");
    let top = [DB_NAME, &journal, KEY_NAME, MANIFEST, &tmp];
    let tls = dir.join("tls");
    let has_tls = std::fs::symlink_metadata(&tls).is_ok_and(|m| m.is_dir());
    let mut names = top.to_vec();
    if has_tls {
        names.push("tls");
    }
    if !ours(dir, &names) || (has_tls && !ours(&tls, &TLS_FILES)) {
        tracing::warn!(event = "db.backup_kept", path = %dir.display(), "an old backup folder holds other files too; it was left alone");
        return;
    }
    if has_tls {
        for f in TLS_FILES {
            let _ = std::fs::remove_file(tls.join(f));
        }
        let _ = std::fs::remove_dir(&tls);
    }
    for f in top {
        let _ = std::fs::remove_file(dir.join(f));
    }
    if let Err(e) = std::fs::remove_dir(dir) {
        tracing::warn!(event = "db.backup_kept", path = %dir.display(), error = %e, "could not delete an old backup");
    }
}

/// Keep `newest` and the last few of other upgrades. One per upgrade: a start that fails
/// again and again after its backup must not fill the disk.
fn prune(dir: &Path, newest: &Path) {
    let marked = |p: &Path| {
        std::fs::read(p.join(MANIFEST))
            .ok()
            .and_then(|b| serde_json::from_slice::<Manifest>(&b).ok())
            .is_some_and(|m| m.before_migration.is_some())
    };
    let mut old: Vec<(PathBuf, OwnName)> = own_dirs(dir)
        .into_iter()
        .filter(|(p, n)| !n.partial && p != newest && marked(p))
        .collect();
    old.sort_by(|a, b| b.1.at.cmp(&a.1.at));
    let mut seen: Vec<(i64, i64)> = newest
        .file_name()
        .and_then(|n| own_name(n.to_str()?))
        .map(|n| (n.from, n.to))
        .into_iter()
        .collect();
    for (p, n) in old {
        let upgrade = (n.from, n.to);
        if seen.contains(&upgrade) || seen.len() >= KEEP_BEFORE {
            tracing::info!(event = "db.backup_pruned", path = %p.display(), "deleted an older backup Palisade made before an upgrade");
            remove_own(&p);
        } else {
            seen.push(upgrade);
        }
    }
}

pub async fn restore(cfg: &Config, args: &RestoreArgs) -> ExitCode {
    match run_restore(cfg, args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("restore failed: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Read and check the manifest and every file it lists.
fn read_manifest(from: &Path) -> anyhow::Result<Manifest> {
    let p = from.join(MANIFEST);
    let meta = std::fs::symlink_metadata(&p)
        .with_context(|| format!("{} is not a backup folder (no {MANIFEST})", from.display()))?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        bail!("{} is not a regular file of at most 1 MiB", p.display());
    }
    let m: Manifest = serde_json::from_slice(&std::fs::read(&p)?)
        .with_context(|| format!("{} is not a Palisade manifest", p.display()))?;
    if m.format != FORMAT {
        bail!(
            "backup format {} is not supported by this Palisade (format {FORMAT})",
            m.format
        );
    }
    let mut seen = std::collections::HashSet::new();
    for e in &m.files {
        if !allowed(&e.name) || !seen.insert(e.name.as_str()) {
            bail!("the manifest lists an unexpected file {:?}", e.name);
        }
        let f = from.join(&e.name);
        if !std::fs::symlink_metadata(&f).is_ok_and(|m| m.is_file()) {
            bail!("{} is missing or not a regular file", f.display());
        }
        let (size, sha) = hash_file(&f)?;
        if size != e.size || sha != e.sha256 {
            bail!(
                "{} does not match the manifest (changed or damaged)",
                f.display()
            );
        }
    }
    if !seen.contains(DB_NAME) {
        bail!("the backup holds no {DB_NAME}");
    }
    Ok(m)
}

fn has(m: &Manifest, name: &str) -> bool {
    m.files.iter().any(|e| e.name == name)
}

fn entry<'a>(m: &'a Manifest, name: &str) -> Option<&'a Entry> {
    m.files.iter().find(|e| e.name == name)
}

/// A file to put in place: where it goes and the staged copy beside it.
struct Swap {
    target: PathBuf,
    staged: PathBuf,
}

/// Copy `src` next to `target` and check it against the manifest entry again.
fn stage(src: &Path, target: &Path, e: &Entry, tag: &str) -> anyhow::Result<Swap> {
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    private_dir(dir, true).with_context(|| format!("cannot create {}", dir.display()))?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let staged = dir.join(format!("{name}.restoring-{tag}"));
    let (size, sha) =
        copy_private(src, &staged).with_context(|| format!("cannot write {}", staged.display()))?;
    if size != e.size || sha != e.sha256 {
        let _ = std::fs::remove_file(&staged);
        bail!("{} changed while restoring", src.display());
    }
    Ok(Swap {
        target: target.to_owned(),
        staged,
    })
}

fn list_aside(aside: &[PathBuf]) {
    if !aside.is_empty() {
        println!("The files it replaced were renamed aside, not deleted:");
        for a in aside {
            println!("  {}", a.display());
        }
    }
}

/// Rename `path` aside when it exists; returns the new name.
fn set_aside(path: &Path, tag: &str) -> std::io::Result<Option<PathBuf>> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    let mut to = path.as_os_str().to_owned();
    to.push(format!(".pre-restore-{tag}"));
    let to = PathBuf::from(to);
    std::fs::rename(path, &to)?;
    Ok(Some(to))
}

/// Give a restored file the owner of the file it replaced, else of its folder,
/// so a restore run as root (`--user 0`) leaves files the server can read.
#[cfg(unix)]
fn keep_owner(new: &Path, old: Option<&Path>) {
    use std::os::unix::fs::MetadataExt;
    let Ok(n) = std::fs::metadata(new) else {
        return;
    };
    let reference = old
        .map(Path::to_path_buf)
        .or_else(|| new.parent().map(Path::to_path_buf));
    let Some(Ok(o)) = reference.map(std::fs::metadata) else {
        return;
    };
    if (o.uid(), o.gid()) != (n.uid(), n.gid())
        && let Err(e) = std::os::unix::fs::chown(new, Some(o.uid()), Some(o.gid()))
    {
        eprintln!(
            "warning: cannot give {} the owner {}:{} ({e}); fix it before starting Palisade",
            new.display(),
            o.uid(),
            o.gid()
        );
    }
}

#[cfg(not(unix))]
fn keep_owner(_: &Path, _: Option<&Path>) {}

async fn run_restore(cfg: &Config, args: &RestoreArgs) -> anyhow::Result<()> {
    let url = cfg.database_url()?;
    let target = sqlite_path(&url).ok_or_else(|| external_db(&url))?;
    if crate::healthcheck::server_answers(cfg).await {
        bail!(
            "a Palisade server answers on {}; stop it first (docker compose stop palisade, then docker compose run --rm palisade restore ...)",
            cfg.listen
        );
    }
    let from = &args.from;
    let m = read_manifest(from)?;
    let key = key_path(cfg);
    let backup_key = has(&m, KEY_NAME).then(|| from.join(KEY_NAME));

    let bdb = Db::connect(&sqlite_url(&from.join(DB_NAME), true), 1)
        .await
        .context("cannot open the backup's database")?;
    let checked = async {
        let schema = check_copy(&bdb).await?;
        let opens = match &backup_key {
            Some(k) => crate::auth::sealed::check_key_file(&bdb, k).await,
            None => crate::auth::sealed::check_key_file(&bdb, &key)
                .await
                .map_err(|e| {
                    format!("{e}; the backup holds no {KEY_NAME}, so the current one must open it")
                }),
        };
        anyhow::Ok((schema, opens.map_err(anyhow::Error::msg)?))
    }
    .await;
    bdb.close().await;
    let (schema, sealed) = checked?;

    let key_differs = match &backup_key {
        Some(k) => !crate::auth::sealed::same_key(k, &key).unwrap_or(false),
        None => false,
    };
    let tls_dir = cfg.data_dir.join("tls");
    let tls: Vec<&str> = TLS_FILES
        .into_iter()
        .filter(|f| has(&m, &format!("tls/{f}")))
        .collect();

    println!(
        "Backup from {} (Palisade {}, schema {schema}, {sealed} sealed value(s)): all files match the manifest.",
        m.created_at, m.palisade_version
    );
    println!("Will replace {}.", target.display());
    if key_differs {
        println!("Will replace {} with the backup's key.", key.display());
    } else {
        println!("Keeps {} (it opens the backup).", key.display());
    }
    if !tls.is_empty() {
        println!("Will replace the TLS files in {}.", tls_dir.display());
    }
    if !args.yes {
        println!("Checks passed and nothing was changed. Run again with --yes to restore.");
        return Ok(());
    }

    // Stage every copy first, so a full disk or a bad file changes nothing.
    let tag = crate::db::now_ms().to_string();
    if !tls.is_empty() && !tls_dir.exists() {
        private_dir(&tls_dir, true)
            .with_context(|| format!("cannot create {}", tls_dir.display()))?;
        keep_owner(&tls_dir, None);
    }
    let mut swaps = Vec::new();
    let staged = (|| {
        let e = entry(&m, DB_NAME).context("no database entry")?;
        swaps.push(stage(&from.join(DB_NAME), &target, e, &tag)?);
        if key_differs && let (Some(k), Some(e)) = (&backup_key, entry(&m, KEY_NAME)) {
            swaps.push(stage(k, &key, e, &tag)?);
        }
        for f in &tls {
            let name = format!("tls/{f}");
            let e = entry(&m, &name).context("no TLS entry")?;
            swaps.push(stage(&from.join(&name), &tls_dir.join(f), e, &tag)?);
        }
        anyhow::Ok(())
    })();
    if let Err(e) = staged {
        for s in &swaps {
            let _ = std::fs::remove_file(&s.staged);
        }
        return Err(e);
    }

    let mut aside = Vec::new();
    // SQLite would replay an old -wal into the restored file: move them aside too.
    for ext in ["-wal", "-shm"] {
        let mut p = target.as_os_str().to_owned();
        p.push(ext);
        if let Some(a) = set_aside(Path::new(&p), &tag)? {
            aside.push(a);
        }
    }
    for s in &swaps {
        let old = set_aside(&s.target, &tag)
            .with_context(|| format!("cannot rename {} aside", s.target.display()))?;
        std::fs::rename(&s.staged, &s.target)
            .with_context(|| format!("cannot put {} in place", s.target.display()))?;
        keep_owner(&s.target, old.as_deref());
        if let Some(dir) = s.target.parent().filter(|p| !p.as_os_str().is_empty()) {
            sync_dir(dir)?;
        }
        aside.extend(old);
    }

    // Open it as a start would: migrations, then the key check.
    let db = match Db::open(&url, 1).await {
        Ok(db) => db,
        Err(e) => {
            list_aside(&aside);
            return Err(e).context("the restored database does not open");
        }
    };
    let sealer = crate::auth::sealed::Sealer::new(key.clone());
    let mut ready = sealer.prepare(&db, &cfg.data_dir, false).await;
    if ready.is_ok() {
        // Sessions ended after the backup was made would be valid again.
        match sqlx::query(db.sql("DELETE FROM sessions"))
            .execute(db.pool())
            .await
        {
            Ok(r) => {
                db.audit(crate::db::audit::AuditEntry {
                    action: "BACKUP_RESTORED",
                    outcome: "OK",
                    details: Some(format!(
                        "backup from {}, schema {schema}; {} session(s) ended",
                        m.created_at,
                        r.rows_affected()
                    )),
                    transport: Some("SYSTEM"),
                    ..Default::default()
                })
                .await;
            }
            Err(e) => {
                ready = Err(anyhow::Error::from(e)
                    .context("sign-in sessions in the backup could not be ended"));
            }
        }
    }
    db.close().await;
    if ready.is_ok() {
        println!("Restored. Every sign-in session was ended.");
    }
    list_aside(&aside);
    ready.context("the restored files are in place but not ready to start")?;
    println!(
        "API and agent tokens revoked after the backup was made work again: revoke them again. Then start Palisade."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_folder_names_count() {
        let n = own_name("before-migration-27-to-28-20261226T020437Z").expect("ours");
        assert_eq!((n.from, n.to, n.partial), (27, 28, false));
        assert!(
            own_name("before-migration-27-to-28-20261226T020437Z.partial")
                .is_some_and(|n| n.partial)
        );
        for other in [
            "palisade-20261226T020437Z",
            "before-migration-27-to-28",
            "before-migration-27-to-28-20261226T020437Z-mine",
            "before-migration-x-to-28-20261226T020437Z",
            "before-migration-27-to-28-20261226T020437Z.bak",
            "before-migration-27-to-28-2026-12-26",
        ] {
            assert_eq!(own_name(other), None, "{other}");
        }
    }

    #[test]
    fn sqlite_paths() {
        assert_eq!(
            sqlite_path("sqlite:///app/data/palisade.db"),
            Some(PathBuf::from("/app/data/palisade.db"))
        );
        assert_eq!(
            sqlite_path("sqlite://./data/palisade.db?mode=rwc"),
            Some(PathBuf::from("./data/palisade.db"))
        );
        assert_eq!(sqlite_path("sqlite::memory:"), None);
        assert_eq!(sqlite_path("postgres://h/db"), None);
    }

    #[test]
    fn manifest_names_stay_inside() {
        assert!(allowed("palisade.db"));
        assert!(allowed("tls/cert.pem"));
        for bad in [
            "../palisade.db",
            "tls/../secret.key",
            "/etc/passwd",
            "tls/x",
        ] {
            assert!(!allowed(bad), "{bad}");
        }
    }
}
