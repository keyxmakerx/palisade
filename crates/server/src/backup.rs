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
    let r = write_backup(cfg, args, &url, &out).await;
    if r.is_err() {
        // Only the folder this run created, never anything else.
        let _ = std::fs::remove_dir_all(&out);
    }
    r.map(|()| out)
}

async fn write_backup(
    cfg: &Config,
    args: &BackupArgs,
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
    let sealed = if args.without_keys {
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
    if !args.without_keys {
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
