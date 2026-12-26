//! Encrypts small secrets kept in the database (TOTP seeds, alert destination
//! URLs and tokens) with AES-256-GCM. The key lives in a file next to the
//! database, or in `SECRET_KEY_FILE`, so a stolen database alone reveals nothing.
//!
//! [`Sealer::prepare`] runs once at start: it makes a key only for a database
//! that holds no sealed values yet, and refuses to start when the key is
//! missing, unreadable or not the one the stored values were sealed with.
//! An unusable key file with nothing sealed yet is only reported, never replaced.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::Row;

use crate::db::Db;

const PREFIX: &str = "v1:";

/// The env switch that deletes sealed values when their key is lost for good.
pub const RESET_ENV: &str = "SEALED_KEY_RESET";

pub struct Sealer {
    path: PathBuf,
    key: OnceLock<Result<[u8; 32], String>>,
}

/// A sealed value found in the database.
#[derive(Debug)]
pub struct SealedValue {
    /// What it is, for messages: "2FA seed" or "alert destination".
    pub what: &'static str,
    /// The row it belongs to (a user or destination id).
    pub owner: String,
    /// The context it was sealed with, when known.
    pub context: Option<String>,
    pub value: String,
}

/// Every sealed value in the database. A new sealed column must be added here,
/// so a lost key is caught at start instead of breaking that feature later.
/// Works on the schema of any release: a backup made before a migration has the old one.
pub async fn sealed_values(db: &Db) -> Result<Vec<SealedValue>, crate::db::DbError> {
    let mut out = Vec::new();
    for r in rows(
        db,
        ("user_totp", "secret"),
        "SELECT user_id, secret FROM user_totp",
    )
    .await?
    {
        let user: String = r.try_get("user_id")?;
        out.push(SealedValue {
            what: "2FA seed",
            context: Some(format!("totp:{user}")),
            owner: user,
            value: r.try_get("secret")?,
        });
    }
    for r in rows(
        db,
        ("alert_destinations", "token_sealed"),
        "SELECT id, url_sealed, token_sealed FROM alert_destinations",
    )
    .await?
    {
        let id: String = r.try_get("id")?;
        out.push(SealedValue {
            what: "alert destination",
            context: Some(crate::db::alerts::url_context(&id)),
            owner: id.clone(),
            value: r.try_get("url_sealed")?,
        });
        if let Some(t) = r.try_get::<Option<String>, _>("token_sealed")? {
            out.push(SealedValue {
                what: "alert destination",
                context: Some(crate::db::alerts::token_context(&id)),
                owner: id,
                value: t,
            });
        }
    }
    for r in rows(
        db,
        ("decoy_services", "seed_sealed"),
        "SELECT id, seed_sealed FROM decoy_services WHERE seed_sealed <> ''",
    )
    .await?
    {
        let id: String = r.try_get("id")?;
        out.push(SealedValue {
            what: "decoy seed",
            context: Some(crate::decoyd::seed_context(&id)),
            owner: id,
            value: r.try_get("seed_sealed")?,
        });
    }
    for r in rows(
        db,
        ("canaries", "bait"),
        "SELECT id, bait FROM canaries WHERE bait IS NOT NULL",
    )
    .await?
    {
        let id: String = r.try_get("id")?;
        out.push(SealedValue {
            what: "bait file",
            context: Some(crate::canary::bait_context(&id)),
            owner: id,
            value: r.try_get("bait")?,
        });
    }
    for r in rows(
        db,
        ("settings", "value"),
        "SELECT name, value FROM settings WHERE name = 'crowdsec.connection'",
    )
    .await?
    {
        let row: String = r.try_get("value")?;
        if let Some(value) = crate::crowdsec::sealed_password(&row) {
            out.push(SealedValue {
                what: "CrowdSec password",
                context: Some(crate::crowdsec::PASSWORD_CONTEXT.to_owned()),
                owner: crate::crowdsec::SAVED.to_owned(),
                value,
            });
        }
    }
    Ok(out)
}

/// The rows of `query`, or none when this schema does not have `needs` yet.
async fn rows(
    db: &Db,
    needs: (&'static str, &'static str),
    query: &'static str,
) -> Result<Vec<sqlx::any::AnyRow>, crate::db::DbError> {
    if !db.has_column(needs.0, needs.1).await? {
        return Ok(Vec::new());
    }
    Ok(sqlx::query(db.sql(query)).fetch_all(db.pool()).await?)
}

/// Sign-in provider secrets the Java version kept in `auth_provider_settings.encrypted_secret`.
/// Palisade never reads that column (OIDC and LDAP secrets come from the environment), so
/// they are only reported, never counted as values the key must open.
async fn java_provider_secrets(db: &Db) -> Result<i64, crate::db::DbError> {
    let r = sqlx::query(db.sql(
        "SELECT COUNT(*) AS n FROM auth_provider_settings \
         WHERE encrypted_secret IS NOT NULL AND encrypted_secret <> ''",
    ))
    .fetch_one(db.pool())
    .await?;
    Ok(r.try_get("n")?)
}

/// "3 2FA seed(s), 1 alert destination(s)".
fn summary(values: &[SealedValue]) -> String {
    let mut kinds: Vec<(&str, usize)> = Vec::new();
    for v in values {
        match kinds.iter_mut().find(|(w, _)| *w == v.what) {
            Some((_, n)) => *n += 1,
            None => kinds.push((v.what, 1)),
        }
    }
    kinds
        .iter()
        .map(|(w, n)| format!("{n} {w}(s)"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl Sealer {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            key: OnceLock::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn key(&self) -> Result<LessSafeKey, String> {
        // Never creates a key: only `prepare` may, after checking the database.
        let k = self
            .key
            .get_or_init(|| match read_key(&self.path) {
                Ok(Some(k)) => Ok(k),
                Ok(None) => Err(format!("{} is missing", self.path.display())),
                Err(e) => Err(e),
            })
            .clone()?;
        let unbound = UnboundKey::new(&AES_256_GCM, &k).map_err(|_| "bad key".to_owned())?;
        Ok(LessSafeKey::new(unbound))
    }

    /// Load the key, or make one for a database without sealed values. Refuses
    /// (with the file, `data_dir` and the fix) when stored values cannot be opened.
    /// With `reset`, a missing key is replaced and every sealed value deleted.
    pub async fn prepare(&self, db: &Db, data_dir: &Path, reset: bool) -> anyhow::Result<()> {
        let values = sealed_values(db)
            .await
            .map_err(|e| anyhow::anyhow!("cannot check the database for sealed values: {e}"))?;
        if let Ok(n) = java_provider_secrets(db).await
            && n > 0
        {
            tracing::warn!(
                event = "secret_key.java_provider_secrets",
                count = n,
                "auth_provider_settings holds {n} sign-in provider secret(s) from the Java version; Palisade does not use them (set OIDC/LDAP secrets in the environment)"
            );
        }
        let path = self.path.display();
        let dir = data_dir.display();
        let key = match read_key(&self.path) {
            Ok(Some(k)) => {
                check_key(&k, &values).map_err(|n| {
                    anyhow::anyhow!(
                        "the secret key {path} does not open the {n} sealed value(s) in the database ({}); \
                         it is not the key they were sealed with. Put back the matching key from your backup \
                         of DATA_DIR ({dir}) or point SECRET_KEY_FILE at it. If that key is lost for good, \
                         move {path} away and start once with {RESET_ENV}=1 (see docs/SECURITY.md)",
                        summary(&values)
                    )
                })?;
                if reset {
                    tracing::warn!(
                        event = "secret_key.reset_ignored",
                        "{RESET_ENV} is set but the secret key is present, so nothing was deleted; remove {RESET_ENV}"
                    );
                }
                k
            }
            Ok(None) if values.is_empty() => create_key(&self.path)?,
            Ok(None) if reset => {
                wipe(db, &values).await?;
                let k = create_key(&self.path)?;
                reseed_decoys(db, &k, &values).await?;
                tracing::error!(
                    event = "secret_key.reset",
                    path = %path,
                    deleted = %summary(&values),
                    "{RESET_ENV} is set and the secret key was missing: made a new key and deleted every sealed value; \
                     affected users must set up their authenticator app again and alert destinations added in the UI \
                     must be added again; each decoy gets a new persona. Remove {RESET_ENV} now"
                );
                k
            }
            Ok(None) => anyhow::bail!(
                "the secret key {path} is missing, but the database holds {} sealed with it. \
                 Restore {path} from your backup of DATA_DIR ({dir}), or point SECRET_KEY_FILE at the key. \
                 Palisade does not make a new key here because that would lock those values away for good. \
                 If the key is lost for good, start once with {RESET_ENV}=1 to delete them (see docs/SECURITY.md)",
                summary(&values)
            ),
            // Nothing is sealed yet, so nothing is locked away: start, keep the file as it is
            // (it may be a mount that is fixed later) and say what cannot work until then.
            Err(e) if values.is_empty() => {
                tracing::error!(
                    event = "secret_key.unusable",
                    path = %path,
                    "{e}. No sealed values exist yet, so Palisade starts, but authenticator-app 2FA and \
                     alert destinations added in the UI cannot be saved until the key file is fixed or removed \
                     (Palisade never overwrites an existing key file)"
                );
                return Ok(());
            }
            Err(e) => anyhow::bail!(
                "{e}. Restore the key from your backup of DATA_DIR ({dir}); never replace it with a new one \
                 while the database holds sealed values"
            ),
        };
        match self.key.get() {
            Some(Ok(k)) if *k != key => anyhow::bail!("the secret key changed while starting"),
            Some(_) => {}
            None => {
                let _ = self.key.set(Ok(key));
            }
        }
        Ok(())
    }

    /// Encrypt `plain`; `context` binds the result to its use (e.g. the user id).
    pub fn seal(&self, plain: &[u8], context: &str) -> Result<String, String> {
        seal_with(&self.key()?, plain, context)
    }

    pub fn open(&self, sealed: &str, context: &str) -> Result<Vec<u8>, String> {
        open_with(&self.key()?, sealed, context)
    }
}

fn less_safe(k: &[u8; 32]) -> Result<LessSafeKey, String> {
    UnboundKey::new(&AES_256_GCM, k)
        .map(LessSafeKey::new)
        .map_err(|_| "bad key".to_owned())
}

fn seal_with(key: &LessSafeKey, plain: &[u8], context: &str) -> Result<String, String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "no randomness".to_owned())?;
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(context.as_bytes()),
        &mut buf,
    )
    .map_err(|_| "seal failed".to_owned())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf);
    Ok(format!("{PREFIX}{}", B64.encode(out)))
}

fn open_with(key: &LessSafeKey, sealed: &str, context: &str) -> Result<Vec<u8>, String> {
    let raw = sealed
        .strip_prefix(PREFIX)
        .and_then(|s| B64.decode(s).ok())
        .filter(|r| r.len() > NONCE_LEN)
        .ok_or_else(|| "not a sealed value".to_owned())?;
    let (n, ct) = raw.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(n).map_err(|_| "bad nonce".to_owned())?;
    let mut buf = ct.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(context.as_bytes()), &mut buf)
        .map_err(|_| "cannot decrypt (wrong key or altered)".to_owned())?;
    Ok(plain.to_vec())
}

/// Ok when the key opens the stored values, else how many could be checked.
/// One value that fails among good ones is logged, not fatal: the key is right.
fn check_key(k: &[u8; 32], values: &[SealedValue]) -> Result<(), usize> {
    let Ok(key) = less_safe(k) else {
        return Err(values.len());
    };
    let checkable: Vec<&SealedValue> = values.iter().filter(|v| v.context.is_some()).collect();
    let bad: Vec<&&SealedValue> = checkable
        .iter()
        .filter(|v| open_with(&key, &v.value, v.context.as_deref().unwrap_or("")).is_err())
        .collect();
    if !checkable.is_empty() && bad.len() == checkable.len() {
        return Err(checkable.len());
    }
    for v in bad {
        tracing::error!(event = "secret_key.value_unreadable", what = v.what, owner = %v.owner, "a sealed value cannot be decrypted with the current key (altered in the database?)");
    }
    Ok(())
}

/// For `palisade backup` and `restore`: Ok(count) when the key file at `path`
/// opens the sealed values in `db` (or there are none), else why not. Never
/// makes a key and never shows its bytes.
pub async fn check_key_file(db: &Db, path: &Path) -> Result<usize, String> {
    let values = sealed_values(db)
        .await
        .map_err(|e| format!("cannot read sealed values: {e}"))?;
    match read_key(path)? {
        Some(k) => check_key(&k, &values).map(|()| values.len()).map_err(|n| {
            format!(
                "{} does not open the {n} sealed value(s) in the database ({})",
                path.display(),
                summary(&values)
            )
        }),
        None if values.is_empty() => Ok(0),
        None => Err(format!(
            "{} is missing, but the database holds {}",
            path.display(),
            summary(&values)
        )),
    }
}

/// Whether two key files hold the same key; both must be readable.
pub fn same_key(a: &Path, b: &Path) -> Result<bool, String> {
    Ok(read_key(a)? == read_key(b)?)
}

/// Delete every sealed value (the escape hatch after a lost key).
async fn wipe(db: &Db, values: &[SealedValue]) -> anyhow::Result<()> {
    let mut users: Vec<&str> = values
        .iter()
        .filter(|v| v.what == "2FA seed")
        .map(|v| v.owner.as_str())
        .collect();
    users.dedup();
    for u in users {
        db.disable_totp(u).await?;
        let name = db
            .user_by_id(u)
            .await
            .ok()
            .flatten()
            .map_or_else(|| u.to_owned(), |x| x.username);
        tracing::warn!(event = "secret_key.reset_totp", user = %name, "authenticator-app 2FA removed because its key was lost; the user must set it up again");
        db.audit(crate::db::audit::AuditEntry {
            username: Some(name),
            action: "MFA_RESET_KEY_LOST",
            outcome: "OK",
            details: Some(format!("{RESET_ENV}: authenticator app removed")),
            transport: Some("SYSTEM"),
            ..Default::default()
        })
        .await;
    }
    // An unopenable seed or bait left behind would make the next start refuse the new key.
    for q in [
        "UPDATE decoy_services SET seed_sealed = ''",
        "UPDATE canaries SET bait = NULL WHERE bait IS NOT NULL",
        "DELETE FROM settings WHERE name = 'crowdsec.connection'",
    ] {
        sqlx::query(db.sql(q)).execute(db.pool()).await?;
    }
    sqlx::query(db.sql("DELETE FROM alert_destinations"))
        .execute(db.pool())
        .await?;
    sqlx::query(db.sql(
        "UPDATE auth_provider_settings SET encrypted_secret = NULL WHERE encrypted_secret IS NOT NULL",
    ))
    .execute(db.pool())
    .await?;
    db.audit(crate::db::audit::AuditEntry {
        action: "SECRET_KEY_RESET",
        outcome: "OK",
        details: Some(format!("deleted {}", summary(values))),
        transport: Some("SYSTEM"),
        ..Default::default()
    })
    .await;
    Ok(())
}

/// Give each decoy whose seed [`wipe`] removed a new one under the new key.
async fn reseed_decoys(db: &Db, key: &[u8; 32], values: &[SealedValue]) -> anyhow::Result<()> {
    let key = less_safe(key).map_err(anyhow::Error::msg)?;
    for v in values.iter().filter(|v| v.what == "decoy seed") {
        let context = crate::decoyd::seed_context(&v.owner);
        let sealed =
            seal_with(&key, &crate::decoyd::new_seed(), &context).map_err(anyhow::Error::msg)?;
        db.set_decoy_seed(&v.owner, &sealed).await?;
    }
    Ok(())
}

/// The key in `path`; None when the file does not exist.
fn read_key(path: &Path) -> Result<Option<[u8; 32]>, String> {
    match std::fs::read(path) {
        Ok(b) => {
            let s = String::from_utf8_lossy(&b);
            let k = B64.decode(s.trim().trim_end_matches('=')).map_err(|_| {
                format!(
                    "{} is not a valid key file (it must hold a base64 32-byte key)",
                    path.display()
                )
            })?;
            <[u8; 32]>::try_from(k.as_slice())
                .map(Some)
                .map_err(|_| format!("{} must hold a 32-byte key", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "cannot read the secret key {} ({e}); on the host run: sudo chown {} <file> (keep it chmod 600)",
            path.display(),
            crate::config::run_as()
        )),
        Err(e) => Err(format!(
            "cannot read the secret key {} ({e})",
            path.display()
        )),
    }
}

/// Make a new key file (0600). Another instance may win the race: then use its key.
fn create_key(path: &Path) -> anyhow::Result<[u8; 32]> {
    let mut k = [0u8; 32];
    SystemRandom::new()
        .fill(&mut k)
        .map_err(|_| anyhow::anyhow!("no randomness"))?;
    match write_new(path, &B64.encode(k)) {
        Ok(()) => {
            tracing::info!(event = "secret_key.created", path = %path.display(), "created the key that encrypts stored secrets; back it up with the database");
            Ok(k)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_key(path)
            .map_err(|e| anyhow::anyhow!(e))?
            .ok_or_else(|| anyhow::anyhow!("{} vanished while starting", path.display())),
        Err(e) => Err(anyhow::anyhow!(
            "cannot create the secret key {} ({e}); DATA_DIR must be writable, or set SECRET_KEY_FILE to an existing key",
            path.display()
        )),
    }
}

fn write_new(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_key() -> PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        std::env::temp_dir().join(format!("palisade-key-{}", crate::db::new_id()))
    }

    async fn db() -> Db {
        Db::open("sqlite::memory:", 1).await.expect("db")
    }

    #[tokio::test]
    async fn round_trip_and_context_binding() {
        let p = temp_key();
        let s = Sealer::new(p.clone());
        s.prepare(&db().await, Path::new("/data"), false)
            .await
            .expect("fresh database makes a key");
        let c = s.seal(b"seed", "user-1").expect("seal");
        assert!(c.starts_with("v1:"));
        assert_eq!(s.open(&c, "user-1").expect("open"), b"seed");
        assert!(s.open(&c, "user-2").is_err(), "bound to its user");
        // A new process reads the same key back.
        let again = Sealer::new(p.clone());
        assert_eq!(again.open(&c, "user-1").expect("open"), b"seed");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn never_creates_a_key_outside_prepare() {
        let p = temp_key();
        let s = Sealer::new(p.clone());
        assert!(s.seal(b"x", "c").is_err());
        assert!(!p.exists());
    }

    /// A database with one user's 2FA seed sealed under the key in `p`.
    async fn with_seed(p: &Path) -> (Db, String, String) {
        let db = db().await;
        let s = Sealer::new(p.to_path_buf());
        s.prepare(&db, Path::new("/data"), false)
            .await
            .expect("fresh");
        let u = db
            .create_user("alice", "x", crate::auth::Role::Viewer, false)
            .await
            .expect("user");
        let sealed = s.seal(b"seed", &format!("totp:{}", u.id)).expect("seal");
        db.enable_totp(&u.id, &sealed, 0, &[]).await.expect("totp");
        (db, u.id, sealed)
    }

    #[tokio::test]
    async fn fresh_database_gets_a_private_key() {
        let p = temp_key();
        Sealer::new(p.clone())
            .prepare(&db().await, Path::new("/data"), false)
            .await
            .expect("prepare");
        let k = read_key(&p).expect("read").expect("made");
        assert_eq!(k.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(&p);
    }

    #[tokio::test]
    async fn missing_key_with_sealed_rows_refuses_to_start() {
        let p = temp_key();
        let (db, user, sealed) = with_seed(&p).await;
        let original = std::fs::read(&p).expect("key");
        std::fs::remove_file(&p).expect("lose the key");
        let err = Sealer::new(p.clone())
            .prepare(&db, Path::new("/srv/palisade-data"), false)
            .await
            .expect_err("refuses")
            .to_string();
        assert!(err.contains(&p.display().to_string()), "{err}");
        assert!(err.contains("/srv/palisade-data"), "{err}");
        assert!(err.contains("1 2FA seed(s)"), "{err}");
        assert!(err.contains(RESET_ENV), "{err}");
        assert!(!p.exists(), "no new key was made");
        // The right key, put back, works.
        std::fs::write(&p, &original).expect("restore");
        let s = Sealer::new(p.clone());
        s.prepare(&db, Path::new("/data"), false).await.expect("ok");
        assert_eq!(
            s.open(&sealed, &format!("totp:{user}")).expect("open"),
            b"seed"
        );
        let _ = std::fs::remove_file(&p);
    }

    #[tokio::test]
    async fn wrong_or_broken_key_refuses_to_start() {
        let p = temp_key();
        let (db, _, _) = with_seed(&p).await;
        std::fs::remove_file(&p).expect("rm");
        write_new(&p, &B64.encode([7u8; 32])).expect("other key");
        let err = Sealer::new(p.clone())
            .prepare(&db, Path::new("/data"), false)
            .await
            .expect_err("wrong key")
            .to_string();
        assert!(err.contains("does not open"), "{err}");
        // Even with the reset switch: a key that is present is never replaced.
        assert!(
            Sealer::new(p.clone())
                .prepare(&db, Path::new("/data"), true)
                .await
                .is_err()
        );
        std::fs::write(&p, "short").expect("garbage");
        let err = Sealer::new(p.clone())
            .prepare(&db, Path::new("/data"), false)
            .await
            .expect_err("broken")
            .to_string();
        assert!(
            err.contains("not a valid key file") || err.contains("32-byte"),
            "{err}"
        );
        let _ = std::fs::remove_file(&p);
    }

    /// A broken key file before anything is sealed: start (an upgrade is not
    /// blocked), never overwrite it, and refuse to seal until it is fixed.
    #[tokio::test]
    async fn a_broken_key_with_nothing_sealed_starts_but_seals_nothing() {
        let p = temp_key();
        let db = db().await;
        std::fs::write(&p, "short").expect("garbage");
        let s = Sealer::new(p.clone());
        s.prepare(&db, Path::new("/data"), false)
            .await
            .expect("starts");
        assert_eq!(std::fs::read_to_string(&p).expect("kept"), "short");
        assert!(
            s.seal(b"x", "c").is_err(),
            "nothing sealed with a broken key"
        );
        s.prepare(&db, Path::new("/data"), true)
            .await
            .expect("reset changes nothing");
        assert_eq!(std::fs::read_to_string(&p).expect("kept"), "short");
        let _ = std::fs::remove_file(&p);
    }

    /// The Java version's provider secrets are not values this key must open.
    #[tokio::test]
    async fn java_provider_secrets_do_not_block_a_new_key() {
        let p = temp_key();
        let db = db().await;
        sqlx::query(db.sql(
            "INSERT INTO auth_provider_settings (provider, settings_json, encrypted_secret, updated_at, updated_by) \
             VALUES ('oidc', '{}', 'java-era-ciphertext', 0, 'admin')",
        ))
        .execute(db.pool())
        .await
        .expect("insert");
        assert!(sealed_values(&db).await.expect("q").is_empty());
        assert_eq!(java_provider_secrets(&db).await.expect("n"), 1);
        Sealer::new(p.clone())
            .prepare(&db, Path::new("/data"), false)
            .await
            .expect("a key is made");
        assert!(p.exists());
        let _ = std::fs::remove_file(&p);
    }

    #[tokio::test]
    async fn alert_destinations_count_as_sealed_data() {
        let p = temp_key();
        let db = db().await;
        let s = Sealer::new(p.clone());
        s.prepare(&db, Path::new("/data"), false)
            .await
            .expect("fresh");
        let id = crate::db::new_id();
        db.create_alert_dest(&crate::db::alerts::AlertDest {
            id: id.clone(),
            name: "n".into(),
            format: "json".into(),
            host: "h.example".into(),
            url_sealed: s
                .seal(b"https://h.example/x", &crate::db::alerts::url_context(&id))
                .expect("seal"),
            token_sealed: None,
            send_scans: true,
            send_clean: false,
            send_intrusion: true,
            send_health: true,
            enabled: true,
            created_at: 0,
            updated_at: 0,
            updated_by: None,
        })
        .await
        .expect("insert");
        std::fs::remove_file(&p).expect("rm");
        let err = Sealer::new(p.clone())
            .prepare(&db, Path::new("/data"), false)
            .await
            .expect_err("refuses")
            .to_string();
        assert!(err.contains("1 alert destination(s)"), "{err}");
        let _ = std::fs::remove_file(&p);
    }

    #[tokio::test]
    async fn reset_deletes_sealed_values_and_makes_a_new_key() {
        let p = temp_key();
        let (db, user, _) = with_seed(&p).await;
        std::fs::remove_file(&p).expect("rm");
        let s = Sealer::new(p.clone());
        s.prepare(&db, Path::new("/data"), true)
            .await
            .expect("reset");
        assert!(p.exists());
        assert!(db.totp(&user).await.expect("q").is_none(), "seed removed");
        assert!(sealed_values(&db).await.expect("q").is_empty());
        let audit = db.recent_audit(10).await.expect("audit");
        assert!(audit.iter().any(|a| a.action == "SECRET_KEY_RESET"));
        assert!(audit.iter().any(|a| a.action == "MFA_RESET_KEY_LOST"));
        // The next start is normal.
        Sealer::new(p.clone())
            .prepare(&db, Path::new("/data"), false)
            .await
            .expect("normal start");
        let _ = std::fs::remove_file(&p);
    }

    /// Every sealed column, or a lost key is only noticed when that feature breaks; and a
    /// reset has to clear them all, or the start after it refuses the new key.
    #[tokio::test]
    async fn decoy_seeds_and_bait_count_and_a_reset_leaves_a_working_start() {
        let p = temp_key();
        let db = db().await;
        let s = Sealer::new(p.clone());
        s.prepare(&db, Path::new("/data"), false)
            .await
            .expect("fresh");
        let seed = s
            .seal(&[7; 32], &crate::decoyd::seed_context("d1"))
            .expect("seal");
        db.create_decoy_service("d1", "decoy", None, &seed, "admin")
            .await
            .expect("decoy");
        let bait = s
            .seal(b"KEY=x", &crate::canary::bait_context("c1"))
            .expect("seal");
        db.add_kit_canary("c1", None, "/srv/.env", "k1", &bait, "admin")
            .await
            .expect("canary");
        let mut what: Vec<_> = sealed_values(&db)
            .await
            .expect("q")
            .iter()
            .map(|v| v.what)
            .collect();
        what.sort_unstable();
        assert_eq!(what, ["bait file", "decoy seed"]);

        std::fs::remove_file(&p).expect("rm");
        Sealer::new(p.clone())
            .prepare(&db, Path::new("/data"), true)
            .await
            .expect("reset");
        let next = Sealer::new(p.clone());
        next.prepare(&db, Path::new("/data"), false)
            .await
            .expect("the start after a reset");
        let left = sealed_values(&db).await.expect("q");
        assert_eq!(left.len(), 1, "a new decoy seed, no bait");
        let seed = next
            .open(&left[0].value, &crate::decoyd::seed_context("d1"))
            .expect("opens");
        assert!(seed.len() == 32 && seed != [7; 32]);
        let _ = std::fs::remove_file(&p);
    }
}
