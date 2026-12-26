//! `palisade backup` and `palisade restore` end to end on SQLite.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use palisade::auth::Role;
use palisade::auth::sealed::{Sealer, check_key_file};
use palisade::backup::{backup, open_db, restore};
use palisade::config::{BackupArgs, Cli, Config, RestoreArgs};
use palisade::db::Db;

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("palisade-{tag}-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&d).expect("dir");
    d
}

async fn cfg(data: &Path) -> Config {
    // Nothing listens there, so restore does not see a running server.
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    Cli::parse_from([
        "palisade",
        "--data-dir",
        data.to_str().expect("utf8"),
        "--listen",
        &format!("127.0.0.1:{port}"),
    ])
    .config
}

fn url(data: &Path) -> String {
    format!("sqlite://{}", data.join("palisade.db").display())
}

/// A database with one user whose 2FA seed is sealed with DATA_DIR/secret.key.
async fn seed(data: &Path) -> String {
    let db = Db::open(&url(data), 1).await.expect("db");
    let s = Sealer::new(data.join("secret.key"));
    s.prepare(&db, data, false).await.expect("key");
    let u = db
        .create_user("alice", "x", Role::Viewer, false)
        .await
        .expect("user");
    let sealed = s.seal(b"seed", &format!("totp:{}", u.id)).expect("seal");
    db.enable_totp(&u.id, &sealed, 0, &[]).await.expect("totp");
    db.close().await;
    std::fs::create_dir_all(data.join("tls")).expect("tls");
    std::fs::write(data.join("tls/cert.pem"), "cert").expect("cert");
    u.id
}

async fn has_user(data: &Path, id: &str) -> bool {
    let db = Db::connect(&url(data), 1).await.expect("db");
    let r = db.user_by_id(id).await.expect("query").is_some();
    db.close().await;
    r
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
}

#[tokio::test]
async fn backup_then_restore_brings_back_data_and_key() {
    let data = scratch("bk-data");
    let id = seed(&data).await;
    let c = cfg(&data).await;
    let out = scratch("bk-out").join("set");
    let args = BackupArgs {
        out: Some(out.clone()),
        without_keys: false,
    };
    assert_eq!(backup(&c, &args).await, ExitCode::SUCCESS);
    for f in ["palisade.db", "secret.key", "tls/cert.pem", "manifest.json"] {
        assert!(out.join(f).is_file(), "{f}");
    }
    #[cfg(unix)]
    {
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join("secret.key")), 0o600);
        assert_eq!(mode(&out.join("palisade.db")), 0o600);
    }
    // The folder must be new.
    assert_eq!(backup(&c, &args).await, ExitCode::FAILURE);

    // Lose the user and the key.
    let db = Db::connect(&url(&data), 1).await.expect("db");
    sqlx::query("DELETE FROM users")
        .execute(db.pool())
        .await
        .expect("delete");
    db.close().await;
    std::fs::remove_file(data.join("secret.key")).expect("rm key");

    let mut r = RestoreArgs {
        from: out.clone(),
        yes: false,
    };
    assert_eq!(restore(&c, &r).await, ExitCode::SUCCESS);
    assert!(!has_user(&data, &id).await, "a check alone changes nothing");
    assert!(!data.join("secret.key").exists());

    r.yes = true;
    assert_eq!(restore(&c, &r).await, ExitCode::SUCCESS);
    assert!(has_user(&data, &id).await);
    let db = Db::connect(&url(&data), 1).await.expect("db");
    assert_eq!(
        check_key_file(&db, &data.join("secret.key")).await,
        Ok(1),
        "the restored key opens the restored seed"
    );
    db.close().await;
    let aside = std::fs::read_dir(&data)
        .expect("ls")
        .filter_map(|e| e.ok())
        .any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("palisade.db.pre-restore-")
        });
    assert!(aside, "the replaced database is kept");
}

#[tokio::test]
async fn restore_refuses_a_changed_backup() {
    let data = scratch("bk-tamper");
    seed(&data).await;
    let c = cfg(&data).await;
    let out = scratch("bk-tamper-out").join("set");
    let args = BackupArgs {
        out: Some(out.clone()),
        without_keys: false,
    };
    assert_eq!(backup(&c, &args).await, ExitCode::SUCCESS);
    let mut b = std::fs::read(out.join("palisade.db")).expect("read");
    let last = b.len() - 1;
    b[last] ^= 1;
    std::fs::write(out.join("palisade.db"), b).expect("write");
    let r = RestoreArgs {
        from: out,
        yes: true,
    };
    let before = std::fs::read(data.join("palisade.db")).expect("db");
    assert_eq!(restore(&c, &r).await, ExitCode::FAILURE);
    assert_eq!(std::fs::read(data.join("palisade.db")).expect("db"), before);
}

#[tokio::test]
async fn keyless_backup_needs_the_matching_key() {
    let data = scratch("bk-nokey");
    seed(&data).await;
    let c = cfg(&data).await;
    let out = scratch("bk-nokey-out").join("set");
    let args = BackupArgs {
        out: Some(out.clone()),
        without_keys: true,
    };
    assert_eq!(backup(&c, &args).await, ExitCode::SUCCESS);
    assert!(!out.join("secret.key").exists());
    assert!(!out.join("tls").exists());
    let r = RestoreArgs {
        from: out,
        yes: false,
    };
    // The current key matches: the check passes.
    assert_eq!(restore(&c, &r).await, ExitCode::SUCCESS);
    // Another host's key does not.
    let other = scratch("bk-nokey-other");
    let c2 = cfg(&other).await;
    std::fs::write(
        other.join("secret.key"),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .expect("key");
    assert_eq!(restore(&c2, &r).await, ExitCode::FAILURE);
}

#[tokio::test]
async fn restore_refuses_while_a_server_answers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let data = scratch("bk-live");
    seed(&data).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr").to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut b = [0u8; 256];
            let _ = s.read(&mut b).await;
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\nok").await;
        }
    });
    let c = Cli::parse_from([
        "palisade",
        "--data-dir",
        data.to_str().expect("utf8"),
        "--listen",
        &addr,
    ])
    .config;
    let out = scratch("bk-live-out").join("set");
    let args = BackupArgs {
        out: Some(out.clone()),
        without_keys: false,
    };
    assert_eq!(
        backup(&c, &args).await,
        ExitCode::SUCCESS,
        "backup runs live"
    );
    let r = RestoreArgs {
        from: out,
        yes: true,
    };
    assert_eq!(restore(&c, &r).await, ExitCode::FAILURE);
}

// ---- the copy made before an upgrade ----

/// An existing database without the newest migration, as an older release left it.
async fn older(data: &Path) -> (String, i64, i64) {
    let id = seed(data).await;
    let db = Db::connect(&url(data), 1).await.expect("db");
    let to = db.latest_migration();
    db.close().await;
    // Rebuild it with every migration but the last, then carry the user and the seed over.
    let dir = scratch("bk-mig");
    let mut names: Vec<_> =
        std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/sqlite"))
            .expect("dir")
            .map(|e| e.expect("entry").path())
            .collect();
    names.sort();
    names.pop();
    for p in &names {
        std::fs::copy(p, dir.join(p.file_name().expect("name"))).expect("copy");
    }
    let old_url = format!("sqlite://{}?mode=rwc", data.join("old.db").display());
    let old = Db::connect(&old_url, 1).await.expect("old");
    sqlx::migrate::Migrator::new(dir.as_path())
        .await
        .expect("migrator")
        .run(old.pool())
        .await
        .expect("older schema");
    let from = old.applied_migration().await.expect("version");
    sqlx::query("INSERT INTO users (id, username, password_hash, role, enabled, must_change_password, created_at) VALUES (?, 'alice', 'x', 'VIEWER', 1, 0, 1)")
        .bind(&id)
        .execute(old.pool())
        .await
        .expect("user");
    old.close().await;
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(data.join(format!("palisade.db{ext}")));
        let from = data.join(format!("old.db{ext}"));
        if from.exists() {
            std::fs::rename(from, data.join(format!("palisade.db{ext}"))).expect("rename");
        }
    }
    (id, from, to)
}

async fn schema(data: &Path) -> i64 {
    let db = Db::connect(&url(data), 1).await.expect("db");
    let v = db.applied_migration().await.expect("version");
    db.close().await;
    v
}

fn backups(data: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(data.join("backups"))
        .into_iter()
        .flatten()
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Take the newest migration back out of the bookkeeping, so it is pending again.
async fn downgrade(data: &Path) {
    let db = Db::connect(&url(data), 1).await.expect("db");
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = ?")
        .bind(db.latest_migration())
        .execute(db.pool())
        .await
        .expect("downgrade");
    db.close().await;
}

#[tokio::test]
async fn an_upgrade_backs_up_first_and_the_copy_holds_the_old_schema() {
    let data = scratch("bk-up");
    let (id, from, to) = older(&data).await;
    let c = cfg(&data).await;
    let db = open_db(&c, 1).await.expect("upgrade");
    assert_eq!(db.applied_migration().await.expect("v"), to);
    let audit: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'BACKUP_CREATED'")
            .fetch_one(db.pool())
            .await
            .expect("audit");
    assert_eq!(audit, 1);
    db.close().await;
    let made = backups(&data);
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(
        made[0].starts_with(&format!("before-migration-{from}-to-{to}-")),
        "{made:?}"
    );
    let copy = data.join("backups").join(&made[0]);
    assert!(copy.join("secret.key").is_file() && copy.join("manifest.json").is_file());
    #[cfg(unix)]
    assert_eq!(mode(&copy), 0o700);
    let old = Db::connect(
        &format!("sqlite://{}?mode=ro", copy.join("palisade.db").display()),
        1,
    )
    .await
    .expect("copy");
    assert_eq!(old.applied_migration().await.expect("v"), from);
    assert!(old.user_by_id(&id).await.expect("q").is_some());
    old.close().await;

    // The next start has nothing pending, so it makes no copy.
    open_db(&c, 1).await.expect("again").close().await;
    assert_eq!(backups(&data), made);
    // And the copy restores.
    let r = RestoreArgs {
        from: copy,
        yes: true,
    };
    assert_eq!(restore(&c, &r).await, ExitCode::SUCCESS);
    assert!(has_user(&data, &id).await);
}

#[tokio::test]
async fn a_new_database_needs_no_backup() {
    let data = scratch("bk-new");
    let c = cfg(&data).await;
    open_db(&c, 1).await.expect("new").close().await;
    assert!(backups(&data).is_empty());
}

#[tokio::test]
async fn no_backup_means_no_migration() {
    let data = scratch("bk-none");
    let (_, from, to) = older(&data).await;
    // The backups folder can't be made.
    std::fs::write(data.join("backups"), "a file").expect("file");
    let mut c = cfg(&data).await;
    let e = open_db(&c, 1).await.expect_err("refused");
    assert!(e.is::<palisade::backup::NoBackup>(), "{e:#}");
    let msg = format!("{e:#}");
    assert!(
        msg.contains(&format!("MIGRATE_WITHOUT_BACKUP={to}")),
        "{msg}"
    );
    assert_eq!(schema(&data).await, from, "nothing was migrated");
    // A number left over from another upgrade does not count.
    c.migrate_without_backup = Some(to - 1);
    assert!(open_db(&c, 1).await.is_err());
    assert_eq!(schema(&data).await, from);
    c.migrate_without_backup = Some(to);
    open_db(&c, 1).await.expect("named").close().await;
    assert_eq!(schema(&data).await, to);
}

#[tokio::test]
async fn a_lost_key_stops_the_upgrade_unless_it_is_being_reset() {
    let data = scratch("bk-key");
    let id = seed(&data).await;
    downgrade(&data).await;
    std::fs::remove_file(data.join("secret.key")).expect("rm");
    let mut c = cfg(&data).await;
    let msg = format!("{:#}", open_db(&c, 1).await.expect_err("refused"));
    assert!(msg.contains("secret.key is missing"), "{msg}");
    assert!(backups(&data).is_empty(), "a failed copy is removed");
    c.sealed_key_reset = true;
    // The bookkeeping row is gone but its columns exist, so the migration itself fails:
    // the copy stays and the error names it.
    let msg = format!("{:#}", open_db(&c, 1).await.expect_err("fails"));
    assert!(msg.contains("the data as it was is in"), "{msg}");
    assert_eq!(backups(&data).len(), 1);
    assert!(
        !data
            .join("backups")
            .join(&backups(&data)[0])
            .join("secret.key")
            .exists()
    );
    assert!(has_user(&data, &id).await);
}

#[tokio::test]
async fn repeated_failed_upgrades_keep_one_copy_and_only_own_copies_go() {
    let data = scratch("bk-loop");
    seed(&data).await;
    downgrade(&data).await;
    let c = cfg(&data).await;
    let b = data.join("backups");
    let own = |f: i64| format!("before-migration-{f}-to-{}-2026010{f}T000000Z", f + 1);
    let marked = |name: &str| {
        let d = b.join(name);
        std::fs::create_dir_all(&d).expect("dir");
        std::fs::write(d.join("manifest.json"), r#"{"format":1,"palisade_version":"0","created_at":"","schema_version":1,"sealed_values":0,"before_migration":2,"files":[]}"#).expect("m");
    };
    for f in 1..=4 {
        marked(&own(f));
    }
    // An interrupted copy, the admin's own backup, and one of ours that holds something else.
    std::fs::create_dir_all(b.join("before-migration-1-to-2-20260101T000000Z.partial")).expect("d");
    std::fs::create_dir_all(b.join("palisade-20260101T000000Z")).expect("d");
    std::fs::write(b.join(own(2)).join("notes.txt"), "mine").expect("notes");
    for _ in 0..3 {
        open_db(&c, 1).await.expect_err("the migration fails");
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }
    let left = backups(&data);
    let fresh = left.iter().filter(|n| !n.contains("T000000Z")).count();
    assert_eq!(fresh, 1, "{left:?}");
    assert!(left.contains(&own(4)) && left.contains(&own(3)), "{left:?}");
    assert!(!left.contains(&own(1)), "{left:?}");
    assert!(left.contains(&own(2)), "a folder with other files stays");
    assert!(left.contains(&"palisade-20260101T000000Z".to_owned()));
    assert!(!left.iter().any(|n| n.ends_with(".partial")), "{left:?}");
}
