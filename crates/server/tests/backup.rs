//! `palisade backup` and `palisade restore` end to end on SQLite.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use palisade::auth::Role;
use palisade::auth::sealed::{Sealer, check_key_file};
use palisade::backup::{backup, restore};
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
