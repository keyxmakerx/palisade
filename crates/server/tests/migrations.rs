//! Schema rules: released migrations never change, and a database made by an
//! older image upgrades in place with its data intact.

use std::path::{Path, PathBuf};

use palisade::db::{Db, new_id};
use sha2::{Digest, Sha256};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Every migration file must be listed in `migrations.sha256` with its hash.
/// A new migration adds a line; an existing line must never change (CI also
/// refuses any edit to a migration that is already on main).
#[test]
fn migrations_match_the_frozen_list() {
    let list = std::fs::read_to_string(root().join("migrations.sha256")).expect("list");
    let frozen: Vec<(&str, &str)> = list
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split_once("  ").expect("sha256sum format"))
        .collect();
    let mut seen = 0;
    for backend in ["sqlite", "postgres", "mysql"] {
        let dir = root().join("migrations").join(backend);
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .expect("dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let rel = format!("{backend}/{name}");
            let bytes = std::fs::read(dir.join(&name)).expect("read");
            let hash = format!("{:x}", Sha256::digest(&bytes));
            match frozen.iter().find(|(_, p)| *p == rel) {
                Some((h, _)) => assert_eq!(
                    *h, hash,
                    "{rel} changed after release; add a new numbered migration instead"
                ),
                None => panic!(
                    "{rel} is not in migrations.sha256; run `sha256sum */*.sql` in crates/server/migrations"
                ),
            }
            seen += 1;
        }
    }
    assert_eq!(
        seen,
        frozen.len(),
        "migrations.sha256 lists a file that is gone"
    );
}

/// Build a database with only 0001 (what the first :latest image made), add
/// rows, then open it with this build and check nothing was lost.
#[tokio::test]
async fn upgrades_a_first_release_database() {
    let dir = std::env::temp_dir().join(format!("palisade-upgrade-{}", new_id()));
    let only_first = dir.join("m");
    std::fs::create_dir_all(&only_first).expect("dir");
    std::fs::copy(
        root().join("migrations/sqlite/0001_initial.sql"),
        only_first.join("0001_initial.sql"),
    )
    .expect("copy");
    let url = format!("sqlite://{}?mode=rwc", dir.join("old.db").display());

    let old = Db::connect(&url, 1).await.expect("connect");
    let first = sqlx::migrate::Migrator::new(only_first.as_path())
        .await
        .expect("migrator");
    first.run(old.pool()).await.expect("0001");
    sqlx::query(
        "INSERT INTO scan_schedules (id, name, cron, paths_json, exclusions_json, enabled, max_streams, eicar_check, created_at, updated_at) \
         VALUES ('s1', 'Nightly', '0 2 * * *', '[\"/data\"]', '[]', 1, 1, 1, 1, 1)",
    )
    .execute(old.pool())
    .await
    .expect("old schedule");
    sqlx::query(
        "INSERT INTO scan_jobs (id, kind, status, verdict, target, submitted_at, files_scanned, detections_json) \
         VALUES ('j1', 'PATH', 'FINISHED', 'VIRUS_FOUND', '/data', 1, 3, '{\"/data/x\":[\"Eicar\"]}')",
    )
    .execute(old.pool())
    .await
    .expect("old job");
    old.close().await;

    // This build: applies 0002 onward, refuses nothing.
    let db = Db::open(&url, 1).await.expect("upgrade");
    let job = db.job("j1").await.expect("q").expect("job kept");
    assert_eq!(job.files_scanned, 3);
    assert_eq!(job.detections.len(), 1);
    assert_eq!(job.results_omitted, 0);
    let s = db.schedule("s1").await.expect("q").expect("schedule kept");
    assert_eq!(s.paths, vec!["/data".to_owned()]);
    db.migrate().await.expect("second run is a no-op");
    db.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// 0003 ties each existing API token to its creator's user id, but only to a
/// user who already existed when the token was made (a recreated name is not the
/// same admin). Tokens it cannot tie stay unowned, and unowned tokens are refused.
#[tokio::test]
async fn token_creators_are_backfilled_by_id() {
    let dir = std::env::temp_dir().join(format!("palisade-0003-{}", new_id()));
    let before = dir.join("m");
    std::fs::create_dir_all(&before).expect("dir");
    for f in ["0001_initial.sql", "0002_results_and_schedules.sql"] {
        std::fs::copy(root().join("migrations/sqlite").join(f), before.join(f)).expect("copy");
    }
    let url = format!("sqlite://{}?mode=rwc", dir.join("old.db").display());
    let old = Db::connect(&url, 1).await.expect("connect");
    sqlx::migrate::Migrator::new(before.as_path())
        .await
        .expect("migrator")
        .run(old.pool())
        .await
        .expect("0001-0002");
    for (id, name, created) in [("u-alice", "alice", 100_i64), ("u-bob2", "bob", 900)] {
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role, enabled, must_change_password, created_at) \
             VALUES (?, ?, 'x', 'ADMIN', 1, 0, ?)",
        )
        .bind(id)
        .bind(name)
        .bind(created)
        .execute(old.pool())
        .await
        .expect("user");
    }
    // alice made hers after she existed; "bob" made his before today's bob was created; carol is gone.
    for (hash, by, at) in [
        ("h1", "alice", 200_i64),
        ("h2", "bob", 500),
        ("h3", "carol", 300),
    ] {
        sqlx::query(
            "INSERT INTO api_tokens (label, token_hash, prefix, scopes, created_by, created_at) \
             VALUES ('t', ?, 'pal_x', 'jobs:read', ?, ?)",
        )
        .bind(hash)
        .bind(by)
        .bind(at)
        .execute(old.pool())
        .await
        .expect("token");
    }
    old.close().await;

    let db = Db::open(&url, 1).await.expect("upgrade");
    let mut owners: Vec<(String, Option<String>)> = db
        .list_tokens()
        .await
        .expect("list")
        .into_iter()
        .map(|t| (t.created_by.unwrap_or_default(), t.created_by_user_id))
        .collect();
    owners.sort();
    assert_eq!(
        owners,
        vec![
            ("alice".to_owned(), Some("u-alice".to_owned())),
            ("bob".to_owned(), None),
            ("carol".to_owned(), None),
        ]
    );
    db.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// 0018 reached main (and :edge images) before 0017, so a database that already
/// ran 0018 must still pick up 0017 when it arrives.
#[tokio::test]
async fn a_later_migration_already_applied_does_not_block_0017() {
    let dir = std::env::temp_dir().join(format!("palisade-0017-{}", new_id()));
    let before = dir.join("m");
    std::fs::create_dir_all(&before).expect("dir");
    for e in std::fs::read_dir(root().join("migrations/sqlite")).expect("dir") {
        let name = e.expect("entry").file_name().to_string_lossy().into_owned();
        if !name.starts_with("0017_") {
            std::fs::copy(
                root().join("migrations/sqlite").join(&name),
                before.join(&name),
            )
            .expect("copy");
        }
    }
    let url = format!("sqlite://{}?mode=rwc", dir.join("edge.db").display());
    let old = Db::connect(&url, 1).await.expect("connect");
    sqlx::migrate::Migrator::new(before.as_path())
        .await
        .expect("migrator")
        .run(old.pool())
        .await
        .expect("all but 0017");
    old.close().await;
    let db = Db::open(&url, 1).await.expect("upgrade");
    let kit = db
        .add_bait_kit(None, "/srv/app", "admin")
        .await
        .expect("0017 applied");
    assert!(db.bait_kit(&kit).await.expect("q").is_some());
    db.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}
