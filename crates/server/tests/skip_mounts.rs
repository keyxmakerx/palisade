//! Skipping unchanged files on real mounts, and with a real clamd. `.github/mounts/run.sh`
//! makes the mounts (as root) and runs these; without it they are ignored.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use palisade::skip::{self, Done, Local, Plan, Skipping, why};

mod common;
use common::{EICAR, Sessions, session_clamd};

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name}: run .github/mounts/run.sh"))
}

fn put(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
}

/// Longer than the two seconds a file has to rest, and than any attribute cache.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(3_500)).await;
}

struct Bed {
    dir: PathBuf,
    memory: PathBuf,
    clamd: clamd::Client,
}

impl Bed {
    fn new(root: &str, endpoint: &str) -> Self {
        let id = palisade::db::new_id();
        let dir = Path::new(root).join(format!("skip-{id}"));
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir");
        for f in ["a.txt", "b.txt", "sub/c.txt"] {
            put(&dir.join(f), f.as_bytes());
        }
        Self {
            dir,
            memory: std::env::temp_dir().join(format!("skip-memory-{id}")),
            clamd: clamd::Client::new(endpoint.parse().expect("ep"), clamd::Limits::default()),
        }
    }

    async fn scan(&self) -> Done {
        let health = palisade::outage::ClamdHealth::default();
        let l = Local {
            clamd: &self.clamd,
            health: &health,
            endpoint_id: 0,
            max_wait: Duration::ZERO,
            dir: Some(self.memory.clone()),
            conf: None,
            max_file: None,
        };
        let plan = Plan {
            schedule: "s".into(),
            cycle: 1,
            sets: String::new(),
        };
        let d = skip::scan(&l, &plan, &self.dir).await.expect("clamd");
        assert_eq!((d.stopped, d.report.errors.len()), (None, 0), "{d:?}");
        d
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_dir_all(&self.memory);
    }
}

async fn fake(root: &str) -> (Bed, Arc<Sessions>) {
    let (port, seen) = session_clamd().await;
    (Bed::new(root, &format!("tcp://127.0.0.1:{port}")), seen)
}

const ALL: [&str; 3] = ["a.txt", "b.txt", "c.txt"];

/// Skips what is unchanged, and notices every change.
async fn skips(name: &str, root: &str) {
    let (b, seen) = fake(root).await;
    settle().await;
    let d = b.scan().await;
    assert_eq!(seen.take(), ALL, "{name}");
    assert_eq!(d.note.skipping(), Skipping::On, "{name}: {:?}", d.note);
    let d = b.scan().await;
    assert_eq!((seen.take().len(), d.skipped), (0, Some(3)), "{name}");

    // Same size, and the old date put back.
    let a = b.dir.join("a.txt");
    let date = std::fs::metadata(&a)
        .and_then(|m| m.modified())
        .expect("mtime");
    put(&a, b"A.TXT");
    std::fs::File::options()
        .write(true)
        .open(&a)
        .and_then(|f| f.set_modified(date))
        .expect("set date");
    // An infected file moved over a clean one, with its date and size.
    let (evil, victim) = (b.dir.join("evil"), b.dir.join("b.txt"));
    put(&evil, EICAR);
    std::fs::rename(&evil, &victim).expect("mv");
    // A date in the future is never trusted.
    let c = b.dir.join("sub/c.txt");
    std::fs::File::options()
        .write(true)
        .open(&c)
        .and_then(|f| {
            f.set_modified(std::time::SystemTime::now() + Duration::from_secs(86_400 * 30))
        })
        .expect("set date");
    settle().await;
    for _ in 0..2 {
        let d = b.scan().await;
        let now = seen.take();
        assert!(now.contains(&"b.txt".to_owned()), "{name}: {now:?}");
        assert!(now.contains(&"c.txt".to_owned()), "{name}: {now:?}");
        assert_eq!(d.report.detections.len(), 1, "{name}");
        assert!(
            d.note.places.iter().any(|p| p.why == why::DATES),
            "{name}: {:?}",
            d.note
        );
    }
    b.scan().await;
    assert_eq!(seen.take(), ["b.txt", "c.txt"], "{name}: a.txt has settled");
    println!("{name}: skipping works");
}

async fn scans_all(name: &str, root: &str, reason: &str) {
    let (b, seen) = fake(root).await;
    settle().await;
    for _ in 0..2 {
        let d = b.scan().await;
        assert_eq!(seen.take(), ALL, "{name}");
        assert_eq!(d.note.skipping(), Skipping::Off, "{name}: {:?}", d.note);
        assert!(
            d.note.places.iter().all(|p| p.why == reason),
            "{name}: {:?}",
            d.note
        );
    }
    println!("{name}: every file is scanned ({reason})");
}

/// `MOUNTS` is a list of `name=reason=folder`; no reason means skipping has to work.
#[tokio::test]
#[ignore = "needs mounts"]
async fn every_file_system_is_judged_right() {
    let all = var("MOUNTS");
    assert!(!all.trim().is_empty());
    for m in all.split_whitespace() {
        let p: Vec<&str> = m.splitn(3, '=').collect();
        match p[..] {
            [name, "", root] => skips(name, root).await,
            [name, reason, root] => scans_all(name, root, reason).await,
            _ => panic!("{m}"),
        }
    }
}

/// `MIXED` is a folder that can be skipped, with an NFS or SMB mount in it called `net`.
#[tokio::test]
#[ignore = "needs mounts"]
async fn a_share_inside_a_folder_is_scanned_and_the_rest_skipped() {
    let root = PathBuf::from(var("MIXED"));
    let net = root.join("net");
    put(&net.join("far.txt"), b"far");
    put(&root.join("near.txt"), b"near");
    let (mut b, seen) = fake(&var("MIXED")).await;
    std::fs::remove_dir_all(&b.dir).expect("rm");
    b.dir = root.join(".");
    settle().await;
    b.scan().await;
    seen.take();
    let d = b.scan().await;
    b.dir = root.join("none");
    assert_eq!(seen.take(), ["far.txt"]);
    assert_eq!(d.note.skipping(), Skipping::Partly, "{:?}", d.note);
}

/// `POOL` is a mergerfs over the two disks in `POOL_DISKS`.
#[tokio::test]
#[ignore = "needs mounts"]
async fn a_file_that_moves_to_another_disk_of_the_pool_is_scanned_again() {
    let disks = var("POOL_DISKS");
    let disks: Vec<&Path> = disks.split_whitespace().map(Path::new).collect();
    let (b, seen) = fake(&var("POOL")).await;
    let sub = b.dir.file_name().expect("name").to_owned();
    settle().await;
    b.scan().await;
    seen.take();
    b.scan().await;
    assert!(seen.take().is_empty());

    // What a balance tool does: copy with the dates kept, then delete the first copy.
    let on = |d: &Path| d.join(&sub).join("a.txt");
    let (from, to) = if on(disks[0]).exists() {
        (disks[0], disks[1])
    } else {
        (disks[1], disks[0])
    };
    std::fs::create_dir_all(to.join(&sub)).expect("mkdir");
    let copied = std::process::Command::new("cp")
        .arg("-p")
        .args([on(from), on(to)])
        .status()
        .expect("cp");
    assert!(copied.success());
    settle().await;
    // On both disks for a moment: mergerfs may read either.
    for _ in 0..2 {
        let d = b.scan().await;
        assert_eq!(seen.take(), ["a.txt"]);
        assert!(d.note.places.iter().any(|p| p.why == why::COPIES));
    }
    std::fs::remove_file(on(from)).expect("rm");
    settle().await;
    b.scan().await;
    assert_eq!(seen.take(), ["a.txt"], "on another disk now");
    b.scan().await;
    assert!(seen.take().is_empty());

    // Changed on the disk itself, past the pool.
    put(&on(to), b"other");
    settle().await;
    b.scan().await;
    assert_eq!(seen.take(), ["a.txt"]);
}

/// `CLAMD_QUIET` and `CLAMD_LOUD` differ in `AlertExceedsMax`; both allow 100 MB files.
#[tokio::test]
#[ignore = "needs clamd"]
async fn a_real_clamd_shows_whether_it_reports_its_limits() {
    let root = var("PLAIN");
    let big = |b: &Bed| {
        std::fs::File::create(b.dir.join("big"))
            .and_then(|f| f.set_len(101 << 20))
            .expect("big");
    };
    let b = Bed::new(&root, &var("CLAMD_QUIET"));
    big(&b);
    settle().await;
    for skipped in [0, 3] {
        let d = b.scan().await;
        assert_eq!((d.note.limit, d.note.guessed), (Some(100 << 20), true));
        assert_eq!(d.skipped, Some(skipped));
        assert!(d.report.detections.is_empty());
        assert!(
            d.note
                .places
                .iter()
                .any(|p| p.why == why::LARGE && p.files == 1)
        );
    }
    let b = Bed::new(&root, &var("CLAMD_LOUD"));
    big(&b);
    settle().await;
    for skipped in [0, 3] {
        let d = b.scan().await;
        assert_eq!((d.note.limit, d.skipped), (None, Some(skipped)));
        assert!(d.report.detections[0].is_limit_exceeded());
    }
}
