//! Falco intake. Falco writes one JSON alert per line (json_output with
//! file_output); the server and agents follow that file, read-only, and
//! report each alert. Error and worse also go out as notifications.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::webhook::Event;

/// Where [`follow`] keeps its place, in DATA_DIR or AGENT_QUEUE_DIR.
pub const PLACE: &str = "falco-place.json";
/// Most alerts handed over at once.
const MAX_BATCH: usize = 200;
/// One notification per rule per host per this long.
const NOTIFY_COOLDOWN: Duration = Duration::from_secs(600);

/// One Falco alert as a host reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub at: i64,
    pub priority: String,
    pub rule: String,
    pub output: String,
    #[serde(default)]
    pub container: Option<String>,
}

pub const PRIORITIES: [&str; 8] = [
    "debug",
    "informational",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];

/// 0 (debug) to 7 (emergency); unknown names count as warning.
pub fn rank(p: &str) -> usize {
    let p = p.to_ascii_lowercase();
    let p = if p == "info" {
        "informational".to_owned()
    } else {
        p
    };
    PRIORITIES.iter().position(|x| *x == p).unwrap_or(3)
}

impl Alert {
    /// Cap sizes and strip control characters from what a host sent.
    pub fn cleaned(mut self) -> Self {
        let clean = |s: &str, n: usize| -> String {
            s.chars().filter(|c| !c.is_control()).take(n).collect()
        };
        self.priority = PRIORITIES[rank(&self.priority)].to_owned();
        self.rule = clean(&self.rule, 255);
        self.output = clean(&self.output, 2000);
        self.container = self
            .container
            .as_deref()
            .map(|c| clean(c, 255))
            .filter(|c| !c.is_empty());
        self
    }
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    output: String,
    #[serde(default)]
    priority: String,
    #[serde(default)]
    rule: String,
    #[serde(default)]
    time: String,
    #[serde(default)]
    output_fields: serde_json::Map<String, serde_json::Value>,
}

/// One line of Falco's JSON output.
pub fn parse_line(line: &str) -> Option<Alert> {
    let r: Raw = serde_json::from_str(line.trim()).ok()?;
    if r.rule.is_empty() {
        return None;
    }
    let at = crate::timefmt::parse_rfc3339(&r.time).unwrap_or_else(crate::db::now_ms);
    let field = |k: &str| {
        r.output_fields
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    };
    let container = field("container.name")
        .filter(|n| n != "host" && !n.is_empty())
        .or_else(|| field("container.id").filter(|n| n != "host" && !n.is_empty()));
    Some(
        Alert {
            at,
            priority: r.priority,
            rule: r.rule,
            output: r.output,
            container,
        }
        .cleaned(),
    )
}

/// Hand over batches of new alerts in `path` at or above `min_rank()`. Copes with rotation and
/// truncation. `place` keeps how far it got, so a restart goes on from there; without one it
/// starts at the end of a file that is already there.
pub fn follow<F, Fut>(
    path: PathBuf,
    place: Option<PathBuf>,
    min_rank: impl Fn() -> usize + Send + 'static,
    mut sink: F,
) where
    F: FnMut(Vec<Alert>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    if path.as_os_str().is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut tail = Tail::new(path, place);
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let Ok((t, alerts)) = tokio::task::spawn_blocking(move || {
                let alerts = tail.pass();
                (tail, alerts)
            })
            .await
            else {
                tracing::error!(event = "falco.stopped", "reading Falco's alert file failed");
                return;
            };
            tail = t;
            let min = min_rank();
            let mut batch: Vec<Alert> = alerts
                .into_iter()
                .filter(|a| rank(&a.priority) >= min)
                .collect();
            while !batch.is_empty() {
                let rest = batch.split_off(batch.len().min(MAX_BATCH));
                sink(std::mem::replace(&mut batch, rest)).await;
            }
            // Only once they are handed over: a crash in between repeats some, but loses none.
            tail.keep();
        }
    });
}

/// Bytes read per pass, so a flood cannot hold memory; also the longest line.
const MAX_PASS: u64 = 4 * 1024 * 1024;
/// Falco stamps an alert a moment before it is in the file.
const STAMP_SLACK_MS: i64 = 5_000;

/// How far a file was read, kept across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Place {
    path: PathBuf,
    /// Which file it was (0 when there was none).
    ino: u64,
    offset: u64,
    at: i64,
}

struct Open {
    file: std::fs::File,
    ino: u64,
    offset: u64,
}

/// Reads the lines added to a file, whichever file has its name.
struct Tail {
    path: PathBuf,
    place: Option<PathBuf>,
    open: Option<Open>,
    /// What was read of an unfinished line.
    carry: Vec<u8>,
    /// Where an earlier run stopped, or that the file was not there: what comes is new.
    from: Option<Place>,
    /// Up to this offset, alerts from before this time are history that came with the file.
    old: Option<(u64, i64)>,
    kept: Option<(u64, u64)>,
}

impl Tail {
    fn new(path: PathBuf, place: Option<PathBuf>) -> Self {
        let from = place
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Place>(&b).ok())
            .filter(|p| p.path == path);
        Self {
            path,
            place,
            open: None,
            carry: Vec::new(),
            kept: from.as_ref().map(|p| (p.ino, p.offset)),
            from,
            old: None,
        }
    }

    fn pass(&mut self) -> Vec<Alert> {
        let mut out = Vec::new();
        let now = match open(&self.path) {
            Ok(o) => Some(o),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.open.is_none() && self.from.is_none() {
                    self.from = Some(Place {
                        path: self.path.clone(),
                        ino: 0,
                        offset: 0,
                        at: crate::db::now_ms(),
                    });
                }
                None
            }
            Err(_) => None,
        };
        let Some((mut new, len)) = now else {
            // Between two files of a rotation, or not readable: finish what is open.
            self.read(&mut out);
            return out;
        };
        match &mut self.open {
            Some(o) if o.ino == new.ino => {
                if o.offset > len {
                    o.offset = 0; // truncated
                    self.carry.clear();
                }
            }
            Some(_) => {
                // Rotated: what was still written to the old file comes first.
                if self.read(&mut out) {
                    return out; // and there is more of it
                }
                self.carry.clear();
                self.open = Some(new);
            }
            None => {
                new.offset = match self.from.take() {
                    None => len, // what is there was seen when it happened, or is history
                    Some(p) if p.ino == new.ino && p.offset <= len => p.offset,
                    Some(p) => {
                        self.old = Some((len, p.at - STAMP_SLACK_MS));
                        0
                    }
                };
                self.open = Some(new);
            }
        }
        self.read(&mut out);
        out
    }

    /// Read on in the open file; whether there may be more.
    fn read(&mut self, out: &mut Vec<Alert>) -> bool {
        use std::io::{Read, Seek, SeekFrom};
        let Some(o) = &mut self.open else {
            return false;
        };
        let mut buf = Vec::new();
        if o.file.seek(SeekFrom::Start(o.offset)).is_err()
            || (&o.file).take(MAX_PASS).read_to_end(&mut buf).is_err()
        {
            return false;
        }
        let n = buf.len() as u64;
        let since = match self.old {
            Some((until, since)) if o.offset < until => Some(since),
            _ => None,
        };
        o.offset += n;
        self.carry.append(&mut buf);
        if let Some(cut) = self.carry.iter().rposition(|b| *b == b'\n') {
            let rest = self.carry.split_off(cut + 1);
            let lines = std::mem::replace(&mut self.carry, rest);
            out.extend(
                String::from_utf8_lossy(&lines)
                    .lines()
                    .filter_map(parse_line)
                    .filter(|a| since.is_none_or(|t| a.at >= t)),
            );
        } else if self.carry.len() as u64 > MAX_PASS {
            self.carry.clear(); // not Falco's: no alert is that long
        }
        n == MAX_PASS
    }

    /// Remember how far this got, once what was read is handed over.
    fn keep(&mut self) {
        let Some(file) = &self.place else {
            return;
        };
        let here = match (&self.open, &self.from) {
            (Some(o), _) => (o.ino, o.offset - self.carry.len() as u64),
            (None, Some(p)) => (p.ino, p.offset),
            (None, None) => return,
        };
        if self.kept == Some(here) {
            return;
        }
        let place = Place {
            path: self.path.clone(),
            ino: here.0,
            offset: here.1,
            at: crate::db::now_ms(),
        };
        match serde_json::to_vec(&place)
            .map_err(std::io::Error::other)
            .and_then(|b| crate::agent::outbox::write_private(file, &b))
        {
            Ok(()) => self.kept = Some(here),
            Err(e) => {
                tracing::warn!(event = "falco.place_not_kept", file = %file.display(), error = %e, "alerts Falco writes while Palisade is stopped will be missed");
                self.place = None;
            }
        }
    }
}

fn open(path: &std::path::Path) -> std::io::Result<(Open, u64)> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let ino = 0;
    let offset = 0;
    Ok((Open { file, ino, offset }, meta.len()))
}

/// Per-host, per-rule notification throttle.
#[derive(Default)]
pub struct Throttle(std::sync::Mutex<HashMap<(Option<i64>, String), Instant>>);

impl Throttle {
    fn allow(&self, host: Option<i64>, rule: &str) -> bool {
        let Ok(mut m) = self.0.lock() else {
            return true;
        };
        if m.len() > 5000 {
            m.retain(|_, t| t.elapsed() < NOTIFY_COOLDOWN);
        }
        let k = (host, rule.to_owned());
        if m.get(&k).is_some_and(|t| t.elapsed() < NOTIFY_COOLDOWN) {
            return false;
        }
        m.insert(k, Instant::now());
        true
    }
}

/// Store, log and (Error or worse) notify. `agent` None is this server.
pub async fn record(st: &AppState, agent: Option<i64>, host: &str, alerts: Vec<Alert>) {
    for a in alerts {
        if let Err(e) = st.db.add_falco_event(agent, &a).await {
            tracing::warn!(error = %e, "could not store Falco alert");
        }
        let loud = rank(&a.priority) >= rank("error");
        if loud {
            tracing::error!(event = "falco.alert", host = %host, priority = %a.priority, rule = %a.rule, container = a.container.as_deref().unwrap_or("-"), output = %a.output, "Falco alert");
        } else {
            tracing::warn!(event = "falco.alert", host = %host, priority = %a.priority, rule = %a.rule, container = a.container.as_deref().unwrap_or("-"), output = %a.output, "Falco alert");
        }
        let news = crate::cases::falco(st, agent, host, &a).await.news;
        // The throttle never holds back something new to a case.
        if loud && (st.falco_throttle.allow(agent, &a.rule) || news) {
            st.notifier.notify(Event {
                event: "falco.alert",
                job_id: String::new(),
                kind: a.priority.to_ascii_uppercase(),
                target: a.rule.clone(),
                endpoint: host.into(),
                submitted_by: None,
                verdict: "ALERT".into(),
                found_viruses: Vec::new(),
                detections: Default::default(),
                files_scanned: 0,
                file_errors: 0,
                error_code: None,
                error: Some(a.output.clone()),
                finished_at: crate::timefmt::rfc3339(a.at),
            });
        }
    }
}

/// Follow this server's Falco output.
pub fn spawn(st: Arc<AppState>) {
    let path = st.cfg.falco_events.clone();
    let host = crate::canary::hostname();
    let st2 = st.clone();
    let min = move || rank(&st2.live().falco_min_priority);
    let place = Some(st.cfg.data_dir.join(PLACE));
    follow(path, place, min, move |batch| {
        let (st, host) = (st.clone(), host.clone());
        async move { record(&st, None, &host, batch).await }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_falco_json() {
        let line = r#"{"hostname":"nas","output":"10:00:00.0: Warning Shell spawned in a container (user=root container=plex)","priority":"Warning","rule":"Terminal shell in container","source":"syscall","tags":["container","shell"],"time":"2026-11-14T10:00:00.123456789Z","output_fields":{"container.id":"abc123","container.name":"plex","user.name":"root"}}"#;
        let a = parse_line(line).expect("alert");
        assert_eq!(a.rule, "Terminal shell in container");
        assert_eq!(a.priority, "warning");
        assert_eq!(a.container.as_deref(), Some("plex"));
        assert!(a.at > 1_700_000_000_000);
        assert!(parse_line("not json").is_none());
        assert!(parse_line(r#"{"output":"x"}"#).is_none());
        assert!(rank("Critical") > rank("error") && rank("Notice") < rank("warning"));
    }

    #[tokio::test]
    async fn follows_new_lines_only_and_survives_rotation() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-falco-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("mkdir");
        let f = d.join("events.json");
        let line = |rule: &str, p: &str| {
            format!(
                "{{\"rule\":\"{rule}\",\"priority\":\"{p}\",\"output\":\"o\",\"time\":\"2026-11-14T10:00:00Z\"}}\n"
            )
        };
        std::fs::write(&f, line("old", "Error")).expect("write");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        follow(
            f.clone(),
            None,
            || rank("warning"),
            move |b| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(b);
                }
            },
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut s = std::fs::read_to_string(&f).expect("read");
        s.push_str(&line("noise", "Notice"));
        s.push_str(&line("shell", "Warning"));
        std::fs::write(&f, s).expect("append");
        let b = tokio::time::timeout(Duration::from_secs(12), rx.recv())
            .await
            .expect("batch")
            .expect("some");
        assert_eq!(
            b.iter().map(|a| a.rule.as_str()).collect::<Vec<_>>(),
            vec!["shell"]
        );
        // Rotation: a new, shorter file.
        std::fs::remove_file(&f).expect("rm");
        std::fs::write(&f, line("after", "Critical")).expect("write");
        let b = tokio::time::timeout(Duration::from_secs(12), rx.recv())
            .await
            .expect("batch")
            .expect("some");
        assert_eq!(b[0].rule, "after");
        let _ = std::fs::remove_dir_all(&d);
    }

    struct Log {
        dir: PathBuf,
        file: PathBuf,
    }

    impl Log {
        fn new() -> Self {
            // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
            let dir = std::env::temp_dir().join(format!("palisade-tail-{}", crate::db::new_id()));
            std::fs::create_dir_all(&dir).expect("mkdir");
            let file = dir.join("events.json");
            Self { dir, file }
        }

        /// A new run of the program, with the place an earlier one kept.
        fn run(&self) -> Tail {
            Tail::new(self.file.clone(), Some(self.dir.join(PLACE)))
        }

        fn add(&self, rule: &str) {
            self.raw(&Self::line(rule, crate::db::now_ms()));
        }

        fn line(rule: &str, at: i64) -> String {
            let time = crate::timefmt::rfc3339(at);
            format!(r#"{{"rule":"{rule}","priority":"Error","output":"o","time":"{time}"}}"#) + "\n"
        }

        fn raw(&self, text: &str) {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            let mut f = o.create(true).append(true).open(&self.file).expect("open");
            f.write_all(text.as_bytes()).expect("write");
        }

        fn rotate(&self) {
            std::fs::rename(&self.file, self.dir.join("events.json.1")).expect("rotate");
        }
    }

    impl Drop for Log {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn step(t: &mut Tail) -> Vec<String> {
        let got = t.pass().into_iter().map(|a| a.rule).collect();
        t.keep();
        got
    }

    const NONE: [&str; 0] = [];

    #[test]
    fn a_file_that_appears_later_is_read_from_its_start() {
        let l = Log::new();
        let mut t = l.run();
        assert_eq!(step(&mut t), NONE);
        // Old alerts that come with it (a folder mounted late) are history.
        l.raw(&Log::line("history", crate::db::now_ms() - 3_600_000));
        l.add("first");
        assert_eq!(step(&mut t), ["first"]);
        assert_eq!(step(&mut t), NONE);
        l.add("second");
        assert_eq!(step(&mut t), ["second"]);
        // One that is there at the very first start is history.
        let l = Log::new();
        l.add("old");
        let mut t = l.run();
        assert_eq!(step(&mut t), NONE);
        l.add("new");
        assert_eq!(step(&mut t), ["new"]);
    }

    #[test]
    fn a_restart_repeats_nothing_and_misses_nothing() {
        let l = Log::new();
        l.add("old");
        let mut t = l.run();
        assert_eq!(step(&mut t), NONE);
        l.add("seen");
        let half = Log::line("half", crate::db::now_ms());
        l.raw(&half[..20]);
        assert_eq!(step(&mut t), ["seen"]);
        drop(t);
        l.raw(&half[20..]);
        l.add("while stopped");
        let mut t = l.run();
        assert_eq!(step(&mut t), ["half", "while stopped"]);
        assert_eq!(step(&mut l.run()), NONE);
        // Rotated while it was stopped, and there for the first time.
        l.rotate();
        l.add("after");
        assert_eq!(step(&mut l.run()), ["after"]);
        let l = Log::new();
        assert_eq!(step(&mut l.run()), NONE);
        l.add("first");
        assert_eq!(step(&mut l.run()), ["first"]);
        // Alerts read but never handed over come again.
        l.add("crash");
        assert_eq!(l.run().pass().len(), 1);
        assert_eq!(step(&mut l.run()), ["crash"]);
    }

    #[test]
    fn rotation_and_truncation_lose_nothing_and_repeat_nothing() {
        let l = Log::new();
        l.add("old");
        let mut t = l.run();
        assert_eq!(step(&mut t), NONE);
        // Falco still writes to the renamed file until it opens the new one.
        l.add("a");
        l.raw("{\"cut");
        l.rotate();
        assert_eq!(step(&mut t), ["a"]);
        l.add("b");
        assert_eq!(step(&mut t), ["b"]);
        l.add("c");
        l.rotate();
        l.add("d");
        assert_eq!(step(&mut t), ["c", "d"]);
        assert_eq!(step(&mut t), NONE);
        std::fs::write(&l.file, "").expect("truncate");
        assert_eq!(step(&mut t), NONE);
        l.add("e");
        assert_eq!(step(&mut t), ["e"]);
        // Truncated and written again between two looks.
        l.add("f");
        assert_eq!(step(&mut t), ["f"]);
        std::fs::write(&l.file, Log::line("g", crate::db::now_ms())).expect("truncate");
        assert_eq!(step(&mut t), ["g"]);
        assert_eq!(step(&mut l.run()), NONE);
    }
}
