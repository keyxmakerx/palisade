//! Which of the changes AIDE found come from package updates. The host's AIDE unit
//! (examples/host-checks/aide-updates) groups them: files whose hash matches a package
//! updated since the baseline, files an update brings that no hash covers, and files no
//! update explains. This server compares each package's list of hashes with the one in
//! Debian's or Ubuntu's own package, so a list rewritten on the host shows, and an admin
//! accepts the updates with a passkey. Nothing is ever accepted by itself.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::db::audit::AuditEntry;
use crate::integrity::{AIDE, Report, is_sha256};
use crate::mirror::{Distro, token};

pub const TOOL: &str = "updates";
const START: &str = "Palisade update notes ";
pub const DONE: &str = "Palisade update notes done";
/// The host lists at most this many of each kind (`head` in aide-updates).
const MAX_LINES: usize = 500;
const MAX_PACKAGES: usize = 1000;
/// Packages looked up in the archive for one report, a few at a time.
const MAX_LOOKUPS: usize = 400;
const AT_ONCE: usize = 4;

/// What became of the changes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Found by a check; nothing was accepted.
    #[default]
    Check,
    /// The host made them its baseline, with this hash.
    Accepted(String),
    /// The host was asked to, but what changed was not what the admin saw.
    Refused,
}

/// How a package's list of hashes on the host compares with the distribution's own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Archive {
    /// Only the host vouches for it.
    #[default]
    Unchecked,
    Same,
    Differs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub arch: String,
    /// None when it was not installed before.
    pub old: Option<String>,
    /// None when it was removed.
    pub new: Option<String>,
    pub when: String,
    pub source: String,
    /// Changed files that match its hashes.
    pub files: u64,
    /// SHA-256 of its list of hashes in the host's package database.
    pub list: Option<String>,
    #[serde(default)]
    pub archive: Archive,
}

/// Came with an update, but no package hash proves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unproven {
    pub why: String,
    pub count: u64,
    pub path: String,
}

/// A change no update explains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unexplained {
    pub kind: String,
    pub why: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notes {
    pub os: String,
    pub like: String,
    pub manager: String,
    /// When the baseline was made.
    pub since: String,
    /// What the host has to find again before it accepts.
    pub id: String,
    pub state: State,
    pub matched: u64,
    pub unproven_total: u64,
    pub unexplained_total: u64,
    pub packages: Vec<Package>,
    pub unproven: Vec<Unproven>,
    pub unexplained: Vec<Unexplained>,
}

/// Why updates can't be accepted as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// No package was updated since the baseline, or it is accepted already.
    Nothing,
    Unexplained,
    /// A package's hashes are not the distribution's.
    Differs,
    /// The host found more than it lists, so an admin can't have seen it all.
    TooMany,
}

impl Hold {
    pub fn message(self) -> &'static str {
        match self {
            Self::Nothing => "There are no updates to accept.",
            Self::Unexplained => {
                "Some changes are not from an update. Look at them first; if they are yours, use Accept baseline."
            }
            Self::Differs => {
                "A package's file list is not the distribution's own. Look into that before accepting anything."
            }
            Self::TooMany => "Too many changes to list here. Look at the AIDE report on the host.",
        }
    }
}

impl Notes {
    pub fn hold(&self) -> Option<Hold> {
        let updated = !self.packages.is_empty() && self.matched + self.unproven_total > 0;
        if !updated || matches!(self.state, State::Accepted(_)) || !is_sha256(&self.id) {
            Some(Hold::Nothing)
        } else if self.unexplained_total > 0 || !self.unexplained.is_empty() {
            Some(Hold::Unexplained)
        } else if self.packages.iter().any(|p| p.archive == Archive::Differs) {
            Some(Hold::Differs)
        } else if self.unproven.len() >= MAX_LINES
            || self.packages.len() >= MAX_PACKAGES
            || self.unproven.iter().map(|u| u.count).sum::<u64>() != self.unproven_total
        {
            Some(Hold::TooMany)
        } else {
            None
        }
    }

    /// Whether an unproven file could give someone rights, so the page shows the list at once.
    pub fn risky(&self) -> bool {
        (self.unproven.iter()).any(|u| ["setuid", "owner"].contains(&u.why.as_str()))
    }

    /// Nothing changed since the baseline, so there is nothing to show.
    pub fn is_empty(&self) -> bool {
        self.matched + self.unproven_total + self.unexplained_total == 0
    }
}

pub fn parse(raw: &str) -> Option<Notes> {
    let run = crate::integrity::last_run(raw, START, DONE)?;
    let clean = |s: &str, n: usize| crate::agent::proto::clean(s, n);
    let version = |s: &str| (s != "<none>").then(|| s.to_owned());
    let mut n = Notes::default();
    for line in run.lines() {
        let c: Vec<&str> = line.split('\t').collect();
        match c.as_slice() {
            ["total", m, u, x] => {
                // A count that can't be read must not look like "nothing unexplained".
                n.matched = m.parse().ok()?;
                n.unproven_total = u.parse().ok()?;
                n.unexplained_total = x.parse().ok()?;
            }
            ["p", name, arch, old, new, when, source, files, list] => {
                let ok = [name, arch, source].iter().all(|t| token(t) || **t == "-")
                    && [old, new].iter().all(|t| token(t) || **t == "<none>");
                if !ok {
                    return None;
                }
                if n.packages.len() < MAX_PACKAGES {
                    n.packages.push(Package {
                        name: (*name).to_owned(),
                        arch: (*arch).to_owned(),
                        old: version(old),
                        new: version(new),
                        when: clean(when, 40),
                        source: (*source).to_owned(),
                        files: files.parse().unwrap_or(0),
                        list: is_sha256(list).then(|| (*list).to_owned()),
                        archive: Archive::Unchecked,
                    });
                }
            }
            ["u", why, count, path] if n.unproven.len() < MAX_LINES => n.unproven.push(Unproven {
                why: clean(why, 20),
                count: count.parse().unwrap_or(1),
                path: clean(path, 1000),
            }),
            ["x", kind, why, path] if n.unexplained.len() < MAX_LINES => {
                n.unexplained.push(Unexplained {
                    kind: clean(kind, 20),
                    why: clean(why, 20),
                    path: clean(path, 1000),
                });
            }
            _ => {
                let Some((k, v)) = line.split_once(' ') else {
                    continue;
                };
                match k {
                    "os" => {
                        let mut w = v.split_whitespace();
                        n.os = clean(w.next().unwrap_or_default(), 40).to_ascii_lowercase();
                        n.like = clean(&w.skip(1).collect::<Vec<_>>().join(" "), 80)
                            .to_ascii_lowercase();
                    }
                    "manager" => n.manager = clean(v.trim(), 20),
                    "since" => n.since = clean(v.trim(), 40),
                    "id" if is_sha256(v) => n.id = v.to_owned(),
                    "state" => {
                        n.state = match v.split_once(' ') {
                            Some(("accepted", h)) if is_sha256(h) => State::Accepted(h.to_owned()),
                            _ if v == "refused" => State::Refused,
                            _ => State::Check,
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Some(n)
}

/// Compare each package's list of hashes with the archive's.
async fn compare(n: &mut Notes) {
    let Some(d) = Distro::named(&n.os, &n.like).filter(|_| n.manager == "dpkg") else {
        return;
    };
    let c = match crate::mirror::client() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "update notes: no HTTP client");
            return;
        }
    };
    let mut jobs = tokio::task::JoinSet::new();
    let slots = Arc::new(tokio::sync::Semaphore::new(AT_ONCE));
    for (i, p) in n.packages.iter().enumerate().take(MAX_LOOKUPS) {
        let (Some(new), Some(want)) = (p.new.clone(), p.list.clone()) else {
            continue;
        };
        let f = crate::mirror::Wanted {
            package: p.name.clone(),
            version: new,
            arch: p.arch.clone(),
            source: p.source.clone(),
        };
        let (c, slots) = (c.clone(), slots.clone());
        jobs.spawn(async move {
            let _slot = slots.acquire_owned().await;
            let r = crate::mirror::lookup(&c, d, &f).await;
            (i, f, r.map(|s| s.sha256 == want))
        });
    }
    while let Some(r) = jobs.join_next().await {
        let Ok((i, f, r)) = r else { continue };
        match r {
            Ok(same) => {
                if let Some(p) = n.packages.get_mut(i) {
                    p.archive = if same {
                        Archive::Same
                    } else {
                        Archive::Differs
                    };
                }
            }
            Err(e) => {
                tracing::info!(event = "mirror.unavailable", package = %f.package, version = %f.version, error = %e, "package not compared");
            }
        }
    }
}

/// Store what a host's newest AIDE run says about its updates. `agent` None is this server.
pub async fn record(st: &AppState, agent: Option<i64>, host: &str, raw: &str, ran_at: i64) {
    let Some(mut n) = parse(raw) else {
        tracing::warn!(event = "updates.unreadable", host = %host, "could not read the host's update notes");
        return;
    };
    let key = agent.unwrap_or(0);
    if st
        .db
        .update_notes(key)
        .await
        .is_ok_and(|o| o.is_some_and(|o| o.ran_at >= ran_at))
    {
        return; // already have this one, or a newer one
    }
    // First: a refused accept stays open no longer than it must.
    let by = settle(st, key, host, &n).await;
    if st.live().mirror_check && n.hold() != Some(Hold::Nothing) {
        compare(&mut n).await;
    }
    match st.db.set_update_notes(key, ran_at, &n, by.as_deref()).await {
        Ok(true) => {}
        Ok(false) => return, // a newer check was stored while this one was compared
        Err(e) => {
            tracing::warn!(error = %e, "could not store the update notes");
            return;
        }
    }
    tracing::info!(event = "updates.noted", host = %host, packages = n.packages.len(), matched = n.matched, unproven = n.unproven_total, unexplained = n.unexplained_total, "changes compared with package updates");
    let bad: Vec<String> = n
        .packages
        .iter()
        .filter(|p| p.archive == Archive::Differs)
        .map(|p| {
            format!(
                "this host's list of hashes for {} {} is not the one in the distribution's own package",
                p.name,
                p.new.as_deref().unwrap_or_default()
            )
        })
        .collect();
    if !bad.is_empty() {
        let r = Report {
            tool: TOOL.into(),
            ran_at,
            ok: false,
            summary: format!(
                "{} updated package(s) differ from the distribution's own",
                bad.len()
            ),
            findings: bad,
            baseline: None,
        };
        crate::integrity::record_as(st, agent, host, r, true).await;
    }
}

/// After an accept: pin the new baseline's hash, or close the accept the host refused.
/// Returns who accepted.
async fn settle(st: &AppState, key: i64, host: &str, n: &Notes) -> Option<String> {
    let (action, outcome) = match &n.state {
        State::Check => return None,
        State::Accepted(_) => ("INTEGRITY_UPDATES_ACCEPTED", "SUCCESS"),
        State::Refused => ("INTEGRITY_UPDATES_REFUSED", "FAILURE"),
    };
    let now = crate::db::now_ms();
    let pin = st.db.integrity_pin(key, AIDE).await.ok().flatten();
    let by = pin
        .filter(|p| p.accept_until > now)
        .and_then(|p| p.accept_by);
    match (&n.state, &by) {
        // Only while an admin's accept is open: a host can't move its own pin.
        (State::Accepted(h), Some(u)) => {
            if let Err(e) = st.db.set_integrity_pin(key, AIDE, h, Some(u)).await {
                tracing::warn!(error = %e, "could not pin the accepted baseline");
            }
        }
        (State::Refused, _) => {
            if let Err(e) = st.db.open_integrity_accept(key, AIDE, 0, "").await {
                tracing::warn!(error = %e, "could not close the refused accept");
            }
        }
        _ => {}
    }
    tracing::warn!(event = "updates.settled", host = %host, action, by = by.as_deref().unwrap_or("nobody"), "the host answered an accept of its updates");
    st.db
        .audit(AuditEntry {
            action,
            outcome,
            username: by.clone(),
            details: Some(format!(
                "{host}: {} package(s), {} file(s)",
                n.packages.len(),
                n.matched + n.unproven_total
            )),
            transport: Some("INTEGRITY"),
            ..Default::default()
        })
        .await;
    by
}

/// Watch this server's own update notes.
pub fn spawn(st: Arc<AppState>) {
    let host = crate::canary::hostname();
    crate::drift::watch(st.cfg.aide_updates.clone(), DONE, move |raw, at| {
        let (st, host) = (st.clone(), host.clone());
        async move { record(&st, None, &host, &raw, at).await }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As aide-updates wrote it on Ubuntu 24.04 after `apt-get upgrade`, shortened.
    const RAW: &str = "Palisade update notes 2026-12-26T05:48:25Z\n\
os ubuntu noble debian\nmanager dpkg\nsince 2026-12-26T05:44:37Z\n\
id e780dae093b8ca7b7fde972c1777f978a1e2dd2d0ac1dadc2393122b50cd4048\nstate check\n\
total\t283\t299\t1\n\
p\tlibc6\tamd64\t2.39-0ubuntu8.2\t2.39-0ubuntu8.14\t2026-12-26 05:44:47\tglibc\t280\t5710b903c6acabf0fba31635f1465f7361298a918df5560b5d156fc013531aee\n\
p\thello\tamd64\t<none>\t2.10-3build1\t2026-12-26 05:44:49\thello\t3\t-\n\
u\trecords\t298\t/var/lib/dpkg/info\n\
u\tconfig\t1\t/etc/issue\n\
x\tadded\tnoupdate\t/etc/cron.d/evil\n\
Palisade update notes done\n";

    #[test]
    fn notes_are_read() {
        let n = parse(RAW).expect("notes");
        assert_eq!(
            (n.matched, n.unproven_total, n.unexplained_total),
            (283, 299, 1)
        );
        assert_eq!((n.os.as_str(), n.like.as_str()), ("ubuntu", "debian"));
        assert_eq!(n.packages.len(), 2);
        assert_eq!(n.packages[0].old.as_deref(), Some("2.39-0ubuntu8.2"));
        assert!(n.packages[0].list.is_some());
        assert_eq!((&n.packages[1].old, &n.packages[1].list), (&None, &None));
        assert_eq!(n.unproven[0].count, 298);
        assert_eq!(n.unexplained[0].path, "/etc/cron.d/evil");
        assert!(
            parse(&RAW.replace("notes done", "notes")).is_none(),
            "cut short"
        );
        assert!(parse(&RAW.replace("total\t283\t299\t1", "total\t283\t299\t?")).is_none());
        assert!(parse(&RAW.replace("\thello\tamd64", "\t../hello\tamd64")).is_none());
        assert_eq!(
            serde_json::from_str::<Notes>(&serde_json::to_string(&n).expect("json")).expect("back"),
            n
        );
    }

    #[test]
    fn only_updates_that_were_all_shown_can_be_accepted() {
        let mut n = parse(RAW).expect("notes");
        assert_eq!(n.hold(), Some(Hold::Unexplained));
        n.unexplained.clear();
        assert_eq!(n.hold(), Some(Hold::Unexplained), "the total counts too");
        n.unexplained_total = 0;
        assert_eq!(n.hold(), None);
        let with = |f: fn(&mut Notes)| {
            let mut m = n.clone();
            f(&mut m);
            m.hold()
        };
        assert_eq!(
            with(|m| m.packages[0].archive = Archive::Differs),
            Some(Hold::Differs)
        );
        assert_eq!(with(|m| m.packages.clear()), Some(Hold::Nothing));
        assert_eq!(with(|m| m.id.clear()), Some(Hold::Nothing));
        assert_eq!(
            with(|m| m.state = State::Accepted("a".repeat(64))),
            Some(Hold::Nothing)
        );
        assert_eq!(
            with(|m| m.state = State::Refused),
            None,
            "the new list was shown"
        );
        assert_eq!(
            with(|m| m.unproven = vec![m.unproven[0].clone(); MAX_LINES]),
            Some(Hold::TooMany)
        );
        let lost = with(|m| drop(m.unproven.pop()));
        assert_eq!(lost, Some(Hold::TooMany), "a line got lost on the way");
        assert!(!n.risky());
        n.unproven[1].why = "setuid".into();
        assert!(n.risky());
    }

    /// An AIDE without the fix for CVE-2025-54389 prints a line break in a file's name as it is.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_file_name_hides_what_follows_it() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-names-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("mkdir");
        let at = |f: &str| d.join(f).to_string_lossy().into_owned();
        let put = |f: &str, body: &str| std::fs::write(at(f), body).expect("write");
        put(
            "lib",
            include_str!("../../../examples/host-checks/aide-lib"),
        );
        let script = include_str!("../../../examples/host-checks/aide-updates")
            .replace("/usr/local/libexec/palisade/aide-lib", &at("lib"));
        put("script", &script);
        put(
            "db",
            "@@begin_db\n/etc/old%0Aname 0 100644\n/etc/plain%25 0 100644\n",
        );
        put("new\nname", "");
        let run = |counts: [usize; 3], lists: &str| {
            let [a, r, c] = counts;
            let head = "AIDE found differences between database and filesystem!!\n\nSummary:\n  Total number of entries:\t9";
            put(
                "report",
                &format!(
                    "{head}\n  Added entries:\t\t{a}\n  Removed entries:\t\t{r}\n  Changed entries:\t\t{c}\n\n{lists}"
                ),
            );
            let (report, db, out) = (at("report"), at("db"), at("out"));
            let o = std::process::Command::new("sh")
                .args([&at("script"), &report, &db, "check", &out])
                .output()
                .expect("sh");
            assert!(o.status.success(), "{o:?}");
            let n = parse(&std::fs::read_to_string(&out).expect("notes")).expect("whole");
            assert_eq!(n.unexplained_total, n.unexplained.len() as u64);
            n.unexplained
                .into_iter()
                .filter(|x| ["report", "name"].contains(&x.why.as_str()))
                .map(|x| format!("{} {}", x.why, x.path.replace(&report, "REPORT")))
                .collect::<Vec<_>>()
        };
        let add = "Added entries:\n---\n\n";
        let gone = "Removed entries:\n---\n\n";
        let details = "Detailed information about changes:\n";
        let evil = "f++++: /etc/cron.d/evil\n";
        let hashes = "The attributes of the (uncompressed) database(s):\n---\n\n/var/lib/aide/aide.db\n SHA256    : /Vk5ibxo\n";

        assert!(run([1, 0, 0], &format!("{add}{evil}\n{hashes}")).is_empty());
        let plain = format!("{gone}f----: /etc/plain%\n\n{details}\nFile: /etc/x\n");
        assert!(run([0, 1, 0], &plain).is_empty());
        // The name ends the list, and what follows is not read.
        let cut = format!("{add}f++++: /etc/a\n{details}{evil}\n");
        assert_eq!(run([2, 0, 0], &cut), ["report REPORT"]);
        // It makes up for what it hides, but AIDE's own details come as well.
        let made_up = format!("{add}f++++: /etc/a\nf++++: /etc/b\n{details}{evil}\n{details}");
        assert_eq!(run([2, 0, 0], &made_up), ["report REPORT"]);
        // It gets all of that right: the file itself, or the baseline, gives it away.
        let new = at("new");
        let right = format!("{add}f++++: {new}\nname\nf++++: /etc/b\n{details}{evil}\n");
        assert_eq!(run([2, 0, 0], &right), [format!("name {new}")]);
        let old = format!("{gone}f----: /etc/old\nname\n{details}\n");
        assert_eq!(run([0, 1, 0], &old), ["name /etc/old"]);
        // No numbers to compare with.
        let none = format!("AIDE found differences\n{add}{evil}");
        put("report", &none);
        let (report, db, out) = (at("report"), at("db"), at("out"));
        let args = [&at("script"), &report, &db, "check", &out];
        let ok = std::process::Command::new("sh").args(args).status();
        assert!(ok.expect("sh").success());
        assert!(
            std::fs::read_to_string(&out)
                .expect("notes")
                .contains("x\treport\treport\t")
        );
        std::fs::remove_dir_all(&d).expect("clean");
    }

    #[test]
    fn what_became_of_an_accept() {
        let h = "a".repeat(64);
        let with = |s: &str| parse(&RAW.replace("state check", s)).expect("notes").state;
        assert_eq!(with(&format!("state accepted {h}")), State::Accepted(h));
        assert_eq!(with("state accepted nonsense"), State::Check);
        assert_eq!(with("state refused"), State::Refused);
    }

    /// Against the real archive: `UPDATES_LIVE_NOTES=/path/to/aide-updates.txt cargo test -- --ignored live_updates`.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn live_updates() {
        let raw = std::fs::read_to_string(std::env::var("UPDATES_LIVE_NOTES").expect("env"))
            .expect("read");
        let mut n = parse(&raw).expect("notes");
        compare(&mut n).await;
        for p in &n.packages {
            eprintln!("{:?} {} {:?}", p.archive, p.name, p.new);
        }
        assert!(n.packages.iter().any(|p| p.archive == Archive::Same));
    }
}
