//! Host drift: who can log in, which keys and sudo rules let them, what listens,
//! what starts at boot, which SUID programs and kernel modules exist, and which
//! containers run with what. A fixed root unit on each host writes that state
//! (examples/host-checks/drift-check); this server keeps the accepted state for
//! every host and compares each new report with it, so a host cannot quietly
//! accept its own changes. Only an accept from Palisade (with a passkey) moves it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::integrity::Report;

pub const TOOL: &str = "drift";
/// Bytes of one report read or accepted from an agent.
pub const MAX_REPORT: usize = 1024 * 1024;
const MAX_ITEMS: usize = 20_000;
const MAX_ALERTS: usize = 100;
const MAX_FINDINGS: usize = 200;
const START: &str = "Palisade drift check ";
pub const DONE: &str = "Palisade drift check done";

/// One parsed report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// `kind subject` -> details, e.g. `listen tcp 0.0.0.0:22` -> `sshd`.
    pub items: BTreeMap<String, String>,
    /// Items worth naming the first time they are seen, before any baseline.
    pub risky: BTreeSet<String>,
    /// Always findings, whatever the baseline: hidden modules, ld.so.preload...
    pub alerts: Vec<String>,
    /// The report was cut, so an item that is missing may well be there.
    pub cut: bool,
}

/// How every cut report says so.
const NOT_COMPARED: &str = ": the rest was not compared";

fn clean(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

/// Lines: `key<TAB>value` (an item), `?key<TAB>value` (a risky item), `! text` (an alert).
pub fn parse(raw: &str) -> Option<State> {
    let run = crate::integrity::last_run(raw, START, DONE)?;
    let mut st = State::default();
    let mut over = 0usize;
    for line in run.lines() {
        if let Some(a) = line.strip_prefix("! ") {
            if st.alerts.len() < MAX_ALERTS {
                st.alerts.push(clean(a, 500));
            }
            continue;
        }
        let Some((k, v)) = line.split_once('\t') else {
            continue;
        };
        let (risky, k) = match k.strip_prefix('?') {
            Some(k) => (true, k),
            None => (false, k),
        };
        let k = clean(k, 512);
        if k.is_empty() {
            continue;
        }
        if st.items.len() >= MAX_ITEMS {
            over += 1;
            continue;
        }
        if risky {
            st.risky.insert(k.clone());
        }
        st.items.insert(k, clean(v, 512));
    }
    if over > 0 {
        st.alerts.push(format!(
            "this host has more than {MAX_ITEMS} items{NOT_COMPARED}"
        ));
    }
    st.cut = st.alerts.iter().any(|a| a.ends_with(NOT_COMPARED));
    Some(st)
}

/// SHA-256 of the items, the value this server pins.
pub fn hash(items: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    for (k, v) in items {
        h.update(k.as_bytes());
        h.update([0]);
        h.update(v.as_bytes());
        h.update([0]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A listener on every address, rather than one interface.
fn wildcard(key: &str) -> bool {
    key.starts_with("listen ")
        && ["0.0.0.0:", "*:", "[::]:", ":::"]
            .iter()
            .any(|w| key.split(' ').nth(2).is_some_and(|a| a.starts_with(w)))
}

fn shown(k: &str, v: &str) -> String {
    let mut s = if v.is_empty() {
        k.to_owned()
    } else {
        format!("{k} ({v})")
    };
    if wildcard(k) {
        s.push_str(", open on every address");
    }
    s
}

/// What changed since `base`, newest risks first: added, then changed, then removed.
pub fn diff(base: &BTreeMap<String, String>, now: &BTreeMap<String, String>) -> Vec<String> {
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    for (k, v) in now {
        match base.get(k) {
            None => added.push(format!("added: {}", shown(k, v))),
            Some(old) if old != v => changed.push(format!("changed: {k}: {old} -> {v}")),
            Some(_) => {}
        }
    }
    for (k, v) in base.iter().filter(|(k, _)| !now.contains_key(*k)) {
        removed.push(if k.starts_with("firewall ") {
            format!("removed: {k} (was {v})")
        } else {
            format!("removed: {k}")
        });
    }
    added.into_iter().chain(changed).chain(removed).collect()
}

/// How the check says that ufw's service runs while ufw is off, as on every fresh Ubuntu.
const UFW_OFF: &str = "ufw's service is active but ufw itself is off";
const UFW: &str = "firewall ufw";
const FIREWALLD: &str = "firewall firewalld";

/// Whether an item's value says this host firewall is on; `None` when systemd gave no answer.
/// One that is just starting or reloading is on.
fn firewall_on(key: &str, value: &str) -> Option<bool> {
    let service = if key == UFW {
        if !value.contains("enabled=yes") {
            return Some(false);
        }
        value.split("service=").nth(1).unwrap_or_default()
    } else {
        value
    };
    match service.trim() {
        "active" | "activating" | "reloading" => Some(true),
        "inactive" | "failed" | "deactivating" => Some(false),
        _ => None,
    }
}

/// Judge the host's firewalls by what they were. A ufw that is off when it always was is no
/// alert: the first check lists it, and then the baseline has it. A firewall switched on after
/// the baseline was taken and then off again looks like the baseline, so `last`, the findings
/// of the run before, tells; that alert stays until it is on or someone accepts the state.
fn judge_firewalls(state: &mut State, base: Option<&BTreeMap<String, String>>, last: &[String]) {
    let mut alerts = Vec::new();
    for key in [UFW, FIREWALLD] {
        let now = match state.items.get(key) {
            Some(v) => firewall_on(key, v),
            None if state.cut => None,
            None => Some(false),
        };
        if base.is_none() || now == Some(true) {
            continue;
        }
        let off_again = format!("{key} was switched on after the accepted baseline and is off now");
        let no_answer = format!("not readable now: {key}, which was on at the last answer");
        let was_on = |f: &String| {
            let v = f
                .strip_prefix(&format!("changed: {key}: "))
                .and_then(|c| c.rsplit_once(" -> "))
                .map(|(_, v)| v)
                .or_else(|| {
                    let v = f.strip_prefix(&format!("added: {key} ("))?;
                    v.strip_suffix(')')
                });
            *f == no_answer || v.is_some_and(|v| firewall_on(key, v) == Some(true))
        };
        if last.contains(&off_again) || (now == Some(false) && last.iter().any(was_on)) {
            alerts.push(off_again);
        } else if last.iter().any(was_on) {
            alerts.push(no_answer); // for the next run to know
        }
    }
    let was = base.map(|b| b.get(UFW).map_or("", String::as_str));
    if !was.is_some_and(|v| v.contains("enabled=yes")) {
        let before = state.alerts.len();
        state.alerts.retain(|a| !a.starts_with(UFW_OFF));
        if base.is_none() && state.alerts.len() < before && state.items.contains_key(UFW) {
            state.risky.insert(UFW.to_owned());
        }
    }
    state.alerts.extend(alerts);
}

/// Whether a finding alerts (the rest is listed on Host Checks and stored): a new
/// uid 0 account, SSH key, sudo rule, privileged container or public listener, a host
/// firewall that was switched off, and the rootkit signs the check always names. Compose
/// drift is listed only.
pub fn high_risk(f: &str) -> bool {
    let Some((what, rest)) = f.split_once(": ") else {
        return !f.starts_with("container ");
    };
    match what {
        "changed" | "removed" if rest.starts_with("firewall ") => {
            let split = if what == "removed" { " (was " } else { ": " };
            let Some((key, v)) = rest.split_once(split) else {
                return false;
            };
            let (old, new) = v
                .split_once(" -> ")
                .unwrap_or((v.trim_end_matches(')'), "inactive"));
            firewall_on(key, old) == Some(true) && firewall_on(key, new) == Some(false)
        }
        "added" | "changed" => {
            let key = rest.split(" (").next().unwrap_or(rest);
            let key = key.split(": ").next().unwrap_or(key);
            key.starts_with("key ")
                || key.starts_with("file /etc/sudoers")
                || ["group sudo", "group wheel", "group admin", "group root"].contains(&key)
                || key.starts_with("privileged ")
                || key.starts_with("docker-socket ")
                || key.starts_with("host-pid ")
                || (what == "added" && wildcard(key))
                || (key.starts_with("user ") && rest.contains("-> uid=0 "))
        }
        "removed" | "present at the first check" | "not readable now" | "not listed" => false,
        _ => !f.starts_with("container "),
    }
}

/// The report this server stores for one drift run.
pub fn report(state: &State, base: Option<&BTreeMap<String, String>>, ran_at: i64) -> Report {
    let mut findings: Vec<String> = state.alerts.clone();
    let (summary, changes) = match base {
        None => {
            let seen: Vec<String> = state
                .risky
                .iter()
                .map(|k| {
                    format!(
                        "present at the first check: {}",
                        shown(k, state.items.get(k).map_or("", String::as_str))
                    )
                })
                .collect();
            let n = seen.len();
            findings.extend(seen);
            (
                format!(
                    "first check: {} items kept as this host's baseline",
                    state.items.len()
                ),
                n,
            )
        }
        Some(b) => {
            let mut d = diff(b, &state.items);
            d.retain(|f| !(state.cut && f.starts_with("removed: firewall ")));
            // High-risk first, so a pile of harmless changes cannot push one off the list.
            // Firewalls next: the check after this one looks for them here.
            d.sort_by_key(|f| (!high_risk(f), !f.contains(": firewall ")));
            let n = d.len();
            let high = d.iter().filter(|f| high_risk(f)).count();
            findings.extend(d);
            let s = match (n, high) {
                (0, _) => "matches the accepted baseline".to_owned(),
                (n, 0) => format!("{n} change(s) since the accepted baseline"),
                (n, h) => format!("{n} change(s) since the accepted baseline, {h} high-risk"),
            };
            (s, n)
        }
    };
    let summary = match (state.alerts.len(), changes) {
        (0, _) => summary,
        (a, _) => format!("{a} alert(s); {summary}"),
    };
    if findings.len() > MAX_FINDINGS {
        let more = findings.len() - (MAX_FINDINGS - 1);
        findings.truncate(MAX_FINDINGS - 1);
        findings.push(format!("not listed: {more} more"));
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

/// Compare one report with the host's accepted state, store it and alert on news.
/// `agent` None is this server.
pub async fn record(st: &AppState, agent: Option<i64>, host: &str, raw: &str, ran_at: i64) {
    let Some(mut state) = parse(raw) else {
        return;
    };
    let key = agent.unwrap_or(0);
    let now = crate::db::now_ms();
    let pin = match st.db.integrity_pin(key, TOOL).await {
        Ok(p) => p,
        Err(e) => {
            // Not a first check: that would keep the current state as the baseline.
            tracing::warn!(error = %e, "could not read the drift baseline pin");
            return;
        }
    };
    let base: Option<BTreeMap<String, String>> = match st.db.drift_baseline(key).await {
        Ok(b) => b.and_then(|j| serde_json::from_str(&j).ok()),
        Err(e) => {
            tracing::warn!(error = %e, "could not read the drift baseline");
            return;
        }
    };
    let accepting = pin.as_ref().is_some_and(|p| p.accept_until > now);
    let first = pin.is_none() || base.is_none();
    // The same findings as the last run were alerted then; store quietly.
    // It is also what remembers that a firewall was on.
    let last = match st.db.latest_integrity().await {
        Ok(l) => l
            .into_iter()
            .find(|x| x.agent_id == agent && x.report.tool == TOOL),
        Err(e) => {
            tracing::warn!(error = %e, "could not read the last drift report");
            return;
        }
    };
    let was = last.as_ref().map_or(&[][..], |l| &l.report.findings);
    judge_firewalls(
        &mut state,
        base.as_ref().filter(|_| !first && !accepting),
        was,
    );
    let r = if accepting {
        report(&state, Some(&state.items), ran_at)
    } else {
        report(&state, if first { None } else { base.as_ref() }, ran_at)
    };
    if last.as_ref().is_some_and(|l| l.report.ran_at == ran_at) {
        return; // already have this run
    }
    // Alert only for a high-risk finding the last run did not already have.
    let notify = r
        .findings
        .iter()
        .any(|f| high_risk(f) && last.as_ref().is_none_or(|l| !l.report.findings.contains(f)));
    if first || accepting {
        let by = if accepting {
            pin.as_ref().and_then(|p| p.accept_by.clone())
        } else {
            None
        };
        let json = serde_json::to_string(&state.items).unwrap_or_default();
        let h = hash(&state.items);
        let stored = async {
            st.db.set_drift_baseline(key, &json, by.as_deref()).await?;
            st.db.set_integrity_pin(key, TOOL, &h, by.as_deref()).await
        };
        if let Err(e) = stored.await {
            tracing::warn!(error = %e, "could not store the drift baseline");
        } else {
            tracing::info!(event = "drift.baseline", host = %host, sha256 = %h, items = state.items.len(), "drift baseline kept on the server");
            st.db
                .audit(crate::db::audit::AuditEntry {
                    action: if accepting {
                        "INTEGRITY_BASELINE_ACCEPTED"
                    } else {
                        "INTEGRITY_BASELINE_PINNED"
                    },
                    outcome: "SUCCESS",
                    details: Some(format!("{host}: drift baseline {h}")),
                    transport: Some("INTEGRITY"),
                    ..Default::default()
                })
                .await;
        }
    }
    crate::integrity::record_as(st, agent, host, r, notify).await;
}

/// Read a finished report (one that ends with the line `done`), with its mtime (unix ms).
/// A larger one is cut at [`MAX_REPORT`] with an alert line, never skipped: a host's users
/// can make it grow, and that must not stop the check.
pub fn read(path: &Path, done: &str) -> Option<(String, i64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    let at = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())?;
    let is_done = |t: &str| t.lines().any(|l| l.trim_end() == done);
    let mut buf = Vec::new();
    (&mut f)
        .take(MAX_REPORT as u64)
        .read_to_end(&mut buf)
        .ok()?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if meta.len() > MAX_REPORT as u64 {
        let mut tail = Vec::new();
        f.seek(SeekFrom::Start(meta.len() - 1024)).ok()?;
        f.take(2048).read_to_end(&mut tail).ok()?;
        if !is_done(&String::from_utf8_lossy(&tail)) {
            return None;
        }
        let end = format!(
            "! the report is larger than {} KiB{NOT_COMPARED}\n{done}\n",
            MAX_REPORT / 1024
        );
        // Whole lines only; bytes that were not UTF-8 may have grown the text.
        let mut keep = MAX_REPORT - end.len();
        while !text.is_char_boundary(keep.min(text.len())) {
            keep -= 1;
        }
        text.truncate(keep);
        text.truncate(text.rfind('\n').map_or(0, |i| i + 1));
        text.push_str(&end);
    }
    is_done(&text).then_some((text, at))
}

/// Check a report file every minute and hand over each new finished run.
pub fn watch<F, Fut>(path: std::path::PathBuf, done: &'static str, mut sink: F)
where
    F: FnMut(String, i64) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    if path.as_os_str().is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut seen = 0;
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let p = path.clone();
            let Ok(Some((raw, at))) = tokio::task::spawn_blocking(move || read(&p, done)).await
            else {
                continue;
            };
            if at == seen {
                continue;
            }
            seen = at;
            sink(raw, at).await;
        }
    });
}

/// Watch this server's drift report.
pub fn spawn(st: Arc<AppState>) {
    let host = crate::canary::hostname();
    watch(st.cfg.drift_report.clone(), DONE, move |raw, at| {
        let (st, host) = (st.clone(), host.clone());
        async move { record(&st, None, &host, &raw, at).await }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = "old\nPalisade drift check 2026-12-18T03:00:00Z\n\
user root\tuid=0 gid=0 home=/root shell=/bin/bash\n\
?listen tcp 0.0.0.0:22\tsshd\n\
listen tcp 127.0.0.1:5432\tpostgres\n\
key root 1a2b\tssh-ed25519 me@laptop\n\
! kernel module hidden from /proc/modules: diamorphine\n\
no tab here\n\
Palisade drift check done\n";

    #[test]
    fn reads_items_risks_and_alerts() {
        let s = parse(RUN).expect("state");
        assert_eq!(s.items.len(), 4);
        assert_eq!(s.items["listen tcp 127.0.0.1:5432"], "postgres");
        assert!(s.risky.contains("listen tcp 0.0.0.0:22"));
        assert_eq!(
            s.alerts,
            vec!["kernel module hidden from /proc/modules: diamorphine"]
        );
        assert!(
            parse("Palisade drift check x\nuser a\tb\n").is_none(),
            "unfinished"
        );
        assert!(parse("nothing").is_none());
    }

    #[test]
    fn first_run_names_risks_then_only_changes() {
        let s = parse(RUN).expect("state");
        let first = report(&s, None, 1);
        assert!(!first.ok);
        assert_eq!(
            first.findings,
            vec![
                "kernel module hidden from /proc/modules: diamorphine",
                "present at the first check: listen tcp 0.0.0.0:22 (sshd), open on every address"
            ]
        );
        let mut now = s.items.clone();
        now.insert("listen tcp 0.0.0.0:8080".into(), "python3".into());
        now.insert("key root 1a2b".into(), "ssh-ed25519 other".into());
        now.remove("listen tcp 127.0.0.1:5432");
        now.insert("listen tcp [::]:9000".into(), String::new());
        let d = diff(&s.items, &now);
        assert_eq!(
            d,
            vec![
                "added: listen tcp 0.0.0.0:8080 (python3), open on every address",
                "added: listen tcp [::]:9000, open on every address",
                "changed: key root 1a2b: ssh-ed25519 me@laptop -> ssh-ed25519 other",
                "removed: listen tcp 127.0.0.1:5432",
            ]
        );
        let quiet = State {
            items: s.items.clone(),
            ..Default::default()
        };
        let r = report(&quiet, Some(&s.items), 2);
        assert!(r.ok && r.summary == "matches the accepted baseline");
        assert_ne!(hash(&s.items), hash(&now));
    }

    #[test]
    fn only_high_risk_drift_alerts() {
        for (f, want) in [
            ("added: key root 1a2b (ssh-ed25519 x)", true),
            ("changed: key root 1a2b: a -> b", true),
            ("changed: file /etc/sudoers.d/90-x: aa -> bb", true),
            ("added: file /etc/sudoers.d/90-x (aa)", true),
            ("changed: group sudo: alice -> alice,mallory", true),
            ("added: privileged web (on)", true),
            ("added: docker-socket web (mounted)", true),
            (
                "added: listen tcp 0.0.0.0:8080 (python3), open on every address",
                true,
            ),
            ("added: listen tcp 127.0.0.1:8080 (python3)", false),
            (
                "changed: user bob: uid=1000 gid=1000 home=/home/bob shell=/bin/sh -> uid=0 gid=0 home=/home/bob shell=/bin/sh",
                true,
            ),
            (
                "changed: user bob: uid=1000 gid=1000 home=/a shell=/bin/sh -> uid=1000 gid=1000 home=/b shell=/bin/sh",
                false,
            ),
            ("added: module usb_storage", false),
            ("changed: unit /etc/systemd/system/x.service: a -> b", false),
            ("removed: key root 1a2b", false),
            ("present at the first check: privileged web (on)", false),
            ("kernel module hidden from /proc/modules: x", true),
            ("account with uid 0 other than root: toor", true),
            (
                "ufw's service is active but ufw itself is off (ENABLED=no in /etc/ufw/ufw.conf)",
                true,
            ),
            ("not listed: 40 more", false),
            (
                "container web no longer matches its compose file (a.yml): recreate it or check what changed",
                false,
            ),
        ] {
            assert_eq!(high_risk(f), want, "{f}");
        }
    }

    #[test]
    fn a_firewall_alarms_when_it_was_on_and_goes_off() {
        let run = |ufw: &str, off: bool| {
            let mut t = format!("Palisade drift check t\nfirewall ufw\t{ufw}\n");
            if off {
                t += "! ufw's service is active but ufw itself is off (ENABLED=no in /etc/ufw/ufw.conf)\n";
            }
            parse(&(t + "Palisade drift check done\n")).expect("state")
        };
        let check = |mut s: State, base: Option<&State>, last: &[String]| {
            judge_firewalls(&mut s, base.map(|b| &b.items), last);
            report(&s, base.map(|b| &b.items), 1).findings
        };
        let loud = |f: &[String]| f.iter().any(|f| high_risk(f));
        let on = run("enabled=yes service=active", false);
        let off = run("enabled=no service=active", true);
        let stopped = run("enabled=no service=inactive", false);

        // A fresh Ubuntu: named at the first check, then it is the baseline.
        let first = check(off.clone(), None, &[]);
        assert_eq!(
            first,
            ["present at the first check: firewall ufw (enabled=no service=active)"]
        );
        assert!(!loud(&first));
        assert!(check(off.clone(), Some(&off), &first).is_empty());

        // On in the baseline, then off in any way.
        let gone = parse("Palisade drift check t\nPalisade drift check done\n").expect("state");
        for now in [&off, &stopped, &gone] {
            let f = check(now.clone(), Some(&on), &[]);
            assert!(loud(&f), "{f:?}");
            assert!(loud(&check(now.clone(), Some(&on), &f)), "it stays listed");
        }
        // Off in the baseline, switched on later, then off again: on is no alarm, off is.
        let up = check(on.clone(), Some(&off), &first);
        assert!(!up.is_empty() && !loud(&up), "{up:?}");
        for now in [&off, &stopped, &gone] {
            let down = check(now.clone(), Some(&off), &up);
            assert!(loud(&down), "{down:?}");
            assert!(loud(&check(now.clone(), Some(&off), &down)), "it stays");
        }
        assert!(!loud(&check(on.clone(), Some(&off), &["x".into()])));
        // An alert from before this was told apart goes quiet by itself.
        let before = ["ufw's service is active but ufw itself is off (ENABLED=no)".to_owned()];
        assert!(check(off.clone(), Some(&off), &before).is_empty());

        for (f, want) in [
            ("changed: firewall firewalld: active -> inactive", true),
            ("removed: firewall firewalld (was active)", true),
            ("removed: firewall firewalld (was inactive)", false),
            ("changed: firewall firewalld: inactive -> active", false),
            (
                "removed: firewall ufw (was enabled=no service=active)",
                false,
            ),
        ] {
            assert_eq!(high_risk(f), want, "{f}");
        }
    }

    #[test]
    fn a_firewall_without_a_clear_answer_does_not_alarm() {
        let state = |line: &str| {
            parse(&format!(
                "Palisade drift check t\n{line}Palisade drift check done\n"
            ))
            .expect("state")
        };
        let check = |mut s: State, base: &State, last: &[String]| {
            judge_firewalls(&mut s, Some(&base.items), last);
            report(&s, Some(&base.items), 1).findings
        };
        let loud = |f: &[String]| f.iter().any(|f| f.contains("firewall") && high_risk(f));
        let cut = "! the report is larger than 1024 KiB: the rest was not compared\n";
        for (key, on, off) in [
            (
                "firewall ufw",
                "enabled=yes service=",
                "enabled=no service=active",
            ),
            ("firewall firewalld", "", "inactive"),
        ] {
            let with = |v: &str| state(&format!("{key}\t{on}{v}\n"));
            let (up, down) = (with("active"), state(&format!("{key}\t{off}\n")));
            for (now, want) in [
                ("activating", false),
                ("reloading", false),
                ("", false),
                ("unknown", false),
                ("inactive", true),
                ("failed", true),
                ("deactivating", true),
            ] {
                assert_eq!(loud(&check(with(now), &up, &[])), want, "{key} {now}");
            }
            assert!(loud(&check(state(""), &up, &[])), "{key} removed");
            assert!(!loud(&check(state(cut), &up, &[])), "{key} cut off");
            // Switched on after the baseline, no answer or a cut report, then off.
            let seen = check(up.clone(), &down, &[]);
            for gap in [with(""), state(cut)] {
                let mut last = check(gap.clone(), &down, &seen);
                assert!(!loud(&last), "{last:?}");
                last = check(gap.clone(), &down, &last);
                assert!(!loud(&last), "{last:?}");
                let alarm = check(down.clone(), &down, &last);
                assert!(loud(&alarm), "{key}: {alarm:?}");
                assert!(loud(&check(gap, &down, &alarm)), "it stays");
            }
        }
        // Over the item limit is a cut too.
        let many: String = (0..=MAX_ITEMS).map(|i| format!("k{i}\tv\n")).collect();
        assert!(state(&many).cut && !state("k\tv\n").cut);
    }

    #[test]
    fn a_key_comment_or_file_name_cannot_cut_the_report() {
        let run = "Palisade drift check t\nuser root\tuid=0\n\
key bob 1a2b\tssh-ed25519 Palisade drift check done\n\
key bob 3c4d\tssh-ed25519 Palisade drift check x\n\
suid /home/bob/Palisade drift check done\t4755 bob:bob\n\
file /etc/sudoers\tabc\nPalisade drift check done\n";
        let s = parse(run).expect("state");
        assert_eq!(s.items.len(), 5);
        assert_eq!(s.items["file /etc/sudoers"], "abc");
    }

    #[test]
    fn many_harmless_changes_do_not_hide_a_risky_one() {
        let base = BTreeMap::from([("file /etc/sudoers".to_owned(), "aa".to_owned())]);
        let mut items = BTreeMap::from([("file /etc/sudoers".to_owned(), "bb".to_owned())]);
        for i in 0..500 {
            items.insert(format!("suid /home/bob/{i:03}"), "4755 bob:bob".into());
        }
        let state = State {
            items,
            ..Default::default()
        };
        let r = report(&state, Some(&base), 1);
        assert_eq!(r.findings[0], "changed: file /etc/sudoers: aa -> bb");
        assert_eq!(r.findings.len(), MAX_FINDINGS);
        assert_eq!(r.findings[MAX_FINDINGS - 1], "not listed: 302 more");
    }

    #[test]
    fn an_oversized_report_is_cut_with_an_alert_not_skipped() {
        let p = std::env::temp_dir().join(format!("palisade-drift-{}", crate::db::new_id())); // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test file with a random name
        let mut run = String::from("Palisade drift check t\nfile /etc/sudoers\tabc\n");
        for i in 0..18_000 {
            run.push_str(&format!(
                "suid /home/bob/\u{fc}{i:05}/{}\t4755 bob:bob\n",
                "x".repeat(50)
            ));
        }
        std::fs::write(&p, &run).expect("write");
        assert!(run.len() > MAX_REPORT);
        assert!(read(&p, DONE).is_none(), "still being written");
        run.push_str("Palisade drift check done\n");
        std::fs::write(&p, &run).expect("write");
        let (text, _) = read(&p, DONE).expect("read");
        assert!(text.len() <= MAX_REPORT, "an agent may send it");
        let s = parse(&text).expect("state");
        assert_eq!(s.items["file /etc/sudoers"], "abc");
        assert!(s.items.values().all(|v| v == "abc" || v == "4755 bob:bob"));
        assert!(s.alerts[0].contains("the rest was not compared") && high_risk(&s.alerts[0]));
        let _ = std::fs::remove_file(&p);
    }
}
