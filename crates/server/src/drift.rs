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
}

fn clean(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

/// Lines: `key<TAB>value` (an item), `?key<TAB>value` (a risky item), `! text` (an alert).
pub fn parse(raw: &str) -> Option<State> {
    let at = raw
        .match_indices(START)
        .map(|(i, _)| i)
        .filter(|&i| !raw[i + START.len()..].starts_with("done"))
        .last()?;
    let run = &raw[at..];
    let end = run.find(DONE)?;
    let mut st = State::default();
    for line in run[..end].lines().skip(1) {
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
        if k.is_empty() || st.items.len() >= MAX_ITEMS {
            continue;
        }
        if risky {
            st.risky.insert(k.clone());
        }
        st.items.insert(k, clean(v, 512));
    }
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
    for k in base.keys().filter(|k| !now.contains_key(*k)) {
        removed.push(format!("removed: {k}"));
    }
    added.into_iter().chain(changed).chain(removed).collect()
}

/// Whether a finding alerts (the rest is listed on Host Checks and stored): a new
/// uid 0 account, SSH key, sudo rule, privileged container or public listener, and
/// the rootkit signs the check always names. Compose drift is listed only.
pub fn high_risk(f: &str) -> bool {
    let Some((what, rest)) = f.split_once(": ") else {
        return false;
    };
    match what {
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
        "removed" | "present at the first check" => false,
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
            let d = diff(b, &state.items);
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
    findings.truncate(MAX_FINDINGS);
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
    let Some(state) = parse(raw) else {
        return;
    };
    let key = agent.unwrap_or(0);
    let now = crate::db::now_ms();
    let pin = st.db.integrity_pin(key, TOOL).await.ok().flatten();
    let base: Option<BTreeMap<String, String>> = match st.db.drift_baseline(key).await {
        Ok(b) => b.and_then(|j| serde_json::from_str(&j).ok()),
        Err(e) => {
            tracing::warn!(error = %e, "could not read the drift baseline");
            return;
        }
    };
    let accepting = pin.as_ref().is_some_and(|p| p.accept_until > now);
    let first = pin.is_none() || base.is_none();
    let r = if accepting {
        report(&state, Some(&state.items), ran_at)
    } else {
        report(&state, if first { None } else { base.as_ref() }, ran_at)
    };
    // The same findings as the last run were alerted then; store quietly.
    let last = st
        .db
        .latest_integrity()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|x| x.agent_id == agent && x.report.tool == TOOL);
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

/// Read a finished report (one that holds `done`), capped, with its mtime (unix ms).
pub fn read(path: &Path, done: &str) -> Option<(String, i64)> {
    use std::io::Read;
    let meta = std::fs::metadata(path).ok()?;
    let at = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())?;
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_REPORT as u64).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    text.contains(done).then_some((text, at))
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
                "container web no longer matches its compose file (a.yml): recreate it or check what changed",
                false,
            ),
        ] {
            assert_eq!(high_risk(f), want, "{f}");
        }
    }
}
