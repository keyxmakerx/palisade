//! Automatic blocks on an agent's host.
//!
//! The server's response engine decides; the host decides whether it takes part
//! (`AUTOBLOCK`: off, local or fleet, off by default) and what it never blocks
//! (`AUTOBLOCK_PROTECT` and its own addresses, gateway, DNS and server). Neither
//! can be changed from the server. Each poll answer carries the whole list the
//! host should hold when it changed, so a block missed while offline is caught
//! up and an undone one is lifted. The agent compares that list with what the
//! kernel holds, on every change and every five minutes, and reports the sets
//! as read back, never as intended.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use super::proto::clean;
use crate::banset::{self, Change, Drift, HostSets, Net, Sets};
use crate::db::response::Decision;
use crate::response::Shield;
use crate::webhook::Cidr;

/// Most blocks one host is sent and accepts; the engine's cap is 200 in force.
pub const MAX_BLOCKS: usize = 200;
/// How often the kernel's sets are compared with the list.
const CHECK_EVERY: Duration = Duration::from_secs(300);
/// Sooner after a failure.
const RETRY: Duration = Duration::from_secs(60);
/// Nets this agent put in the sets, so turning AUTOBLOCK off lifts exactly those.
pub const PLACED: &str = "autoblock-placed";

/// Which automatic blocks a host accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Autoblock {
    #[default]
    Off,
    /// Only blocks from trips of decoys planted on this host.
    Local,
    /// Those and the engine's fleet-wide ones.
    Fleet,
}

impl Autoblock {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Local => "local",
            Self::Fleet => "fleet",
        }
    }

    /// What an agent reported; anything unknown is off.
    pub fn from_report(s: Option<&str>) -> Self {
        match s {
            Some("local") => Self::Local,
            Some("fleet") => Self::Fleet,
            _ => Self::Off,
        }
    }
}

/// Parse AUTOBLOCK. An unquoted `off` in YAML arrives as `false`. A typo stops the start.
pub fn parse_mode(s: &str) -> Result<Autoblock, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "off" | "false" | "no" => Ok(Autoblock::Off),
        "local" => Ok(Autoblock::Local),
        "fleet" => Ok(Autoblock::Fleet),
        _ => Err("use off, local or fleet".into()),
    }
}

/// AUTOBLOCK_PROTECT.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protect(pub Vec<Cidr>);

/// A bad entry stops the start instead of protecting nothing.
pub fn parse_protect(s: &str) -> Result<Protect, String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(Cidr::parse)
        .collect::<Result<_, _>>()
        .map(Protect)
}

// ---- wire ----

/// One block a host should hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// An address or an IPv6 /64.
    pub net: String,
    /// Seconds left when the answer was written; a difference, so clocks need not agree.
    pub secs: u32,
    /// From a trip of a decoy on this very host.
    #[serde(default)]
    pub own: bool,
}

/// Everything a host should hold; what is not in it is lifted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockList {
    /// Names this list, so it is sent once.
    pub id: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub net: String,
    pub why: String,
}

/// What a host with AUTOBLOCK says on each poll.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub mode: String,
    /// The list it has.
    #[serde(default)]
    pub list: Option<String>,
    /// What its sets hold, as last read from the kernel.
    #[serde(default)]
    pub held: Vec<String>,
    /// Blocks its own settings refuse, and why.
    #[serde(default)]
    pub refused: Vec<Refusal>,
    /// Why the last check failed, if it did.
    #[serde(default)]
    pub error: Option<String>,
    /// Seconds since the sets were last read.
    #[serde(default)]
    pub checked: Option<u64>,
    /// Times the sets had been changed by something else since the agent started, and the last of them.
    #[serde(default)]
    pub drifts: u64,
    #[serde(default)]
    pub drift: Option<String>,
}

impl Report {
    /// Bounded and cleaned, as the server keeps it.
    pub fn cleaned(self) -> Self {
        Self {
            mode: Autoblock::from_report(Some(&self.mode)).as_str().into(),
            list: self.list.map(|l| clean(&l, 64)),
            held: self
                .held
                .iter()
                .take(MAX_BLOCKS * 4)
                .filter_map(|n| Net::parse(n))
                .map(|n| n.to_string())
                .collect(),
            refused: self
                .refused
                .into_iter()
                .take(MAX_BLOCKS)
                .map(|r| Refusal {
                    net: clean(&r.net, 64),
                    why: clean(&r.why, 200),
                })
                .collect(),
            error: self.error.map(|e| clean(&e, 200)),
            checked: self.checked,
            drifts: self.drifts,
            drift: self.drift.map(|d| clean(&d, 200)),
        }
    }
}

// ---- the server's side ----

/// The blocks one agent should hold now, out of the decisions in force.
pub fn list_for(active: &[Decision], agent: i64, accepts: Autoblock, now: i64) -> BlockList {
    let mut by_net: HashMap<Net, (i64, bool)> = HashMap::new();
    for d in active
        .iter()
        .filter(|d| d.active(now) && d.for_agent(agent, accepts))
    {
        let (Some(net), Some(until)) = (d.net(), d.expires_at) else {
            continue;
        };
        let own = d.agent_id == Some(agent);
        let e = by_net.entry(net).or_insert((until, own));
        *e = (e.0.max(until), e.1 || own);
    }
    let mut list: Vec<(Net, i64, bool)> = by_net.into_iter().map(|(n, (u, o))| (n, u, o)).collect();
    // Past the limit the ones that last longest stay.
    list.sort_by_key(|(n, until, _)| (std::cmp::Reverse(*until), *n));
    list.truncate(MAX_BLOCKS);
    let mut h = Sha256::new();
    for (n, until, own) in &list {
        h.update(format!("{n} {until} {own}\n"));
    }
    BlockList {
        id: h
            .finalize()
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect(),
        blocks: list
            .into_iter()
            .map(|(n, until, own)| Block {
                net: n.to_string(),
                secs: u32::try_from((until - now) / 1000).unwrap_or(0),
                own,
            })
            .collect(),
    }
}

// ---- the agent's side ----

#[derive(Default)]
struct State {
    /// The latest list and when it came; None until the server sent one.
    want: Option<(BlockList, Instant)>,
    /// What this agent put in the sets and saw there.
    placed: HashSet<Net>,
    /// One check has finished, so a difference from `placed` means something else changed the sets.
    settled: bool,
    checked: Option<Instant>,
    report: Report,
}

/// Keeps this host's sets as the server's list and the host's own rules say.
pub struct Keeper {
    mode: Autoblock,
    protect: Vec<Cidr>,
    state: Mutex<State>,
    wake: Notify,
}

impl Keeper {
    pub fn new(mode: Autoblock, protect: Protect) -> Self {
        Self {
            mode,
            protect: protect.0,
            state: Mutex::default(),
            wake: Notify::new(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take a list from a poll answer.
    pub fn take(&self, l: Option<BlockList>) {
        let Some(l) = l.filter(|_| self.mode != Autoblock::Off) else {
            return;
        };
        self.state().want = Some((l, Instant::now()));
        self.wake.notify_one();
    }

    /// For the next poll; None when AUTOBLOCK is off.
    pub fn report(&self) -> Option<Report> {
        if self.mode == Autoblock::Off {
            return None;
        }
        let g = self.state();
        Some(Report {
            mode: self.mode.as_str().into(),
            list: g.want.as_ref().map(|(l, _)| l.id.clone()),
            checked: g.checked.map(|t| t.elapsed().as_secs()),
            ..g.report.clone()
        })
    }

    /// What of the list this host accepts, with the seconds left, and what it refuses.
    /// Without a readable shield nothing new is accepted; blocks already in place stay.
    fn judge(
        &self,
        shield: &Result<Shield, String>,
        list: &BlockList,
        age: u64,
        placed: &HashSet<Net>,
    ) -> (HashMap<Net, u32>, Vec<Refusal>) {
        let age = u32::try_from(age).unwrap_or(u32::MAX);
        let mut want: HashMap<Net, u32> = HashMap::new();
        let mut refused = Vec::new();
        for b in &list.blocks {
            let why = match Net::parse(&b.net) {
                None => Some("not one address or IPv6 /64".to_owned()),
                Some(_) if self.mode == Autoblock::Off => Some("AUTOBLOCK is off".into()),
                Some(_) if self.mode == Autoblock::Local && !b.own => {
                    Some("AUTOBLOCK=local takes only this host's own trips".into())
                }
                Some(_) if want.len() >= MAX_BLOCKS => Some("too many blocks".into()),
                Some(n) => match shield {
                    Ok(s) => s.reason(n),
                    Err(_) if placed.contains(&n) => None,
                    Err(e) => Some(format!("cannot tell what to protect: {e}")),
                },
            };
            match (Net::parse(&b.net), why) {
                (Some(n), None) => {
                    want.insert(n, b.secs.min(banset::MAX_SECS).saturating_sub(age));
                }
                (_, Some(why)) => refused.push(Refusal {
                    net: clean(&b.net, 64),
                    why,
                }),
                (None, None) => {}
            }
        }
        (want, refused)
    }

    /// Compare the sets with the list and put them right. False when it should be tried again soon.
    pub async fn step(&self, shield: Result<Shield, String>, sets: &impl Sets) -> bool {
        let (list, came, placed, settled) = {
            let g = self.state();
            // Until the server has said what it wants, the sets are left as they are.
            let Some((l, at)) = g.want.clone() else {
                return true;
            };
            (l, at, g.placed.clone(), g.settled)
        };
        let (want, refused) = self.judge(&shield, &list, came.elapsed().as_secs(), &placed);
        let r = banset::reconcile(&want, sets).await;
        let mut g = self.state();
        for x in refused.iter().filter(|x| !g.report.refused.contains(x)) {
            // Logged here, on this host, so it reaches the log shipper even if the server is not to be trusted.
            tracing::warn!(event = "autoblock.refused", net = %x.net, reason = %x.why, "automatic block refused by this host");
        }
        g.report.refused = refused;
        let (l, found) = match r {
            Ok(x) => x,
            Err(e) => {
                let m = e.message();
                if g.report.error.as_deref() != Some(m.as_str()) {
                    tracing::warn!(event = "autoblock.failed", error = %m, "could not read or set this host's automatic blocks");
                }
                g.report.error = Some(m);
                return false;
            }
        };
        let now: HashSet<Net> = l.held.iter().map(|h| h.net).collect();
        for n in now.difference(&placed).filter(|n| want.contains_key(n)) {
            tracing::warn!(event = "autoblock.blocked", net = %n, secs = want[n], "address blocked on this host for the server's response engine");
        }
        for n in placed.difference(&now) {
            tracing::info!(event = "autoblock.lifted", net = %n, "automatic block gone from this host: lifted or lapsed");
        }
        if settled {
            // Only what something else did: not a new block, not one just undone.
            let d = Drift {
                missing: found
                    .missing
                    .into_iter()
                    .filter(|n| placed.contains(n))
                    .collect(),
                extra: found
                    .extra
                    .into_iter()
                    .filter(|n| !placed.contains(n))
                    .collect(),
                retimed: Vec::new(),
                rules: found.rules,
            };
            if !d.is_empty() {
                g.report.drifts += 1;
                g.report.drift = Some(d.summary());
                tracing::warn!(event = "autoblock.drift", found = %d.summary(), "something else changed Palisade's ban sets on this host; put right");
            }
        }
        // Under a minute left is too short to set again.
        let unset = want
            .iter()
            .filter(|(n, s)| **s >= banset::MIN_SECS && !now.contains(n))
            .count();
        let stuck = now
            .iter()
            .filter(|n| !want.contains_key(n) && placed.contains(n) && !l.lapsing(**n))
            .count();
        g.report.error = match (unset, stuck) {
            (0, 0) => None,
            (n, 0) => Some(format!("{n} block(s) could not be set")),
            (0, n) => Some(format!("{n} block(s) could not be lifted yet")),
            (a, b) => Some(format!("{a} block(s) could not be set, {b} not lifted yet")),
        };
        let mut held: Vec<Net> = now.iter().copied().collect();
        held.sort();
        g.report.held = held.iter().map(Net::to_string).collect();
        // One not lifted yet stays ours, so the next check tries again.
        g.placed = now
            .into_iter()
            .filter(|n| want.contains_key(n) || placed.contains(n))
            .collect();
        g.settled = true;
        g.checked = Some(Instant::now());
        g.report.error.is_none()
    }

    fn save(&self, file: &std::path::Path) {
        let mut v: Vec<String> = self.state().placed.iter().map(Net::to_string).collect();
        v.sort();
        let _ = super::client::write_atomic(file, (v.join("\n") + "\n").as_bytes(), 0o600);
    }

    /// Keep the sets right until the process ends.
    pub async fn run(self: Arc<Self>, server: Option<(String, u16)>) {
        let dir = crate::firewall::dir();
        let file = dir.join(PLACED);
        if self.mode == Autoblock::Off {
            turned_off(dir.to_path_buf()).await;
            return;
        }
        tracing::info!(
            event = "autoblock.on",
            mode = self.mode.as_str(),
            protect = self.protect.len(),
            "this host applies automatic blocks from the server's response engine"
        );
        let sets = HostSets(dir.to_path_buf());
        let mut known: Vec<IpAddr> = Vec::new();
        let mut wait = CHECK_EVERY;
        loop {
            let _ = tokio::time::timeout(wait, self.wake.notified()).await;
            let shield = host_shield(&self.protect, server.as_ref(), &mut known).await;
            let good = self.step(shield, &sets).await;
            if dir.is_dir() {
                self.save(&file);
            }
            wait = if good { CHECK_EVERY } else { RETRY };
        }
    }
}

/// AUTOBLOCK was on and is off now: lift what the agent had put there. Kept trying,
/// and the record kept, until every one is gone.
async fn turned_off(dir: PathBuf) {
    let file = dir.join(PLACED);
    loop {
        let Ok(raw) = std::fs::read_to_string(&file) else {
            return;
        };
        let nets: Vec<Net> = raw
            .lines()
            .filter_map(|l| Net::parse(l.trim()))
            .take(banset::MAX_CHANGES)
            .collect();
        let lift: Vec<Change> = nets.iter().map(|&net| Change { net, secs: 0 }).collect();
        match banset::run(&dir, &lift).await {
            Ok(l) if !nets.iter().any(|n| l.holds(*n)) => {
                let _ = std::fs::remove_file(&file);
                tracing::info!(
                    event = "autoblock.off",
                    lifted = nets.len(),
                    "AUTOBLOCK is off: lifted this host's automatic blocks"
                );
                return;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(event = "autoblock.failed", error = %e.message(), "AUTOBLOCK is off but its blocks could not be lifted yet; trying again");
            }
        }
        tokio::time::sleep(RETRY).await;
    }
}

/// What this host never blocks. An error when any part can't be read: then nothing new is blocked.
/// Private, CGNAT and ULA addresses are always protected on an agent.
async fn host_shield(
    protect: &[Cidr],
    server: Option<&(String, u16)>,
    known: &mut Vec<IpAddr>,
) -> Result<Shield, String> {
    let mut sh = Shield::default();
    for c in protect {
        sh.ranges
            .push((*c, "AUTOBLOCK_PROTECT on this host".into()));
    }
    sh.addrs = crate::response::host_addrs()?;
    if let Some((host, port)) = server {
        if let Ok(Ok(l)) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host.as_str(), *port)),
        )
        .await
        {
            // Earlier answers stay protected: a name may rotate between addresses.
            for a in l.take(16) {
                if !known.contains(&a.ip()) {
                    known.push(a.ip());
                }
            }
            let over = known.len().saturating_sub(64);
            known.drain(..over);
        }
        if known.is_empty() {
            return Err("the server's address does not resolve".into());
        }
        for a in known.iter() {
            sh.addrs.push((*a, "the Palisade server"));
        }
    }
    Ok(sh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::banset::tests::{Fake, net};
    use crate::banset::{BanError, Listing};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn dec(ip: &str, action: &str, agent: Option<i64>, until: i64) -> Decision {
        let ip: IpAddr = ip.parse().expect("ip");
        Decision {
            id: ip.to_string(),
            at: 0,
            source: "honeytoken".into(),
            source_id: None,
            decoy_id: None,
            label: None,
            ip: ip.to_string(),
            tier: 1,
            planned: action.into(),
            action: action.into(),
            mode: "live".into(),
            outcome: "applied".into(),
            reason: None,
            secs: 3600,
            expires_at: Some(until),
            via: Some("nft".into()),
            decided_by: None,
            undone_at: None,
            undone_by: None,
            scope: Some(Net::scope(ip).to_string()),
            agent_id: agent,
        }
    }

    fn nets(l: &BlockList) -> Vec<&str> {
        l.blocks.iter().map(|b| b.net.as_str()).collect()
    }

    #[test]
    fn settings_parse_and_typos_stop_the_start() {
        assert_eq!(parse_mode("off"), Ok(Autoblock::Off));
        assert_eq!(parse_mode("false"), Ok(Autoblock::Off));
        assert_eq!(parse_mode(" Fleet "), Ok(Autoblock::Fleet));
        assert!(parse_mode("on").is_err() && parse_mode("flet").is_err());
        assert_eq!(
            parse_protect("203.0.113.0/24, 2001:db8::1")
                .expect("p")
                .0
                .len(),
            2
        );
        assert_eq!(parse_protect(""), Ok(Protect::default()));
        assert!(parse_protect("203.0.113.0/24,office").is_err());
    }

    #[test]
    fn each_host_gets_only_what_it_accepts() {
        let now = 1_800_000_000_000;
        let until = now + 3_600_000;
        let mut undone = dec("203.0.113.4", "fleet", None, until);
        undone.undone_at = Some(now);
        let mut simulated = dec("203.0.113.5", "fleet", None, until);
        simulated.mode = "simulate".into();
        simulated.outcome = "simulated".into();
        let mut manual = dec("203.0.113.6", "local", Some(1), until);
        manual.mode = "manual".into();
        let all = [
            dec("203.0.113.1", "fleet", None, until),
            dec("2001:db8::9", "local", Some(1), until - 1000),
            dec("203.0.113.2", "local", None, until),
            dec("203.0.113.3", "fleet", Some(1), now - 1),
            undone,
            simulated,
            manual,
        ];
        assert_eq!(
            nets(&list_for(&all, 1, Autoblock::Fleet, now)),
            ["203.0.113.1", "2001:db8::/64"]
        );
        assert_eq!(
            nets(&list_for(&all, 1, Autoblock::Local, now)),
            ["2001:db8::/64"]
        );
        assert_eq!(
            nets(&list_for(&all, 2, Autoblock::Fleet, now)),
            ["203.0.113.1"]
        );
        assert!(list_for(&all, 2, Autoblock::Local, now).blocks.is_empty());
        assert!(list_for(&all, 1, Autoblock::Off, now).blocks.is_empty());
        // The id follows the blocks, not the clock.
        let a = list_for(&all, 1, Autoblock::Fleet, now);
        let b = list_for(&all, 1, Autoblock::Fleet, now + 5000);
        assert_eq!(a.id, b.id);
        assert_eq!((a.blocks[0].secs, b.blocks[0].secs), (3600, 3595));
        assert!(!a.blocks[0].own && a.blocks[1].own);
        assert_ne!(a.id, list_for(&all[..1], 1, Autoblock::Fleet, now).id);
    }

    fn list(id: &str, blocks: &[(&str, bool)]) -> Option<BlockList> {
        Some(BlockList {
            id: id.into(),
            blocks: blocks
                .iter()
                .map(|(n, own)| Block {
                    net: (*n).into(),
                    secs: 3600,
                    own: *own,
                })
                .collect(),
        })
    }

    fn shield() -> Result<Shield, String> {
        Ok(Shield {
            private_ok: false,
            addrs: vec![("198.51.100.7".parse().expect("ip"), "the Palisade server")],
            ranges: vec![(Cidr::parse("192.0.2.0/24").expect("c"), "mine".into())],
        })
    }

    #[tokio::test]
    async fn the_host_has_the_last_word() {
        let host = Fake::default();
        let k = Keeper::new(Autoblock::Fleet, Protect::default());
        // Nothing is touched before the server has sent a list.
        assert!(k.step(shield(), &host).await);
        assert_eq!(k.report().expect("r").list, None);
        k.take(list(
            "a",
            &[
                ("203.0.113.1", false),
                ("2001:db8:1:2::/64", true),
                ("198.51.100.7", false),
                ("192.0.2.5", true),
                ("10.0.0.1", true),
                ("203.0.113.0/24", true),
                ("0.0.0.0", true),
            ],
        ));
        assert!(k.step(shield(), &host).await);
        let r = k.report().expect("r");
        assert_eq!(r.held, ["203.0.113.1", "2001:db8:1:2::/64"]);
        assert_eq!(r.refused.len(), 5, "{:?}", r.refused);
        assert_eq!((r.list.as_deref(), r.drifts), (Some("a"), 0));
        // An undone block is lifted, and that is no drift.
        k.take(list("b", &[("203.0.113.1", false)]));
        assert!(k.step(shield(), &host).await);
        let r = k.report().expect("r");
        assert_eq!((r.held.len(), r.drifts), (1, 0));

        let k = Keeper::new(Autoblock::Local, Protect::default());
        k.take(list("a", &[("203.0.113.8", false), ("203.0.113.9", true)]));
        k.step(shield(), &host).await;
        assert_eq!(k.report().expect("r").held, ["203.0.113.9"]);
        assert!(
            Keeper::new(Autoblock::Off, Protect::default())
                .report()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_guard_that_cannot_be_read_blocks_nothing_new() {
        let host = Fake::default();
        let k = Keeper::new(Autoblock::Fleet, Protect::default());
        k.take(list("a", &[("203.0.113.1", false)]));
        k.step(shield(), &host).await;
        k.take(list("b", &[("203.0.113.1", false), ("203.0.113.2", false)]));
        k.step(Err("no /proc".into()), &host).await;
        let r = k.report().expect("r");
        assert_eq!(r.held, ["203.0.113.1"], "the one in place stays");
        assert!(r.refused[0].why.contains("no /proc"));
        k.step(shield(), &host).await;
        assert_eq!(k.report().expect("r").held.len(), 2);
    }

    #[tokio::test]
    async fn drift_is_put_right_and_counted() {
        let host = Fake::default();
        let k = Keeper::new(Autoblock::Fleet, Protect::default());
        k.take(list("a", &[("203.0.113.1", false), ("203.0.113.2", false)]));
        k.step(shield(), &host).await;
        {
            let mut g = host.0.lock().expect("lock");
            g.held.retain(|h| h.net != net("203.0.113.1"));
            g.held.push(crate::banset::Held {
                net: net("203.0.113.99"),
                left: Some(9999),
            });
        }
        assert!(k.step(shield(), &host).await);
        let r = k.report().expect("r");
        assert_eq!(r.held, ["203.0.113.1", "203.0.113.2"]);
        assert_eq!(
            (r.drifts, r.drift.as_deref()),
            (1, Some("1 missing, 1 unknown"))
        );
        k.step(shield(), &host).await;
        assert_eq!(k.report().expect("r").drifts, 1);
    }

    #[tokio::test]
    async fn a_failed_lift_is_reported_and_tried_again() {
        /// Lifting does nothing while the flag is set.
        struct Sticky(Fake, AtomicBool);
        impl Sets for Sticky {
            async fn change(&self, c: &[Change]) -> Result<Listing, BanError> {
                let on = self.1.load(Ordering::Relaxed);
                let c: Vec<Change> = c.iter().copied().filter(|c| c.secs > 0 || !on).collect();
                self.0.change(&c).await
            }
        }
        struct Old;
        impl Sets for Old {
            async fn change(&self, _: &[Change]) -> Result<Listing, BanError> {
                Err(BanError::OldUnit)
            }
        }
        let host = Sticky(Fake::default(), AtomicBool::new(true));
        let k = Keeper::new(Autoblock::Fleet, Protect::default());
        k.take(list("a", &[("203.0.113.1", false)]));
        assert!(k.step(shield(), &host).await);
        k.take(list("b", &[]));
        assert!(!k.step(shield(), &host).await);
        let r = k.report().expect("r");
        assert_eq!(r.held, ["203.0.113.1"], "still said to be held");
        assert!(r.error.expect("error").contains("not be lifted"));
        host.1.store(false, Ordering::Relaxed);
        assert!(k.step(shield(), &host).await);
        let r = k.report().expect("r");
        assert!(r.held.is_empty() && r.error.is_none());

        // A unit that fails keeps the last reading and says so.
        assert!(!k.step(shield(), &Old).await);
        assert!(
            k.report()
                .expect("r")
                .error
                .expect("e")
                .contains("host-setup")
        );
    }

    #[test]
    fn reports_from_agents_are_bounded() {
        let r = Report {
            mode: "everything".into(),
            held: vec!["<b>".into(), "203.0.113.1".into()],
            refused: vec![
                Refusal {
                    net: "x".repeat(500),
                    why: "y\n".repeat(500),
                };
                1000
            ],
            ..Report::default()
        }
        .cleaned();
        assert_eq!(r.mode, "off");
        assert_eq!(r.held, ["203.0.113.1"]);
        assert_eq!(r.refused.len(), MAX_BLOCKS);
        assert_eq!((r.refused[0].net.len(), r.refused[0].why.len()), (64, 200));
    }
}
