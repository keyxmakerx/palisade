//! The response engine: one decision pipeline for every decoy trip.
//!
//! A trip (a honeytoken used, a decoy touched) becomes a decision that passes
//! the same guards whatever the action: grade the evidence into a tier, look
//! up the operator's policy for that tier, drop to the Ban button if the
//! address is protected or a rate cap is hit, then record it. In simulate mode
//! (the default, for at least [`SIMULATE_DAYS`] days) that is all it does; in
//! live mode it also blocks, with a kernel timeout so a block lapses even if
//! Palisade dies. A block covers one IPv4 address or one IPv6 /64:
//!
//! - `local`: Palisade's own `inet palisade_ban` set on this server, and on the
//!   agent host whose decoy tripped if that host sets AUTOBLOCK.
//! - `fleet`: also every agent host with AUTOBLOCK=fleet, and a CrowdSec
//!   decision when Palisade may write there (CROWDSEC_READ_ONLY off and the
//!   Advanced switch). With neither it falls back to `local`.
//!
//! Every five minutes the sets are compared with the decisions in force and put
//! right; agents do the same on their own hosts (agent/autoblock.rs).
//!
//! Only tier 1 (a planted credential used over a completed connection) may go
//! fleet-wide. Tier 2 may block this server at most. Tier 3 is never acted on.
//! See docs/RESPONSE-ENGINE.md.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::agent::autoblock::{Autoblock, Report};
use crate::app::AppState;
use crate::banset::{self, Drift, Net};
use crate::db::audit::AuditEntry;
use crate::db::now_ms;
use crate::db::response::{Decision, NewDecision};
use crate::webhook::{Cidr, Event};

/// Days of simulate before live mode can be turned on.
pub const SIMULATE_DAYS: i64 = 14;
const DAY_MS: i64 = 86_400_000;
/// First block, repeat, and third or later within [`LADDER_WINDOW_MS`].
pub const LADDER: [i64; 3] = [4 * 3600, 24 * 3600, 7 * 86_400];
pub const LADDER_WINDOW_MS: i64 = 30 * DAY_MS;
/// New automatic blocks per minute, across the fleet.
pub const PER_MINUTE: usize = 10;
/// Automatic blocks in force at once.
pub const MAX_ACTIVE: usize = 200;
/// Automatic blocks per hour caused by any one decoy service.
pub const PER_DECOY_HOUR: usize = 20;
/// How long the breaker keeps the engine at the button after a cap is hit.
pub const BREAKER_MS: i64 = 3_600_000;
/// The same address is decided again only after this, unless the tier rises.
const REPEAT: Duration = Duration::from_secs(600);
/// A local block with less time left than this is not sent out to the fleet.
const WIDEN_MIN_MS: i64 = 300_000;
/// A ban taken with the button lasts this long, as on the Decoys page.
pub const BUTTON_SECS: i64 = 4 * 3600;
/// How often this server's ban sets are compared with the records.
const CHECK_EVERY: Duration = Duration::from_secs(300);
/// Trips waiting for the worker; more are dropped (a flood is capped anyway).
const QUEUE: usize = 512;
/// Undoing the last hour stops starting new lifts after this long.
const PANIC_MAX: Duration = Duration::from_secs(600);
/// Marker in CrowdSec scenarios, so undo removes only Palisade's own decisions.
pub const CROWDSEC_BY: &str = "response engine";

/// Step-up actions: each needs a fresh passkey.
pub const LIVE: &str = "response.live";
pub const RESET_BREAKER: &str = "response.breaker";
pub const BAN: &str = "response.ban";
pub const STEPUPS: [&str; 3] = [LIVE, RESET_BREAKER, BAN];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    Simulate,
    Live,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Simulate => "simulate",
            Mode::Live => "live",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Act {
    /// Record and notify only.
    Alert,
    /// Offer the passkey Ban button.
    Button,
    /// Block on this server.
    Local,
    /// Block on this server and through CrowdSec.
    Fleet,
}

impl Act {
    pub fn as_str(self) -> &'static str {
        match self {
            Act::Alert => "alert",
            Act::Button => "button",
            Act::Local => "local",
            Act::Fleet => "fleet",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "alert" => Act::Alert,
            "button" => Act::Button,
            "local" => Act::Local,
            "fleet" => Act::Fleet,
            _ => return None,
        })
    }

    fn blocks(self) -> bool {
        matches!(self, Act::Local | Act::Fleet)
    }
}

/// What the operator chose. Stored as JSON in `response_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub mode: Mode,
    /// When the current simulate run started (unix ms).
    pub simulate_since: i64,
    /// A full simulate period has been done once; going live again needs only the passkey.
    #[serde(default)]
    pub simulate_done: bool,
    pub tier1: Act,
    pub tier2: Act,
    /// Let private, CGNAT and ULA sources be blocked automatically.
    #[serde(default)]
    pub private_ok: bool,
    /// Longest automatic block, in seconds: one day or seven.
    pub ceiling: i64,
}

impl Config {
    pub fn fresh(now: i64) -> Self {
        Self {
            mode: Mode::Simulate,
            simulate_since: now,
            simulate_done: false,
            tier1: Act::Local,
            tier2: Act::Alert,
            private_ok: false,
            ceiling: LADDER[2],
        }
    }

    /// Bring a stored value back inside the rules, whatever was written.
    fn sane(mut self) -> Self {
        if self.tier2 == Act::Fleet {
            self.tier2 = Act::Local;
        }
        if self.ceiling != LADDER[1] {
            self.ceiling = LADDER[2];
        }
        self
    }

    /// Whole days simulated so far in this run.
    pub fn simulated_days(&self, now: i64) -> i64 {
        if self.mode == Mode::Simulate {
            ((now - self.simulate_since) / DAY_MS).max(0)
        } else {
            0
        }
    }

    /// Whether live mode may be turned on now, and why not.
    pub fn can_go_live(&self, now: i64) -> Result<(), String> {
        match self.mode {
            Mode::Live => Err("The engine is already live.".into()),
            _ if self.simulate_done => Ok(()),
            Mode::Off => Err(format!(
                "Run simulate for {SIMULATE_DAYS} days first, then check what it would have blocked."
            )),
            Mode::Simulate => {
                let d = self.simulated_days(now);
                if d >= SIMULATE_DAYS {
                    Ok(())
                } else {
                    Err(format!(
                        "Simulate has run {d} of {SIMULATE_DAYS} days. Check the would-be blocks below until then."
                    ))
                }
            }
        }
    }

    /// The policy's action for a tier; tier 3 is never more than an alert.
    pub fn planned(&self, tier: u8) -> Act {
        match tier {
            1 => self.tier1,
            2 => match self.tier2 {
                Act::Fleet => Act::Local,
                a => a,
            },
            _ => Act::Alert,
        }
    }
}

/// The stored policy; off when it can't be read, so nothing is shown as blocking.
pub async fn config(st: &AppState) -> Config {
    try_config(st).await.unwrap_or_else(|_| Config {
        mode: Mode::Off,
        ..Config::fresh(now_ms())
    })
}

/// As [`config`], telling a database that did not answer apart, so a change is never
/// saved over a policy that could not be read.
pub async fn try_config(st: &AppState) -> Result<Config, String> {
    let now = now_ms();
    Ok(match st.db.response_state("config").await {
        Ok(Some(raw)) => match serde_json::from_str::<Config>(&raw) {
            Ok(c) => c.sane(),
            Err(e) => {
                // Never widen on a bad row: fall back to simulate.
                tracing::error!(event = "response.config_invalid", error = %e, "response engine state unreadable; simulating");
                Config::fresh(now)
            }
        },
        Ok(None) => {
            let c = Config::fresh(now);
            let _ = save(st, &c, None).await;
            c
        }
        Err(_) => return Err("Service unavailable.".into()),
    })
}

pub async fn save(st: &AppState, c: &Config, by: Option<&str>) -> Result<(), String> {
    let raw = serde_json::to_string(c).map_err(|e| e.to_string())?;
    st.db
        .set_response_state("config", &raw, by)
        .await
        .map_err(|_| "Service unavailable.".to_owned())
}

/// Until when the breaker holds the engine at the button (0 when it doesn't).
pub async fn breaker_until(st: &AppState) -> Result<i64, String> {
    match st.db.response_state("breaker").await {
        Ok(None) => Ok(0),
        Ok(Some(v)) => v
            .parse()
            .map_err(|_| "The stored breaker state is damaged.".into()),
        Err(_) => Err("Service unavailable.".into()),
    }
}

pub async fn set_breaker(st: &AppState, until: i64, by: Option<&str>) -> Result<(), String> {
    st.db
        .set_response_state("breaker", &until.to_string(), by)
        .await
        .map_err(|_| "Service unavailable.".to_owned())
}

// ---- trips ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Honeytoken,
    Decoy,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Honeytoken => "honeytoken",
            Source::Decoy => "decoy",
        }
    }
}

/// One trip, as the engine sees it.
#[derive(Debug, Clone)]
pub struct Trip {
    pub source: Source,
    pub source_id: String,
    /// The decoy service behind it, for the per-decoy cap.
    pub decoy_id: Option<String>,
    /// The host the decoy was planted on; None is this server.
    pub agent_id: Option<i64>,
    pub label: String,
    pub ip: IpAddr,
    pub tier: u8,
}

/// Tier of a honeytoken use: a planted credential is 1, a planted link is 2
/// (link scanners and previews follow links, never sign in).
pub fn honeytoken_tier(kind: &str) -> u8 {
    if kind == crate::web::decoys::URL {
        2
    } else {
        1
    }
}

/// Tier of a decoy event that did not name a planted credential: a bait fetch,
/// a deep maze crawl or a wrong password is 2; anything weaker is 3.
pub fn decoy_tier(strength: &str, face: &str) -> u8 {
    if strength == "medium" && face != "scan" {
        2
    } else {
        3
    }
}

/// Queue of trips and the worker's memory of recent addresses.
pub struct Engine {
    tx: mpsc::Sender<Trip>,
    rx: Mutex<Option<mpsc::Receiver<Trip>>>,
    recent: Mutex<HashMap<Net, (Instant, u8)>>,
    /// Held while a block is made or lifted and recorded, so the drift check never sees half of one.
    pub ops: tokio::sync::Mutex<()>,
    /// What each agent with AUTOBLOCK last said, and when.
    hosts: Mutex<HashMap<i64, (Report, i64)>>,
    /// The last check of this server's own sets.
    here: Mutex<Option<HereCheck>>,
    /// Drift entries in the audit log per agent, so a broken or hostile one can't flood it.
    drift_notes: crate::auth::ratelimit::RateLimit,
}

/// One comparison of this server's ban sets with the decisions in force.
#[derive(Debug, Clone, Default)]
pub struct HereCheck {
    pub at: i64,
    pub held: usize,
    pub error: Option<String>,
}

impl Default for Engine {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            recent: Mutex::default(),
            ops: tokio::sync::Mutex::default(),
            hosts: Mutex::default(),
            here: Mutex::default(),
            drift_notes: crate::auth::ratelimit::RateLimit::new(4, Duration::from_secs(3600)),
        }
    }
}

impl Engine {
    /// Hand a trip to the worker; never waits.
    pub fn submit(&self, t: Trip) {
        if t.tier >= 3 {
            return;
        }
        let _ = self.tx.try_send(t);
    }

    /// Whether this address should be decided again now.
    fn fresh(&self, net: Net, tier: u8) -> bool {
        let mut g = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() > 10_000 {
            g.retain(|_, (t, _)| t.elapsed() < REPEAT);
        }
        if let Some((t, was)) = g.get(&net)
            && t.elapsed() < REPEAT
            && *was <= tier
        {
            return false;
        }
        g.insert(net, (Instant::now(), tier));
        true
    }

    /// What an agent with AUTOBLOCK last reported, and when.
    pub fn host_report(&self, agent: i64) -> Option<(Report, i64)> {
        self.hosts.lock().ok()?.get(&agent).cloned()
    }

    pub fn here(&self) -> Option<HereCheck> {
        self.here.lock().ok()?.clone()
    }
}

/// Start the worker. Decisions run one at a time, so the caps can't race.
pub fn spawn(st: Arc<AppState>) {
    let Some(mut rx) = st.response.rx.lock().ok().and_then(|mut g| g.take()) else {
        return;
    };
    let watch = st.clone();
    tokio::spawn(async move {
        while let Some(t) = rx.recv().await {
            process(&st, t).await;
        }
    });
    tokio::spawn(async move {
        // Soon after a start: a reboot empties the sets.
        tokio::time::sleep(Duration::from_secs(20)).await;
        let sets = banset::HostSets(crate::firewall::dir().to_path_buf());
        let mut tick = tokio::time::interval(CHECK_EVERY);
        loop {
            tick.tick().await;
            if crate::firewall::dir().is_dir() {
                check_here(&watch, &sets).await;
            }
        }
    });
}

// ---- drift ----

const SHARED_SETS: &str = "an agent with AUTOBLOCK manages this host's ban sets too, and each lifts the other's blocks: set AUTOBLOCK=off on that agent and restart it";

/// What this server's sets should hold: decisions in force that were applied here.
/// The same address blocked twice keeps the longer time.
fn wanted_here(active: &[Decision], now: i64) -> HashMap<Net, u32> {
    let mut out: HashMap<Net, u32> = HashMap::new();
    for d in active.iter().filter(|d| {
        d.outcome == "applied"
            && d.active(now)
            && d.via.as_deref().is_some_and(|v| v.contains("nft"))
    }) {
        if let (Some(net), Some(until)) = (d.net(), d.expires_at) {
            let left = u32::try_from((until - now) / 1000).unwrap_or(0);
            let e = out.entry(net).or_insert(left);
            *e = (*e).max(left);
        }
    }
    out
}

/// Compare this server's sets with the decisions in force and put them right.
/// If the decisions can't be read nothing is touched.
pub async fn check_here(st: &AppState, sets: &impl banset::Sets) -> Option<Drift> {
    let _op = st.response.ops.lock().await;
    let now = now_ms();
    let want = wanted_here(&st.db.active_decisions(now).await.ok()?, now);
    let r = banset::reconcile(&want, sets).await;
    let shared = sets.shared().then(|| SHARED_SETS.to_owned());
    let (check, drift) = match r {
        Ok((l, drift)) => {
            let unset = drift.missing.iter().filter(|n| !l.holds(**n)).count();
            let stuck = drift.extra.iter().filter(|n| l.holds(**n)).count();
            let error = (unset + stuck > 0).then(|| {
                format!("{unset} block(s) could not be set and {stuck} not lifted; trying again")
            });
            let error = shared.or(error);
            let held = l.held.len();
            (
                HereCheck {
                    at: now,
                    held,
                    error,
                },
                Some(drift),
            )
        }
        Err(e) => (
            HereCheck {
                at: now,
                held: 0,
                error: Some(e.message()),
            },
            None,
        ),
    };
    if let Ok(mut g) = st.response.here.lock() {
        let was = g.as_ref().and_then(|h| h.error.clone());
        if check.error != was
            && let Some(e) = &check.error
        {
            tracing::warn!(event = "response.check_failed", error = %e, "could not compare this server's ban sets with the records");
        }
        *g = Some(check);
    }
    if let Some(d) = drift.as_ref().filter(|d| !d.is_empty()) {
        note_drift(st, "this server", &d.summary()).await;
    }
    drift
}

/// Something other than Palisade (or a reboot) changed a host's ban sets.
async fn note_drift(st: &AppState, host: &str, what: &str) {
    tracing::warn!(event = "response.drift", host = %host, found = %what, "ban sets differed from the records; put right");
    st.db
        .audit(AuditEntry {
            username: Some("response engine".into()),
            action: "RESPONSE_DRIFT",
            outcome: "OK",
            details: Some(format!("{host}: {what}; put right")),
            transport: Some("ENGINE"),
            ..Default::default()
        })
        .await;
}

/// Keep what an agent said about AUTOBLOCK on a poll. Returns what its host accepts.
pub async fn note_agent(
    st: &AppState,
    a: &crate::db::agents::Agent,
    r: Option<Report>,
) -> Autoblock {
    let r = r.map(Report::cleaned);
    let accepts = Autoblock::from_report(r.as_ref().map(|r| r.mode.as_str()));
    if accepts != a.autoblock {
        // Not stored: say off, so no block counts on a host the page does not show.
        if st.db.set_agent_autoblock(a.id, accepts).await.is_err() {
            return Autoblock::Off;
        }
        tracing::info!(event = "agent.autoblock", agent = %a.name, mode = accepts.as_str(), "agent changed which automatic blocks it accepts (its AUTOBLOCK)");
    }
    let mut drift = None;
    if let Ok(mut g) = st.response.hosts.lock() {
        match r.filter(|_| accepts != Autoblock::Off) {
            Some(r) => {
                let before = g.get(&a.id).map_or(0, |(o, _)| o.drifts);
                // The count starts again when the agent does.
                if r.drifts != before && r.drifts > 0 {
                    drift = r.drift.clone();
                }
                g.insert(a.id, (r, now_ms()));
            }
            None => {
                g.remove(&a.id);
            }
        }
    }
    if let Some(d) = drift
        && st.response.drift_notes.allow(&a.id.to_string())
    {
        note_drift(st, &a.name, &d).await;
    }
    accepts
}

// ---- guards ----

/// Why an address is never blocked automatically whatever the lists say, if it is.
pub fn builtin_reason(ip: IpAddr, private_ok: bool) -> Option<&'static str> {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(a) => {
            if a.is_loopback() || a.is_unspecified() || a.is_broadcast() {
                return Some("loopback or unspecified");
            }
            if a.is_link_local() {
                return Some("link-local");
            }
            if a.is_multicast() || a.octets()[0] >= 240 {
                return Some("multicast or reserved");
            }
            if !private_ok && (a.is_private() || in_v4(a, [100, 64, 0, 0], 10)) {
                return Some("a private or CGNAT address");
            }
        }
        IpAddr::V6(a) => {
            if a.is_loopback() || a.is_unspecified() {
                return Some("loopback or unspecified");
            }
            if a.is_unicast_link_local() {
                return Some("link-local");
            }
            if a.is_multicast() {
                return Some("multicast or reserved");
            }
            let g = a.segments();
            // Where one /64 stands for far more than one host: ::/64, and NAT64, which carries all of IPv4.
            if g[..4] == [0; 4] || g[..2] == [0x64, 0xff9b] {
                return Some("reserved or a NAT64 address");
            }
            if !private_ok && a.is_unique_local() {
                return Some("a private (ULA) address");
            }
        }
    }
    None
}

fn in_v4(a: Ipv4Addr, net: [u8; 4], bits: u32) -> bool {
    let mask = u32::MAX << (32 - bits);
    u32::from(a) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

/// The same rules for a whole range an admin types: (range, what it is, whether the
/// private-ranges setting lifts it).
const RANGE_RULES: [(&str, &str, bool); 17] = [
    ("0.0.0.0/8", "unspecified addresses", false),
    ("127.0.0.0/8", "loopback", false),
    ("169.254.0.0/16", "link-local addresses", false),
    ("224.0.0.0/3", "multicast and reserved addresses", false),
    ("10.0.0.0/8", PRIVATE, true),
    ("172.16.0.0/12", PRIVATE, true),
    ("192.168.0.0/16", PRIVATE, true),
    (
        "100.64.0.0/10",
        "CGNAT addresses, which VPN meshes use",
        true,
    ),
    ("::/64", "loopback and reserved addresses", false),
    ("64:ff9b::/32", "NAT64 addresses", false),
    ("fe80::/10", "link-local addresses", false),
    ("ff00::/8", "multicast addresses", false),
    ("fc00::/7", "private (ULA) addresses", true),
    // The same IPv4 ranges once more, as 6to4 writes them.
    ("2002:a00::/24", PRIVATE, true),
    ("2002:ac10::/28", PRIVATE, true),
    ("2002:c0a8::/32", PRIVATE, true),
    ("2002:7f00::/24", "loopback", false),
];
const PRIVATE: &str = "private addresses, where home networks and routers are";

/// Everything the engine must not block, gathered once per decision.
#[derive(Debug, Default, Clone)]
pub struct Shield {
    pub private_ok: bool,
    /// (address, why) for single addresses: this server, agents, decoys, gateway, DNS, admins.
    pub addrs: Vec<(IpAddr, &'static str)>,
    /// (range, why): trusted proxies and the operator's own entries.
    pub ranges: Vec<(Cidr, String)>,
}

impl Shield {
    /// Why `net` may not be blocked. A /64 is protected if anything in it is.
    pub fn reason(&self, net: Net) -> Option<String> {
        if let Some(r) = builtin_reason(net.base(), self.private_ok) {
            return Some(format!("{net} is {r}."));
        }
        let verb = match net {
            Net::Ip(_) => "is",
            Net::V6Net(_) => "holds",
        };
        if let Some((_, why)) = self.addrs.iter().find(|(a, _)| net.contains(*a)) {
            return Some(format!("{net} {verb} {why}."));
        }
        let me = Cidr::parse(&net.to_string()).ok()?;
        if let Some((_, why)) = self.ranges.iter().find(|(c, _)| c.overlaps(&me)) {
            return Some(match net {
                Net::Ip(_) => format!("{net} is in {why}."),
                Net::V6Net(_) => format!("{net} overlaps {why}."),
            });
        }
        None
    }

    /// Why an admin may not ban `value`, an address or a range, naming the rule.
    pub fn manual_reason(&self, value: &str) -> Option<String> {
        let Ok(me) = Cidr::parse(value) else {
            return Some(format!("{value:?} is not an address or range."));
        };
        for (range, what, lifted) in RANGE_RULES {
            if lifted && self.private_ok {
                continue;
            }
            if Cidr::parse(range).is_ok_and(|r| r.overlaps(&me)) {
                let how = if lifted {
                    " Traps > Response has a setting that allows them."
                } else {
                    ""
                };
                return Some(format!("{value} is in or overlaps {range}: {what}.{how}"));
            }
        }
        if !value.contains('/') {
            return Net::parse(value).and_then(|n| self.reason(n));
        }
        if let Some((a, why)) = self.addrs.iter().find(|(a, _)| me.contains(*a)) {
            return Some(format!("{value} holds {a}, {why}."));
        }
        self.ranges
            .iter()
            .find(|(c, _)| c.overlaps(&me))
            .map(|(_, why)| format!("{value} overlaps {why}."))
    }
}

/// Local addresses from /proc/net/fib_trie ("/32 host LOCAL" under each address).
pub fn parse_fib_trie(raw: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut last: Option<IpAddr> = None;
    for line in raw.lines() {
        let t = line.trim();
        if let Some(a) = t.strip_prefix("|-- ") {
            last = a.trim().parse().ok();
        } else if t.contains("/32 host LOCAL")
            && let Some(a) = last
            && !out.contains(&a)
        {
            out.push(a);
        }
    }
    out
}

fn hex_v6(h: &str) -> Option<Ipv6Addr> {
    (h.len() == 32)
        .then(|| u128::from_str_radix(h, 16).ok())
        .flatten()
        .map(Ipv6Addr::from)
}

/// Addresses from /proc/net/if_inet6.
pub fn parse_if_inet6(raw: &str) -> Vec<IpAddr> {
    raw.lines()
        .filter_map(|l| l.split_whitespace().next().and_then(hex_v6))
        .map(IpAddr::V6)
        .collect()
}

/// Default gateways from /proc/net/route (little-endian hex) and /proc/net/ipv6_route.
pub fn parse_gateways(route: &str, route6: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for l in route.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 2
            && f[1] == "00000000"
            && let Ok(g) = u32::from_str_radix(f[2], 16)
            && g != 0
        {
            out.push(IpAddr::V4(Ipv4Addr::from(g.swap_bytes())));
        }
    }
    for l in route6.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 4
            && f[1] == "00"
            && f[0].chars().all(|c| c == '0')
            && let Some(g) = hex_v6(f[4])
            && !g.is_unspecified()
        {
            out.push(IpAddr::V6(g));
        }
    }
    out
}

/// Name servers from resolv.conf.
pub fn parse_resolv(raw: &str) -> Vec<IpAddr> {
    raw.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|r| r.split_whitespace().next()?.split('%').next()?.parse().ok())
        .collect()
}

fn read(path: &str) -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.take(1 << 20).read_to_string(&mut s);
    }
    s
}

/// Default gateways as this process sees them: Docker's bridge address in a container.
pub fn own_gateways() -> Vec<IpAddr> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    parse_gateways(&read("/proc/net/route"), &read("/proc/net/ipv6_route"))
}

/// This host's own addresses, gateways and DNS resolvers. An error when one of
/// them can't be read, so the caller blocks nothing new rather than guess.
pub fn host_addrs() -> Result<Vec<(IpAddr, &'static str)>, String> {
    let get = |path: &str, needed: bool| match std::fs::read_to_string(path) {
        Ok(s) => Ok(s),
        // No IPv6 on this host, or no resolver set up.
        Err(e) if !needed && e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read {path}: {e}")),
    };
    let own = parse_fib_trie(&get("/proc/net/fib_trie", true)?)
        .into_iter()
        .chain(parse_if_inet6(&get("/proc/net/if_inet6", false)?))
        .map(|a| (a, "one of this host's own addresses"));
    let gateways = parse_gateways(
        &get("/proc/net/route", true)?,
        &get("/proc/net/ipv6_route", false)?,
    )
    .into_iter()
    .map(|a| (a, "this host's default gateway"));
    let dns = parse_resolv(&get("/etc/resolv.conf", false)?)
        .into_iter()
        .map(|a| (a, "one of this host's DNS resolvers"));
    Ok(own.chain(gateways).chain(dns).collect())
}

/// What an admin's own ban is checked against. As for automatic blocks, but without the
/// addresses admins signed in from: someone using a stolen admin account must stay
/// bannable. The admin's own address is checked with the form (`crowdsec::check_ban`).
pub async fn manual_shield(st: &AppState) -> Result<Shield, String> {
    let refused = |what: &str| format!("Could not read {what}, so nothing can be banned now.");
    let cfg = try_config(st).await.map_err(|_| refused("the policy"))?;
    base_shield(st, cfg.private_ok).await.map_err(refused)
}

/// Gather the [`Shield`]; an error names what could not be read, and then nothing may be blocked.
pub async fn shield(st: &AppState, private_ok: bool) -> Result<Shield, &'static str> {
    let mut sh = base_shield(st, private_ok).await?;
    for s in st
        .db
        .admin_ips_since(now_ms() - DAY_MS)
        .await
        .map_err(|_| "the admins' addresses")?
    {
        if let Ok(ip) = s.parse() {
            sh.addrs.push((
                ip,
                "an address an admin signed in from in the last 24 hours",
            ));
        }
    }
    Ok(sh)
}

async fn base_shield(st: &AppState, private_ok: bool) -> Result<Shield, &'static str> {
    let mut sh = Shield {
        private_ok,
        ..Default::default()
    };
    for a in parse_fib_trie(&read("/proc/net/fib_trie"))
        .into_iter()
        .chain(parse_if_inet6(&read("/proc/net/if_inet6")))
    {
        sh.addrs.push((a, "one of this server's own addresses"));
    }
    for a in parse_gateways(&read("/proc/net/route"), &read("/proc/net/ipv6_route")) {
        sh.addrs.push((a, "this server's default gateway"));
    }
    for a in parse_resolv(&read("/etc/resolv.conf")) {
        sh.addrs.push((a, "one of this server's DNS resolvers"));
    }
    if let Some(u) = &st.cfg.public_url
        && let Some(host) = u.host_str()
    {
        let port = u.port_or_known_default().unwrap_or(443);
        let h = host.trim_matches(['[', ']']).to_owned();
        if let Ok(ip) = h.parse::<IpAddr>() {
            sh.addrs.push((ip, "PUBLIC_URL's address"));
        } else if let Ok(Ok(list)) = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((h.as_str(), port)),
        )
        .await
        {
            for a in list.take(16) {
                sh.addrs.push((a.ip(), "PUBLIC_URL's address"));
            }
        }
    }
    for a in st.db.list_agents().await.map_err(|_| "the agents")? {
        if let Some(ip) = a.last_ip.and_then(|s| s.parse().ok()) {
            sh.addrs
                .push((ip, "where one of your agents connects from"));
        }
    }
    let decoys = st.db.list_decoy_services().await;
    for d in decoys.map_err(|_| "the decoy services")? {
        if let Some(ip) = d.last_ip.and_then(|s| s.parse().ok()) {
            sh.addrs
                .push((ip, "where one of your decoy services connects from"));
        }
    }
    for c in &st.trusted_proxies {
        sh.ranges.push((*c, "TRUSTED_PROXIES".into()));
    }
    let now = now_ms();
    let list = st.db.list_protected().await;
    for p in list.map_err(|_| "the protected list")? {
        if p.expires_at.is_some_and(|e| e <= now) {
            continue;
        }
        let c = Cidr::parse(&p.cidr).map_err(|_| "the protected list")?;
        sh.ranges
            .push((c, format!("your protected list ({})", p.note)));
    }
    Ok(sh)
}

/// Clean an operator's protected entry: one address or a range, stored canonically.
pub fn check_protected(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let (ip, bits) = match raw.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (raw, None),
    };
    let ip: IpAddr = ip
        .parse::<IpAddr>()
        .map_err(|_| format!("{raw:?} is not an address or range."))?
        .to_canonical();
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u8 = match bits {
        None => max,
        Some(b) => b
            .parse()
            .ok()
            .filter(|b| *b <= max)
            .ok_or_else(|| format!("{raw:?} is not an address or range."))?,
    };
    let net = match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    };
    Ok(if bits == max {
        net.to_string()
    } else {
        format!("{net}/{bits}")
    })
}

// ---- caps and the ladder ----

/// How long an automatic block lasts, given earlier blocks on the address.
pub fn ladder(prior: usize, ceiling: i64) -> i64 {
    LADDER[prior.min(LADDER.len() - 1)].min(ceiling)
}

/// Why a new automatic block would pass a cap, if it would.
pub fn over_cap(recent: &[Decision], decoy: Option<&str>, now: i64) -> Option<String> {
    let minute = recent.iter().filter(|d| d.at > now - 60_000).count();
    if minute >= PER_MINUTE {
        return Some(format!("{PER_MINUTE} automatic blocks in the last minute"));
    }
    let active = recent.iter().filter(|d| d.active(now)).count();
    if active >= MAX_ACTIVE {
        return Some(format!("{MAX_ACTIVE} automatic blocks in force"));
    }
    if let Some(id) = decoy {
        let n = recent
            .iter()
            .filter(|d| d.at > now - 3_600_000 && d.decoy_id.as_deref() == Some(id))
            .count();
        if n >= PER_DECOY_HOUR {
            return Some(format!(
                "{PER_DECOY_HOUR} automatic blocks from one decoy in the last hour"
            ));
        }
    }
    None
}

/// Earlier blocks that count toward the ladder and the caps in this mode.
fn counts(d: &Decision, mode: Mode) -> bool {
    match mode {
        Mode::Simulate => d.outcome == "simulated",
        _ => d.outcome == "applied" && d.mode != "simulate",
    }
}

/// Whether a block can go to CrowdSec, and why not.
pub fn fleet_ready(st: &AppState) -> Result<(), &'static str> {
    if !st.crowdsec.configured() {
        Err("CrowdSec is not configured")
    } else if st.cfg.crowdsec_read_only {
        Err("CROWDSEC_READ_ONLY is on")
    } else if !st.advanced() {
        Err("the Advanced switch is off")
    } else {
        Ok(())
    }
}

// ---- the pipeline ----

/// A guard could not be read: block nothing, leave the Ban button and say why.
async fn unguarded(st: &AppState, mut d: NewDecision<'_>, what: &str) -> Option<String> {
    tracing::error!(event = "response.guard_unreadable", ip = %d.ip, guard = %what, "a guard could not be read; nothing was blocked");
    let why = format!("Not checked: {what} could not be read, so nothing was blocked.");
    d.action = Act::Button.as_str();
    d.outcome = "refused";
    d.reason = Some(&why);
    st.db.add_decision(d).await.ok()
}

/// Decide one trip; returns the stored decision's id, if one was stored.
pub async fn process(st: &Arc<AppState>, t: Trip) -> Option<String> {
    if t.tier >= 3 {
        return None;
    }
    let policy = try_config(st).await;
    let cfg = match &policy {
        Ok(c) => c.clone(),
        Err(_) => Config::fresh(now_ms()),
    };
    if cfg.mode == Mode::Off {
        return None;
    }
    let ip = t.ip.to_canonical();
    let net = Net::scope(ip);
    if !st.response.fresh(net, t.tier) {
        return None;
    }
    let ip_s = ip.to_string();
    let scope = net.to_string();
    let now = now_ms();
    let planned = cfg.planned(t.tier);
    let mode = cfg.mode.as_str();
    let mut d = NewDecision {
        source: t.source.as_str(),
        source_id: Some(&t.source_id),
        decoy_id: t.decoy_id.as_deref(),
        label: Some(&t.label),
        ip: &ip_s,
        tier: i64::from(t.tier),
        planned: planned.as_str(),
        action: planned.as_str(),
        mode,
        outcome: planned.as_str(),
        scope: (net != Net::Ip(ip)).then_some(scope.as_str()),
        agent_id: t.agent_id,
        ..Default::default()
    };
    if policy.is_err() {
        return unguarded(st, d, "the policy").await;
    }
    if !planned.blocks() {
        return st.db.add_decision(d).await.ok();
    }
    let since = now - LADDER_WINDOW_MS;
    let Ok(earlier) = st.db.decisions_for(&ip_s, &scope, since).await else {
        return unguarded(st, d, "this address's earlier blocks").await;
    };
    // Already blocked (or would be): at most that block goes fleet-wide too.
    let widen = match standing(&earlier, cfg.mode, now) {
        None => None,
        Some(b) if planned == Act::Fleet && widens(b, now) => Some(b),
        Some(_) => return None,
    };
    let sh = match shield(st, cfg.private_ok).await {
        Ok(sh) => sh,
        Err(what) => return unguarded(st, d, what).await,
    };
    if let Some(why) = sh.reason(net) {
        d.action = Act::Button.as_str();
        d.outcome = "refused";
        let why = format!("Protected: {why}");
        d.reason = Some(&why);
        return st.db.add_decision(d).await.ok();
    }
    let mut act = planned;
    let mut note = String::new();
    let crowdsec = act == Act::Fleet && fleet_ready(st).is_ok();
    let Ok(mut hosts) = takers(st, act, t.agent_id).await else {
        return unguarded(st, d, "the agents").await;
    };
    if widen.is_some() {
        // The first trip already reached its own host, so only opted-in hosts are new.
        hosts = match takers(st, act, None).await {
            Ok(n) => n,
            Err(_) => return unguarded(st, d, "the agents").await,
        };
        if !crowdsec && hosts == 0 {
            return None;
        }
    }
    if act == Act::Fleet
        && !crowdsec
        && hosts == 0
        && let Err(why) = fleet_ready(st)
    {
        act = Act::Local;
        hosts = match takers(st, act, t.agent_id).await {
            Ok(n) => n,
            Err(_) => return unguarded(st, d, "the agents").await,
        };
        note = format!(
            "Fleet-wide needs an agent with AUTOBLOCK=fleet, or CrowdSec writes ({why}); this server only."
        );
    }
    d.action = act.as_str();
    if cfg.mode == Mode::Live {
        let Ok(until) = breaker_until(st).await else {
            return unguarded(st, d, "the breaker").await;
        };
        if until > now {
            d.action = Act::Button.as_str();
            d.outcome = "capped";
            let why = format!(
                "The breaker holds the engine at the button until {}.",
                crate::timefmt::display(until)
            );
            d.reason = Some(&why);
            return st.db.add_decision(d).await.ok();
        }
    }
    let Ok(recent) = st.db.blocks_since(now - LADDER[2] * 1000).await else {
        return unguarded(st, d, "the recent blocks").await;
    };
    let recent: Vec<Decision> = recent
        .into_iter()
        .filter(|x| x.mode != "manual" && (counts(x, cfg.mode) || widened(x, cfg.mode)))
        .collect();
    if let Some(cap) = over_cap(&recent, t.decoy_id.as_deref(), now) {
        d.action = Act::Button.as_str();
        d.outcome = "capped";
        let why = if cfg.mode == Mode::Live {
            format!("Cap reached: {cap}. Paused for an hour.")
        } else {
            format!("Cap reached: {cap}. Live mode would pause for an hour.")
        };
        d.reason = Some(&why);
        let id = st.db.add_decision(d).await.ok();
        if cfg.mode == Mode::Live {
            trip_breaker(st, &cap).await;
        }
        return id;
    }
    if let Some(b) = widen {
        return extend(st, &t, d, &b.id, crowdsec, hosts).await;
    }
    let prior = earlier
        .iter()
        // An undone block was likely a mistake, so it does not lengthen the next one.
        .filter(|x| {
            x.undone_at.is_none()
                && (counts(x, cfg.mode)
                    || (cfg.mode == Mode::Live && x.mode == "manual" && x.outcome == "applied"))
        })
        .count();
    let secs = ladder(prior, cfg.ceiling);
    d.secs = secs;
    let via = if crowdsec { "nft+crowdsec" } else { "nft" };
    d.via = Some(via);
    if cfg.mode == Mode::Simulate {
        d.outcome = "simulated";
        if !note.is_empty() {
            d.reason = Some(&note);
        }
        return st.db.add_decision(d).await.ok();
    }
    // Held until the block is recorded, so the drift check can't take it for a stray one.
    let op = st.response.ops.lock().await;
    let (done, why) = apply(st, net, ip, secs, crowdsec, &t.label).await;
    // Agent hosts get theirs from the record on their next poll, so they count without a `via`.
    let outcome = if done.is_some() || hosts > 0 {
        "applied"
    } else {
        "failed"
    };
    let why = match (why.is_empty(), note.is_empty()) {
        (true, _) => note,
        (false, true) => why,
        (false, false) => format!("{note} {why}"),
    };
    d.outcome = outcome;
    // Only what took hold, so undo lifts exactly that.
    d.via = done;
    d.decided_by = Some("engine");
    if !why.is_empty() {
        d.reason = Some(&why);
    }
    let id = st.db.add_decision(d).await.ok();
    if let (None, Some(via)) = (&id, done) {
        // Without its row the block would escape the caps and could not be undone.
        let left = lift(st, net, ip, via).await.err().unwrap_or_default();
        tracing::error!(event = "response.not_recorded", ip = %ip, problems = %left, "an automatic block could not be recorded, so it was lifted again");
        return None;
    }
    drop(op);
    if outcome == "applied" {
        st.agents.poke();
        announce(st, &t, net, secs, crowdsec, hosts).await;
    } else {
        tracing::error!(event = "response.apply_failed", ip = %net, reason = %why, "automatic block failed");
    }
    id
}

/// The block in force among `earlier`: a fleet-wide one if there is any, else the longest.
fn standing(earlier: &[Decision], mode: Mode, now: i64) -> Option<&Decision> {
    earlier
        .iter()
        .filter(|x| counts(x, mode) && x.active(now))
        .max_by_key(|x| (fleet_wide(x), x.expires_at))
}

fn fleet_wide(d: &Decision) -> bool {
    d.action == Act::Fleet.as_str() || d.via.as_deref().is_some_and(|v| v.contains("crowdsec"))
}

/// Whether a block is local only and lasts long enough to be worth sending out.
fn widens(d: &Decision, now: i64) -> bool {
    !fleet_wide(d) && d.expires_at.is_some_and(|e| e - now >= WIDEN_MIN_MS)
}

/// A record that a block went fleet-wide: it counts toward the caps, never toward the ladder.
fn widened(d: &Decision, mode: Mode) -> bool {
    d.outcome == "widened" && (d.mode == "simulate") == (mode == Mode::Simulate)
}

/// Take the local block `id` fleet-wide for the time it has left. It stays one block with
/// one undo; the trip gets its own record. The guards and caps have passed.
async fn extend(
    st: &AppState,
    t: &Trip,
    mut d: NewDecision<'_>,
    id: &str,
    crowdsec: bool,
    hosts: usize,
) -> Option<String> {
    let live = d.mode == Mode::Live.as_str();
    // Held until it is recorded, and the block read again: it may have been undone meanwhile.
    let op = st.response.ops.lock().await;
    let now = now_ms();
    let b = st.db.decision(id).await.ok()??;
    if !b.active(now) || !widens(&b, now) {
        return None;
    }
    let net = b.net()?;
    let left = b.expires_at.unwrap_or(now).saturating_sub(now) / 1000;
    let mut errs = Vec::new();
    let mut pushed = false;
    if live && crowdsec {
        match push_crowdsec(st, net, left, &t.label).await {
            Ok(()) => pushed = true,
            Err(e) => errs.push(e),
        }
    }
    let mut done = pushed || hosts > 0 || !live;
    if done {
        let via = match (b.via.as_deref(), if live { pushed } else { crowdsec }) {
            (Some(_), true) => Some("nft+crowdsec"),
            (None, true) => Some("crowdsec"),
            (v, false) => v,
        };
        if !st.db.widen_decision(id, via).await.unwrap_or(false) {
            done = false;
            errs.push("That could not be recorded, so the block stays local.".into());
            if pushed && let Err(e) = lift(st, net, t.ip, "crowdsec").await {
                errs.push(e);
            }
        }
    }
    drop(op);
    let until = crate::timefmt::display(b.expires_at.unwrap_or(now));
    let mut why = match (done, live) {
        (true, true) => {
            format!("The block on {net} now also covers the fleet, still until {until}.")
        }
        (true, false) => {
            format!("The would-be block on {net} would also cover the fleet, still until {until}.")
        }
        (false, _) => format!("The block on {net} could not be extended to the fleet."),
    };
    for e in &errs {
        why.push(' ');
        why.push_str(e);
    }
    let why: String = why.chars().take(250).collect();
    d.outcome = if done { "widened" } else { "failed" };
    d.via = pushed.then_some("crowdsec");
    d.reason = Some(&why);
    d.decided_by = live.then_some("engine");
    let rec = st.db.add_decision(d).await.ok();
    if !done {
        tracing::error!(event = "response.widen_failed", ip = %net, reason = %why, "a local block could not be extended to the fleet");
    } else if live {
        st.agents.poke();
        announce(st, t, net, left, pushed, hosts).await;
    }
    rec
}

/// How many agent hosts take a block with this action from a trip on `origin`.
async fn takers(st: &AppState, act: Act, origin: Option<i64>) -> anyhow::Result<usize> {
    let list = st.db.list_agents().await?;
    Ok(list
        .iter()
        .filter(|a| a.enabled)
        .filter(|a| match a.autoblock {
            Autoblock::Off => false,
            Autoblock::Fleet if act == Act::Fleet => true,
            _ => origin == Some(a.id),
        })
        .count())
}

/// Block `net` for `secs` here and, with `crowdsec`, there. Returns which of the two
/// took hold and what went wrong, if anything.
async fn apply(
    st: &AppState,
    net: Net,
    ip: IpAddr,
    secs: i64,
    crowdsec: bool,
    label: &str,
) -> (Option<&'static str>, String) {
    let s = u32::try_from(secs).unwrap_or(BUTTON_SECS as u32);
    let mut errs = Vec::new();
    let local = banset::block(crate::firewall::dir(), net, ip, s).await;
    match &local {
        Ok(got) if *got != net => errs.push(format!(
            "This server blocked only {got}: run host-setup again for whole IPv6 networks."
        )),
        Ok(_) => {}
        Err(e) => errs.push(format!("This server's ban set refused: {}.", e.message)),
    }
    let mut crowdsec_ok = false;
    if crowdsec {
        match push_crowdsec(st, net, secs, label).await {
            Ok(()) => crowdsec_ok = true,
            Err(e) => errs.push(e),
        }
    }
    let via = match (local.is_ok(), crowdsec_ok) {
        (true, true) => Some("nft+crowdsec"),
        (true, false) => Some("nft"),
        (false, true) => Some("crowdsec"),
        (false, false) => None,
    };
    (via, errs.join(" "))
}

async fn push_crowdsec(st: &AppState, net: Net, secs: i64, label: &str) -> Result<(), String> {
    let reason = crate::web::decoys::clean_label(&format!("decoy trip: {label}"));
    let span = format!("{}m", (secs / 60).max(1));
    let b = crate::crowdsec::check_ban(&net.to_string(), "ban", &span, &reason, None)?;
    st.crowdsec
        .ban(&b, CROWDSEC_BY)
        .await
        .map_err(|e| format!("CrowdSec refused: {e}."))
}

async fn announce(st: &AppState, t: &Trip, ip: Net, secs: i64, crowdsec: bool, hosts: usize) {
    let mut how = String::from("on this server");
    if hosts > 0 {
        how.push_str(&format!(", {hosts} agent host(s)"));
    }
    if crowdsec {
        how.push_str(" and through CrowdSec");
    }
    let span = human(secs);
    tracing::warn!(event = "response.blocked", ip = %ip, secs, tier = t.tier, crowdsec, hosts, "address blocked automatically");
    st.db
        .audit(AuditEntry {
            username: Some("response engine".into()),
            action: "RESPONSE_BLOCK",
            outcome: "OK",
            details: Some(format!(
                "{ip} for {span} {how} (tier {}: {})",
                t.tier, t.label
            )),
            transport: Some("ENGINE"),
            ip: Some(ip.to_string()),
            ..Default::default()
        })
        .await;
    let link = st.cfg.public_url.as_ref().map_or_else(String::new, |u| {
        format!(" Undo: {}/admin/response", u.as_str().trim_end_matches('/'))
    });
    st.notifier.notify(event(
        "response.blocked",
        &ip.to_string(),
        &t.label,
        format!("Blocked for {span} {how} after tier {} trip.{link}", t.tier),
    ));
}

async fn trip_breaker(st: &AppState, cap: &str) {
    let until = now_ms() + BREAKER_MS;
    if let Err(e) = set_breaker(st, until, None).await {
        tracing::error!(event = "response.breaker_not_saved", error = %e, "the breaker could not be stored; the caps still hold");
    }
    tracing::error!(event = "response.breaker", cap = %cap, "response engine hit a cap and paused automatic blocks for an hour");
    st.db
        .audit(AuditEntry {
            username: Some("response engine".into()),
            action: "RESPONSE_BREAKER",
            outcome: "ALERT",
            details: Some(format!("{cap}; automatic blocks paused for 1 hour")),
            transport: Some("ENGINE"),
            ..Default::default()
        })
        .await;
    st.notifier.notify(event(
        "response.breaker",
        "breaker",
        &crate::canary::hostname(),
        format!("{cap}. Automatic blocks are paused for 1 hour; turning them back on early needs a passkey."),
    ));
}

fn event(name: &'static str, target: &str, endpoint: &str, msg: String) -> Event {
    Event {
        event: name,
        job_id: String::new(),
        kind: "RESPONSE".into(),
        target: target.to_owned(),
        endpoint: endpoint.to_owned(),
        submitted_by: None,
        verdict: "ALERT".into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: Some(msg),
        finished_at: crate::timefmt::rfc3339(now_ms()),
    }
}

/// 4 h, 24 h, 7 days.
pub fn human(secs: i64) -> String {
    if secs >= 2 * 86_400 && secs % 86_400 == 0 {
        format!("{} days", secs / 86_400)
    } else if secs >= 3600 {
        format!("{} h", secs / 3600)
    } else {
        format!("{} min", (secs / 60).max(1))
    }
}

// ---- undo ----

/// Lift one block early. Lifting is the safe direction, so it needs no passkey.
/// The decision stays in force until every place it blocks was lifted, so a failed
/// undo can be tried again.
pub async fn undo(st: &AppState, d: &Decision, by: &str) -> Result<String, String> {
    // Held until the lift is recorded, so the drift check can't put the block back.
    let _op = st.response.ops.lock().await;
    // Read again: the block may have gone fleet-wide, or been undone, since the caller read it.
    let d = match st.db.decision(&d.id).await {
        Ok(Some(d)) if d.active(now_ms()) => d,
        Ok(_) => return Err("That block is not in force.".into()),
        Err(_) => {
            return Err("That block could not be read, so nothing was lifted; try again.".into());
        }
    };
    let ip: IpAddr =
        d.ip.parse()
            .map_err(|_| "That decision has no address.".to_owned())?;
    let net = d.net().unwrap_or(Net::ip(ip));
    if d.outcome == "applied"
        && let Err(why) = lift(st, net, ip, d.via.as_deref().unwrap_or_default()).await
    {
        tracing::error!(event = "response.undo_failed", ip = %ip, reason = %why, "a block could not be lifted and stays in force");
        return Err(format!(
            "The block on {ip} is still in force; try again. {why}"
        ));
    }
    match st.db.undo_decision(&d.id, by).await {
        Ok(true) => {}
        Ok(false) => return Err("That block was already undone.".into()),
        Err(_) => {
            return Err(format!(
                "The block on {ip} was lifted, but that could not be saved; try again."
            ));
        }
    }
    st.agents.poke();
    Ok(if d.outcome == "simulated" {
        format!("Marked the would-be block on {ip} as undone.")
    } else {
        format!("Lifted the block on {ip}; it is gone within a minute.")
    })
}

/// Lift a block everywhere `via` names. Lifting what is already gone succeeds.
async fn lift(st: &AppState, net: Net, ip: IpAddr, via: &str) -> Result<(), String> {
    let mut errs = Vec::new();
    if via.contains("nft")
        && let Err(e) = banset::lift(crate::firewall::dir(), net, ip).await
    {
        errs.push(format!("This server's ban set: {}.", e.message));
    }
    if via.contains("crowdsec")
        && let Err(e) = st.crowdsec.unban_own(net).await
    {
        errs.push(format!("CrowdSec: {e}."));
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(" "))
    }
}

/// A passkey ban that took hold but could not be recorded: lift it, since without a record
/// it could not be undone and the drift check would drop it. Returns what to tell the admin.
pub async fn unrecorded(st: &AppState, ip: IpAddr, via: &str) -> String {
    let left = lift(st, Net::ip(ip), ip, via).await.err();
    tracing::error!(event = "response.not_recorded", ip = %ip, via, problems = left.as_deref().unwrap_or_default(), "a ban could not be recorded, so it was lifted again");
    match left {
        None => format!("The ban on {ip} could not be recorded, so it was lifted. Try again."),
        Some(e) => format!(
            "The ban on {ip} could not be recorded, and lifting it failed, so it may last a while. Try again. {e}"
        ),
    }
}

/// Undo every automatic block made or taken fleet-wide in the last hour. Returns how many were lifted and
/// what went wrong; a block that could not be lifted stays in force.
pub async fn panic(st: &AppState, by: &str) -> (usize, Vec<String>) {
    let now = now_ms();
    let since = now - 3_600_000;
    let (Ok(list), Ok(recent)) = (
        st.db.active_decisions(now).await,
        st.db.blocks_since(since).await,
    ) else {
        return (
            0,
            vec!["The blocks in force could not be read; try again.".into()],
        );
    };
    // An older block, or an admin's own, that the engine sent to the fleet in that hour.
    let sent_out = |d: &Decision| {
        d.action == Act::Fleet.as_str()
            && recent.iter().any(|w| {
                widened(w, Mode::Live)
                    && (w.ip == d.ip || (w.scope.is_some() && w.scope == d.scope))
            })
    };
    let began = Instant::now();
    let mut n = 0;
    let mut problems = Vec::new();
    for d in list
        .iter()
        .filter(|d| d.outcome == "applied")
        .filter(|d| (d.mode == "live" && d.at >= since) || sent_out(d))
    {
        if began.elapsed() > PANIC_MAX {
            problems.push("Stopped after 10 minutes; undo the rest again.".into());
            break;
        }
        match undo(st, d, by).await {
            Ok(_) => n += 1,
            Err(m) => problems.push(m),
        }
    }
    (n, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(at: i64, outcome: &str, expires: Option<i64>, decoy: Option<&str>) -> Decision {
        Decision {
            id: "x".into(),
            at,
            source: "decoy".into(),
            source_id: None,
            decoy_id: decoy.map(str::to_owned),
            label: None,
            ip: "203.0.113.5".into(),
            tier: 1,
            planned: "local".into(),
            action: "local".into(),
            mode: "live".into(),
            outcome: outcome.into(),
            reason: None,
            secs: 3600,
            expires_at: expires,
            via: Some("nft".into()),
            decided_by: None,
            undone_at: None,
            undone_by: None,
            scope: None,
            agent_id: None,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn simulate_gates_live_for_fourteen_days() {
        let now = 1_800_000_000_000;
        let mut c = Config::fresh(now);
        assert_eq!(c.mode, Mode::Simulate);
        assert!(c.can_go_live(now + 13 * DAY_MS).is_err());
        assert!(c.can_go_live(now + 14 * DAY_MS).is_ok());
        c.mode = Mode::Off;
        assert!(c.can_go_live(now + 30 * DAY_MS).is_err());
        c.simulate_done = true;
        assert!(c.can_go_live(now).is_ok());
        c.mode = Mode::Live;
        assert!(c.can_go_live(now).is_err());
    }

    #[test]
    fn only_tier_one_reaches_the_fleet() {
        let mut c = Config::fresh(0);
        c.tier1 = Act::Fleet;
        c.tier2 = Act::Fleet;
        assert_eq!(c.planned(1), Act::Fleet);
        assert_eq!(c.planned(2), Act::Local);
        assert_eq!(c.planned(3), Act::Alert);
        let c = c.sane();
        assert_eq!(c.tier2, Act::Local);
        // A stored ceiling outside the two choices is the safe 7 days, never more.
        let mut c = Config::fresh(0);
        c.ceiling = 365 * 86_400;
        assert_eq!(c.sane().ceiling, LADDER[2]);
    }

    #[test]
    fn tiers_follow_the_evidence() {
        assert_eq!(honeytoken_tier("api_token"), 1);
        assert_eq!(honeytoken_tier("login"), 1);
        assert_eq!(honeytoken_tier("url"), 2);
        assert_eq!(decoy_tier("medium", "bait"), 2);
        assert_eq!(decoy_tier("medium", "scan"), 3);
        assert_eq!(decoy_tier("weak", "login"), 3);
    }

    #[test]
    fn builtin_guards_cover_local_and_private_space() {
        for a in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(builtin_reason(ip(a), true).is_some(), "{a}");
        }
        for a in [
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "fd00::1",
        ] {
            assert!(builtin_reason(ip(a), false).is_some(), "{a}");
            assert!(builtin_reason(ip(a), true).is_none(), "{a}");
        }
        assert!(builtin_reason(ip("203.0.113.9"), false).is_none());
        assert!(builtin_reason(ip("2001:db8::1"), false).is_none());
        assert!(builtin_reason(ip("100.128.0.1"), false).is_none());
    }

    #[test]
    fn shield_matches_addresses_and_ranges() {
        let sh = Shield {
            private_ok: false,
            addrs: vec![(ip("198.51.100.7"), "where one of your agents connects from")],
            ranges: vec![(
                Cidr::parse("203.0.113.0/24").expect("c"),
                "TRUSTED_PROXIES".into(),
            )],
        };
        assert!(
            sh.reason(Net::scope(ip("198.51.100.7")))
                .expect("agent")
                .contains("agents")
        );
        assert!(sh.reason(Net::scope(ip("::ffff:198.51.100.7"))).is_some());
        assert!(
            sh.reason(Net::scope(ip("203.0.113.200")))
                .expect("proxy")
                .contains("TRUSTED_PROXIES")
        );
        assert!(sh.reason(Net::scope(ip("192.0.2.1"))).is_none());
        assert!(sh.reason(Net::scope(ip("10.0.0.1"))).is_some());
    }

    #[test]
    fn manual_bans_are_checked_by_overlap() {
        let mut sh = Shield {
            private_ok: false,
            addrs: vec![(ip("198.51.100.7"), "where one of your agents connects from")],
            ranges: vec![(
                Cidr::parse("203.0.113.0/28").expect("c"),
                "your protected list (office)".into(),
            )],
        };
        for (v, rule) in [
            ("192.168.1.1", "192.168.0.0/16"),
            ("192.168.1.0/24", "192.168.0.0/16"),
            ("192.0.0.0/8", "192.168.0.0/16"),
            ("172.0.0.0/8", "172.16.0.0/12"),
            ("100.82.0.5", "100.64.0.0/10"),
            ("fd00:1::/32", "fc00::/7"),
            ("2002:7f00::/32", "loopback"),
            ("198.51.100.0/24", "198.51.100.7, where one of your agents"),
            ("198.51.100.7", "agents"),
            ("203.0.113.0/24", "office"),
            ("203.0.113.9", "office"),
            ("203.0.113.14/31", "office"),
            ("127.0.0.0/8", "loopback"),
            ("240.0.0.0/8", "reserved"),
            ("nonsense", "not an address"),
        ] {
            let why = sh.manual_reason(v);
            assert!(
                why.as_deref().is_some_and(|w| w.contains(rule)),
                "{v}: {why:?}"
            );
        }
        for v in [
            "203.0.113.16",
            "203.0.113.128/25",
            "192.0.2.0/24",
            "2001:db8::/32",
            "8.0.0.0/8",
        ] {
            assert_eq!(sh.manual_reason(v), None, "{v}");
        }
        // The engine's own setting lifts the private ranges, and only those.
        sh.private_ok = true;
        assert_eq!(sh.manual_reason("192.168.1.0/24"), None);
        assert_eq!(sh.manual_reason("10.1.2.3"), None);
        assert!(sh.manual_reason("169.254.169.254").is_some());
        assert!(sh.manual_reason("203.0.113.9").is_some());
    }

    #[test]
    fn ladder_grows_and_stops_at_the_ceiling() {
        assert_eq!(ladder(0, LADDER[2]), 4 * 3600);
        assert_eq!(ladder(1, LADDER[2]), 24 * 3600);
        assert_eq!(ladder(2, LADDER[2]), 7 * 86_400);
        assert_eq!(ladder(9, LADDER[2]), 7 * 86_400);
        assert_eq!(ladder(9, LADDER[1]), 24 * 3600);
        assert_eq!(human(4 * 3600), "4 h");
        assert_eq!(human(7 * 86_400), "7 days");
    }

    #[test]
    fn caps_trip_per_minute_active_and_per_decoy() {
        let now = 1_800_000_000_000;
        let mut v: Vec<Decision> = (0..PER_MINUTE)
            .map(|i| dec(now - 1000 * i as i64, "applied", Some(now + 1), None))
            .collect();
        assert!(over_cap(&v, None, now).expect("minute").contains("minute"));
        v.truncate(PER_MINUTE - 1);
        assert!(over_cap(&v, None, now).is_none());
        let old: Vec<Decision> = (0..MAX_ACTIVE)
            .map(|_| dec(now - 120_000, "applied", Some(now + 1000), None))
            .collect();
        assert!(
            over_cap(&old, None, now)
                .expect("active")
                .contains("in force")
        );
        let expired: Vec<Decision> = (0..MAX_ACTIVE)
            .map(|_| dec(now - 120_000, "applied", Some(now - 1), None))
            .collect();
        assert!(over_cap(&expired, None, now).is_none());
        let decoy: Vec<Decision> = (0..PER_DECOY_HOUR)
            .map(|_| dec(now - 600_000, "applied", Some(now - 1), Some("d1")))
            .collect();
        assert!(
            over_cap(&decoy, Some("d1"), now)
                .expect("decoy")
                .contains("one decoy")
        );
        assert!(over_cap(&decoy, Some("d2"), now).is_none());
    }

    #[test]
    fn proc_parsers_read_real_layouts() {
        let fib = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 172.17.0.0/16 2 0 2\n        |-- 172.17.0.2\n           /32 host LOCAL\n        |-- 172.17.255.255\n           /32 link BROADCAST\nLocal:\n        |-- 172.17.0.2\n           /32 host LOCAL\n";
        assert_eq!(parse_fib_trie(fib), vec![ip("172.17.0.2")]);
        let v6 = "00000000000000000000000000000001 01 80 10 80       lo\nfe800000000000000000000000000001 02 40 20 80     eth0\n";
        assert_eq!(parse_if_inet6(v6), vec![ip("::1"), ip("fe80::1")]);
        let route = "Iface\tDestination\tGateway \tFlags\nEth0\t00000000\t010011AC\t0003\neth0\t000011AC\t00000000\t0001\n";
        let r6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n";
        assert_eq!(
            parse_gateways(route, r6),
            vec![ip("172.17.0.1"), ip("fe80::1")]
        );
        assert_eq!(
            parse_resolv("# x\nnameserver 1.1.1.1\nnameserver fe80::1%eth0\nsearch lan\n"),
            vec![ip("1.1.1.1"), ip("fe80::1")]
        );
    }

    #[test]
    fn protected_entries_are_canonical() {
        assert_eq!(
            check_protected(" 203.0.113.77 ").expect("one"),
            "203.0.113.77"
        );
        assert_eq!(
            check_protected("203.0.113.77/24").expect("range"),
            "203.0.113.0/24"
        );
        assert_eq!(
            check_protected("::ffff:198.51.100.1").expect("mapped"),
            "198.51.100.1"
        );
        assert_eq!(
            check_protected("2001:db8::1/64").expect("v6"),
            "2001:db8::/64"
        );
        assert!(check_protected("nope").is_err());
        assert!(check_protected("1.2.3.4/33").is_err());
    }

    #[test]
    fn active_means_in_force_and_not_undone() {
        let now = 1000;
        assert!(dec(0, "applied", Some(2000), None).active(now));
        assert!(dec(0, "simulated", Some(2000), None).active(now));
        assert!(!dec(0, "applied", Some(500), None).active(now));
        assert!(!dec(0, "refused", Some(2000), None).active(now));
        let mut d = dec(0, "applied", Some(2000), None);
        d.undone_at = Some(10);
        assert!(!d.active(now));
    }
}
