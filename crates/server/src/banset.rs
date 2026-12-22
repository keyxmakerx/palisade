//! Palisade's timed ban sets (`inet palisade_ban`) on one host: what they
//! should hold, what they do hold, and the difference put right.
//!
//! The sets are written only by the host's fixed `palisade-firewall-ban` unit.
//! It takes a list of changes and writes back what the sets hold afterwards, so
//! a block is called applied (or lifted) only when the kernel says so. This
//! server uses it for its own blocks, an agent with AUTOBLOCK for the ones it
//! accepts. See docs/RESPONSE-ENGINE.md.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use crate::hostchecks::{FAILED, RunError};

/// Shortest and longest time an element may stay, as the unit enforces too.
pub const MIN_SECS: u32 = 60;
pub const MAX_SECS: u32 = 7 * 86_400;
/// Most changes the unit takes in one run.
pub const MAX_CHANGES: usize = 256;
/// The unit reads at most this much of a request.
const MAX_REQUEST: usize = 32_768;
/// How far a timeout may be from the recorded one before it is set again.
const SLACK: u32 = 120;
/// Something about to lapse by itself is left alone.
const LAPSING: u32 = 90;

/// One thing the sets can hold: an address, or a whole IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Net {
    Ip(IpAddr),
    /// The network's first address; the low 64 bits are zero.
    V6Net(Ipv6Addr),
}

impl Net {
    pub fn ip(ip: IpAddr) -> Self {
        Self::Ip(ip.to_canonical())
    }

    /// What an automatic block on `ip` covers: that IPv4 address, or the /64 of
    /// an IPv6 one, since one host normally holds a whole /64 and can move
    /// within it. Teredo (2001::/32) puts many users in one /64, so there it
    /// stays the single address.
    pub fn scope(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V6(a) if a.segments()[..2] != [0x2001, 0] => {
                Self::V6Net(Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX)))
            }
            ip => Self::Ip(ip),
        }
    }

    /// `203.0.113.7`, `2001:db8::1` or `2001:db8:1:2::/64`; no other range.
    pub fn parse(s: &str) -> Option<Self> {
        match s.split_once('/') {
            None => s.parse().ok().map(Self::ip),
            Some((a, "64")) => {
                let a: Ipv6Addr = a.parse().ok()?;
                (u128::from(a) & u128::from(u64::MAX) == 0).then_some(Self::V6Net(a))
            }
            Some(_) => None,
        }
    }

    /// The address itself, or the first one of the network.
    pub fn base(self) -> IpAddr {
        match self {
            Self::Ip(ip) => ip,
            Self::V6Net(a) => IpAddr::V6(a),
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::Ip(a), b) => a == b,
            (Self::V6Net(n), IpAddr::V6(b)) => n.segments()[..4] == b.segments()[..4],
            (Self::V6Net(_), IpAddr::V4(_)) => false,
        }
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::V6Net(a) => write!(f, "{a}/64"),
        }
    }
}

/// Block `net` for `secs`, or lift it with 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub net: Net,
    pub secs: u32,
}

/// One element the sets hold; `left` is None when it never expires, which
/// Palisade never writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub net: Net,
    pub left: Option<u32>,
}

/// What the sets held after a run of the unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// The table had all its drop rules when the run started; the unit puts missing ones back.
    pub rules_ok: bool,
    pub held: Vec<Held>,
}

impl Listing {
    pub fn holds(&self, net: Net) -> bool {
        self.held.iter().any(|h| h.net == net)
    }

    /// Held, but gone by itself within a minute and a half.
    pub fn lapsing(&self, net: Net) -> bool {
        self.held
            .iter()
            .any(|h| h.net == net && h.left.is_some_and(|t| t <= LAPSING))
    }
}

#[derive(Debug)]
pub enum BanError {
    /// The host's unit is from before lists, lifting and /64: host-setup again.
    OldUnit,
    Failed(RunError),
}

impl BanError {
    pub fn message(&self) -> String {
        match self {
            Self::OldUnit => {
                "this host's ban unit is older than Palisade: run host-setup on it again".into()
            }
            Self::Failed(e) => e.message.clone(),
        }
    }
}

fn failed(message: impl Into<String>) -> BanError {
    BanError::Failed(RunError {
        code: FAILED,
        message: message.into(),
    })
}

/// What the unit reads: `v2` (tagged when it is sent), then one line per change.
pub fn request(changes: &[Change]) -> Result<String, String> {
    if changes.len() > MAX_CHANGES {
        return Err(format!("at most {MAX_CHANGES} changes at once"));
    }
    let mut s = String::from("v2\n");
    for c in changes {
        if c.secs != 0 && !(MIN_SECS..=MAX_SECS).contains(&c.secs) {
            return Err("a ban lasts one minute to seven days".into());
        }
        let fam = if c.net.base().is_ipv4() { "ip" } else { "ip6" };
        s.push_str(&format!("{fam} {} {}\n", c.net, c.secs));
    }
    if s.len() > MAX_REQUEST {
        return Err("too many changes at once".into());
    }
    Ok(s)
}

/// nft's `3h59m58s120ms`, in whole seconds.
fn duration(s: &str) -> Option<u32> {
    let mut total = 0u64;
    let mut n = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c.is_ascii_digit() {
            n.push(c);
            continue;
        }
        let v: u64 = n.parse().ok()?;
        n.clear();
        total += match c {
            'w' => v.checked_mul(604_800)?,
            'd' => v.checked_mul(86_400)?,
            'h' => v.checked_mul(3600)?,
            'm' if it.peek() == Some(&'s') => {
                it.next();
                0
            }
            'm' => v.checked_mul(60)?,
            's' => v,
            _ => return None,
        };
    }
    if n.is_empty() {
        u32::try_from(total).ok()
    } else {
        None
    }
}

/// Read what the unit wrote back. An error rather than a guess when it is cut
/// short or not understood: a half-read list would look like missing blocks.
pub fn parse_listing(raw: &str) -> Result<Listing, String> {
    if raw.lines().next_back().map(str::trim) != Some("### end") {
        return Err("the ban unit's list is cut short".into());
    }
    let mut out = Listing::default();
    let mut seen_rules = false;
    for sec in raw.split("### ").skip(1) {
        let (head, body) = sec.split_once('\n').unwrap_or((sec, ""));
        let mut h = head.split_whitespace();
        let wide = match (h.next(), h.next()) {
            (Some("rules"), Some(n)) => {
                out.rules_ok = n == "6";
                seen_rules = true;
                continue;
            }
            (Some("v4" | "v6"), None) => false,
            (Some("v6net"), None) => true,
            (Some("end"), None) => continue,
            _ => return Err("the ban unit's list has an unknown part".into()),
        };
        let Some((_, els)) = body.split_once("elements = {") else {
            continue;
        };
        let (els, _) = els
            .split_once('}')
            .ok_or("the ban unit's list is cut short")?;
        for e in els.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let mut w = e.split_whitespace();
            let ip: IpAddr = w
                .next()
                .and_then(|a| a.parse().ok())
                .ok_or("the ban unit's list has an unreadable address")?;
            let rest: Vec<&str> = w.collect();
            let after = |k: &str| {
                rest.iter()
                    .position(|t| *t == k)
                    .and_then(|i| rest.get(i + 1))
                    .copied()
            };
            let left = match after("expires").or_else(|| after("timeout")) {
                None => None,
                Some(d) => Some(duration(d).ok_or("the ban unit's list has an unreadable time")?),
            };
            let net = match (wide, ip) {
                (true, IpAddr::V6(a)) => Net::V6Net(a),
                (false, ip) => Net::Ip(ip),
                (true, IpAddr::V4(_)) => {
                    return Err("the ban unit's list has an unreadable address".into());
                }
            };
            out.held.push(Held { net, left });
        }
    }
    if !seen_rules {
        return Err("the ban unit's list has no rules line".into());
    }
    Ok(out)
}

/// Make `changes` (none is fine: it only reads and repairs the rules) through
/// the host's unit, and return what the sets hold afterwards.
pub async fn run(dir: &Path, changes: &[Change]) -> Result<Listing, BanError> {
    let req = request(changes).map_err(failed)?;
    let answer = crate::firewall::ban_request(dir, req)
        .await
        .map_err(BanError::Failed)?;
    let status = answer.status;
    let f: Vec<&str> = status.split_whitespace().collect();
    match f.as_slice() {
        // "failed ... v2" still wrote the list; each caller looks for its own addresses there.
        ["ok" | "failed", _, "v2", ..] => {}
        ["refused", ..] => return Err(BanError::OldUnit),
        _ => return Err(failed(format!("the ban unit said: {}", status.trim()))),
    }
    let raw = answer
        .set
        .map_err(|e| failed(format!("cannot read what the ban unit wrote: {e}")))?;
    parse_listing(&raw).map_err(failed)
}

/// Block `net` (seen as `ip`) for `secs`. On a host whose unit is too old for
/// a /64 the address alone is blocked. Returns what was blocked.
pub async fn block(dir: &Path, net: Net, ip: IpAddr, secs: u32) -> Result<Net, RunError> {
    match run(dir, &[Change { net, secs }]).await {
        Ok(l) if l.holds(net) => Ok(net),
        Ok(_) => Err(RunError {
            code: FAILED,
            message: format!("the ban unit ran but {net} is not in the set"),
        }),
        Err(BanError::OldUnit) => crate::firewall::ban(dir, ip, secs)
            .await
            .map(|()| Net::ip(ip)),
        Err(BanError::Failed(e)) => Err(e),
    }
}

/// Lift `net` (and `ip`, where an old unit blocked only that). Ok only when it
/// is gone, or, with an old unit, when it lapses within a minute.
pub async fn lift(dir: &Path, net: Net, ip: IpAddr) -> Result<(), RunError> {
    let mut gone = vec![Change { net, secs: 0 }];
    if net != Net::ip(ip) {
        gone.push(Change {
            net: Net::ip(ip),
            secs: 0,
        });
    }
    match run(dir, &gone).await {
        Ok(l) if gone.iter().any(|c| l.holds(c.net)) => Err(RunError {
            code: FAILED,
            message: format!("the ban unit ran but {net} is still in the set"),
        }),
        Ok(_) => Ok(()),
        // The old unit replaces the element, so a one-minute ban lifts it.
        Err(BanError::OldUnit) => crate::firewall::ban(dir, ip, MIN_SECS).await,
        Err(BanError::Failed(e)) => Err(e),
    }
}

/// How the sets differed from the records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drift {
    /// Recorded blocks that were gone.
    pub missing: Vec<Net>,
    /// Blocks nothing here has a record of.
    pub extra: Vec<Net>,
    /// Blocks whose time left did not match the record.
    pub retimed: Vec<Net>,
    /// The table's own drop rules were gone or changed.
    pub rules: bool,
}

impl Drift {
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.retimed.is_empty() && !self.rules
    }

    /// "2 missing, 1 unknown", for a log line.
    pub fn summary(&self) -> String {
        let mut v = Vec::new();
        for (n, what) in [
            (self.missing.len(), "missing"),
            (self.extra.len(), "unknown"),
            (self.retimed.len(), "with the wrong time left"),
        ] {
            if n > 0 {
                v.push(format!("{n} {what}"));
            }
        }
        if self.rules {
            v.push("the drop rules changed".to_owned());
        }
        v.join(", ")
    }
}

/// What to change so the sets hold exactly `want` (seconds left per net), and
/// how they differ now.
pub fn plan(want: &HashMap<Net, u32>, l: &Listing) -> (Vec<Change>, Drift) {
    let mut out = Vec::new();
    let mut d = Drift {
        // Without any block an absent table is how a host starts out.
        rules: !l.rules_ok && !l.held.is_empty(),
        ..Drift::default()
    };
    let held: HashMap<Net, Option<u32>> = l.held.iter().map(|h| (h.net, h.left)).collect();
    for (&net, &left) in want {
        if left < MIN_SECS {
            continue;
        }
        let secs = left.min(MAX_SECS);
        match held.get(&net) {
            None => d.missing.push(net),
            Some(Some(h)) if h.abs_diff(secs) <= SLACK => continue,
            Some(_) => d.retimed.push(net),
        }
        out.push(Change { net, secs });
    }
    let mut seen = HashSet::new();
    for h in &l.held {
        if !want.contains_key(&h.net) && h.left.is_none_or(|t| t > LAPSING) && seen.insert(h.net) {
            d.extra.push(h.net);
            out.push(Change {
                net: h.net,
                secs: 0,
            });
        }
    }
    // Lifting first, so a run cut at the unit's limit never leaves someone blocked for longer.
    out.sort_by_key(|c| (c.secs != 0, c.net));
    out.truncate(MAX_CHANGES);
    for v in [&mut d.missing, &mut d.extra, &mut d.retimed] {
        v.sort();
    }
    (out, d)
}

/// The sets of one host: this one's through its ban unit, or a stand-in in tests.
pub trait Sets: Sync {
    /// Make the changes and return what the sets hold after; with none, only read.
    fn change(&self, changes: &[Change]) -> impl Future<Output = Result<Listing, BanError>> + Send;

    /// Whether an agent with AUTOBLOCK writes these sets as well.
    fn shared(&self) -> bool {
        false
    }
}

/// This host's sets, through the unit that shares this folder.
pub struct HostSets(pub PathBuf);

impl Sets for HostSets {
    async fn change(&self, changes: &[Change]) -> Result<Listing, BanError> {
        if !self.0.is_dir() {
            return Err(BanError::Failed(RunError {
                code: crate::hostchecks::NOT_INSTALLED,
                message: format!(
                    "{} is not here: run host-setup on this host and mount that folder",
                    self.0.display()
                ),
            }));
        }
        run(&self.0, changes).await
    }

    fn shared(&self) -> bool {
        self.0.join(crate::agent::autoblock::PLACED).exists()
    }
}

/// Bring the sets in line with `want`.
pub async fn reconcile(
    want: &HashMap<Net, u32>,
    sets: &impl Sets,
) -> Result<(Listing, Drift), BanError> {
    let now = sets.change(&[]).await?;
    let (changes, drift) = plan(want, &now);
    if changes.is_empty() {
        return Ok((now, drift));
    }
    Ok((sets.change(&changes).await?, drift))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Mutex;

    pub fn net(s: &str) -> Net {
        Net::parse(s).expect("net")
    }

    /// The host's sets, in memory.
    #[derive(Default)]
    pub struct Fake(pub Mutex<Listing>);

    impl Sets for Fake {
        async fn change(&self, changes: &[Change]) -> Result<Listing, BanError> {
            request(changes).map_err(failed)?;
            let mut g = self.0.lock().expect("lock");
            let before = g.rules_ok;
            for c in changes {
                g.held.retain(|h| h.net != c.net);
                if c.secs > 0 {
                    g.rules_ok = true;
                    g.held.push(Held {
                        net: c.net,
                        left: Some(c.secs),
                    });
                }
            }
            Ok(Listing {
                rules_ok: before,
                held: g.held.clone(),
            })
        }
    }

    #[test]
    fn scope_is_one_ipv4_address_or_a_64() {
        let s = |a: &str| Net::scope(a.parse().expect("ip")).to_string();
        assert_eq!(s("203.0.113.7"), "203.0.113.7");
        assert_eq!(s("::ffff:203.0.113.7"), "203.0.113.7");
        assert_eq!(s("2001:db8:1:2:aaaa::9"), "2001:db8:1:2::/64");
        assert_eq!(s("2001:db8::1"), "2001:db8::/64");
        // Teredo: one /64 is many users.
        assert_eq!(s("2001:0:1234:5678::9"), "2001:0:1234:5678::9");
        let n = net("2001:db8:1:2::/64");
        assert!(n.contains("2001:db8:1:2:ffff::1".parse().expect("ip")));
        assert!(!n.contains("2001:db8:1:3::1".parse().expect("ip")));
        assert!(!n.contains("203.0.113.7".parse().expect("ip")));
        for bad in [
            "2001:db8::/48",
            "2001:db8::1/64",
            "203.0.113.0/24",
            "203.0.113.7/64",
            "x",
            "",
        ] {
            assert!(Net::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn an_agents_note_in_the_folder_means_the_sets_are_shared() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-sets-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("dir");
        let sets = HostSets(d.clone());
        assert!(!sets.shared());
        std::fs::write(d.join(crate::agent::autoblock::PLACED), "").expect("note");
        assert!(sets.shared());
        std::fs::remove_dir_all(&d).expect("clean");
    }

    #[test]
    fn requests_match_what_the_unit_accepts() {
        let r = request(&[
            Change {
                net: net("203.0.113.7"),
                secs: 14_400,
            },
            Change {
                net: net("2001:db8:1:2::/64"),
                secs: 0,
            },
        ])
        .expect("req");
        assert_eq!(r, "v2\nip 203.0.113.7 14400\nip6 2001:db8:1:2::/64 0\n");
        for secs in [1, 59, MAX_SECS + 1] {
            let c = Change {
                net: net("203.0.113.7"),
                secs,
            };
            assert!(request(&[c]).is_err(), "{secs}");
        }
        // Even the longest addresses fit in what the unit reads.
        let c = Change {
            net: Net::Ip(
                "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"
                    .parse()
                    .expect("ip"),
            ),
            secs: MAX_SECS,
        };
        assert!(request(&vec![c; MAX_CHANGES]).is_ok());
        assert!(request(&vec![c; MAX_CHANGES + 1]).is_err());
        let script = include_str!("../../../examples/host-checks/firewall-ban");
        assert!(script.contains("head -c 32768") && script.contains("(/64)?"));
        assert!(script.contains("604800") && script.contains("= 6 ]"));
        assert!(script.contains("'v2 [0-9a-f]{32}'") && script.contains("last=$tag"));
    }

    /// As the unit wrote it on nftables 1.x, with one address wrapped to its own line.
    const RAW: &str = "### rules 6
### v4
table inet palisade_ban {
\tset v4 {
\t\ttype ipv4_addr
\t\tflags timeout
\t\telements = { 203.0.113.8 timeout 4h expires 3h59m59s920ms,
\t\t\t     198.51.100.2 timeout 10m expires 55s4ms, 192.0.2.1 }
\t}
}
### v6
table inet palisade_ban {
\tset v6 {
\t\ttype ipv6_addr
\t\tflags timeout
\t}
}
### v6net
table inet palisade_ban {
\tset v6net {
\t\ttype ipv6_addr
\t\tflags timeout
\t\telements = { 2001:db8:1:2:: timeout 7d expires 6d23h59m59s940ms }
\t}
}
### end
";

    #[test]
    fn listings_are_read_whole_or_not_at_all() {
        let l = parse_listing(RAW).expect("listing");
        assert!(l.rules_ok);
        let h = |n: &str, left| Held { net: net(n), left };
        assert_eq!(
            l.held,
            vec![
                h("203.0.113.8", Some(4 * 3600 - 1)),
                h("198.51.100.2", Some(55)),
                h("192.0.2.1", None),
                h("2001:db8:1:2::/64", Some(7 * 86_400 - 1)),
            ]
        );
        let none = parse_listing("### rules 0\n### v4\n### v6\n### v6net\n### end\n").expect("ok");
        assert!(!none.rules_ok && none.held.is_empty());
        assert!(parse_listing("").is_err());
        assert!(parse_listing(&RAW[..RAW.len() - 8]).is_err());
        assert!(parse_listing(&RAW[..300]).is_err());
        assert!(parse_listing("### v4\n### end\n").is_err());
        assert!(parse_listing(&RAW.replace("203.0.113.8", "nonsense")).is_err());
        assert!(parse_listing(&RAW.replace("55s4ms", "soon")).is_err());
    }

    #[test]
    fn plans_repair_only_what_differs() {
        let l = Listing {
            rules_ok: true,
            held: vec![
                Held {
                    net: net("203.0.113.1"),
                    left: Some(3590),
                },
                Held {
                    net: net("203.0.113.2"),
                    left: Some(600_000),
                },
                Held {
                    net: net("203.0.113.3"),
                    left: Some(5000),
                },
                Held {
                    net: net("203.0.113.4"),
                    left: Some(30),
                },
                Held {
                    net: net("203.0.113.5"),
                    left: None,
                },
            ],
        };
        let want = HashMap::from([
            (net("203.0.113.1"), 3600),
            (net("203.0.113.2"), 3600),
            (net("2001:db8::/64"), 7200),
            (net("203.0.113.9"), 20),
        ]);
        let (c, d) = plan(&want, &l);
        let ch = |n: &str, secs| Change { net: net(n), secs };
        assert_eq!(
            c,
            vec![
                ch("203.0.113.3", 0),
                ch("203.0.113.5", 0),
                ch("203.0.113.2", 3600),
                ch("2001:db8::/64", 7200),
            ]
        );
        assert_eq!(d.missing, vec![net("2001:db8::/64")]);
        assert_eq!(d.extra, vec![net("203.0.113.3"), net("203.0.113.5")]);
        assert_eq!(d.retimed, vec![net("203.0.113.2")]);
        assert_eq!(
            d.summary(),
            "1 missing, 2 unknown, 1 with the wrong time left"
        );
        // A host that never blocked anything has not drifted.
        assert!(plan(&HashMap::new(), &Listing::default()).1.is_empty());
    }

    #[tokio::test]
    async fn reconcile_restores_a_flushed_set() {
        let host = Fake::default();
        let want = HashMap::from([(net("203.0.113.1"), 3600), (net("2001:db8::/64"), 7200)]);
        let (l, d) = reconcile(&want, &host).await.expect("first");
        assert_eq!((l.held.len(), d.missing.len()), (2, 2));
        let (_, d) = reconcile(&want, &host).await.expect("again");
        assert!(d.is_empty(), "{d:?}");
        host.0.lock().expect("lock").held.clear();
        let (l, d) = reconcile(&want, &host).await.expect("flushed");
        assert_eq!((l.held.len(), d.missing.len()), (2, 2));
        let (l, _) = reconcile(&HashMap::new(), &host).await.expect("lift");
        assert!(l.held.is_empty());
    }
}
