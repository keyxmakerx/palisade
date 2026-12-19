//! Hard limits, so a flood costs the decoy and never the host.
//!
//! The container itself is capped at 0.25 CPU and 128 MB; these limits keep
//! decoyd inside that: connections, slow (held) responses, request rate per
//! address and a daily egress budget. Past a limit the decoy answers fast and
//! short, or closes the connection; it never queues.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const MAX_CONNS: usize = 256;
pub const PER_IP: u32 = 4;
pub const SLOW: usize = 64;
pub const CONN_TIMEOUT: Duration = Duration::from_secs(120);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const LOGIN_BODY: usize = 16 * 1024;
pub const MAX_PAGE: usize = 64 * 1024;
pub const DAILY_EGRESS: u64 = 2 * 1024 * 1024 * 1024;
/// Requests per second per address, and the burst allowed above it.
const RATE: f64 = 5.0;
const BURST: f64 = 20.0;
/// Failed sign-ins before the soft lockout, and how long it lasts.
pub const LOCK_AFTER: usize = 5;
pub const LOCK_FOR: Duration = Duration::from_secs(15 * 60);
/// Unknown paths from one address in [`SCAN_WINDOW`] that make a "scan" event.
pub const SCAN_MISSES: u32 = 10;
const SCAN_WINDOW: Duration = Duration::from_secs(600);
/// Addresses remembered at most; the stalest are forgotten first.
const MAX_VISITORS: usize = 10_000;

#[derive(Debug)]
struct Visitor {
    tokens: f64,
    seen: Instant,
    fails: Vec<Instant>,
    misses: u32,
    misses_since: Instant,
    fast: u8,
}

impl Visitor {
    fn new(now: Instant) -> Self {
        Self {
            tokens: BURST,
            seen: now,
            fails: Vec::new(),
            misses: 0,
            misses_since: now,
            fast: 0,
        }
    }
}

pub struct Limits {
    conns: Arc<Semaphore>,
    slow: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, u32>>>,
    egress: Mutex<(i64, u64)>,
    visitors: Mutex<HashMap<IpAddr, Visitor>>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            conns: Arc::new(Semaphore::new(MAX_CONNS)),
            slow: Arc::new(Semaphore::new(SLOW)),
            per_ip: Arc::default(),
            egress: Mutex::new((0, 0)),
            visitors: Mutex::default(),
        }
    }
}

/// One open connection; frees its slot when dropped.
pub struct Conn {
    _permit: OwnedSemaphorePermit,
    ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, u32>>>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let mut g = self.per_ip.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = g.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.remove(&self.ip);
            }
        }
    }
}

/// What the rate check says about one request.
#[derive(Debug, PartialEq, Eq)]
pub enum Pace {
    Go,
    /// Over the rate: answer after this long (the tarpit gets slower, not louder).
    Slow(Duration),
}

impl Limits {
    /// A slot for a new connection from `ip`, or None: close it at once.
    pub fn enter(&self, ip: IpAddr) -> Option<Conn> {
        let permit = self.conns.clone().try_acquire_owned().ok()?;
        let mut g = self.per_ip.lock().unwrap_or_else(|p| p.into_inner());
        let n = g.entry(ip).or_insert(0);
        if *n >= PER_IP {
            return None;
        }
        *n += 1;
        Some(Conn {
            _permit: permit,
            ip,
            per_ip: self.per_ip.clone(),
        })
    }

    /// A slot to hold a response open, or None: answer fast instead.
    pub fn slow(&self) -> Option<OwnedSemaphorePermit> {
        self.slow.clone().try_acquire_owned().ok()
    }

    fn visitor<T>(&self, ip: IpAddr, f: impl FnOnce(&mut Visitor, Instant) -> T) -> T {
        let now = Instant::now();
        let mut g = self.visitors.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() >= MAX_VISITORS && !g.contains_key(&ip) {
            let cut = now.checked_sub(Duration::from_secs(900)).unwrap_or(now);
            g.retain(|_, v| v.seen > cut);
            if g.len() >= MAX_VISITORS {
                // Still full: forget the stalest tenth.
                let mut ages: Vec<Instant> = g.values().map(|v| v.seen).collect();
                ages.sort();
                let cut = ages[ages.len() / 10];
                g.retain(|_, v| v.seen > cut);
            }
        }
        let v = g.entry(ip).or_insert_with(|| Visitor::new(now));
        f(v, now)
    }

    /// Count a request against `ip`'s rate. Also notes whether it came fast.
    pub fn pace(&self, ip: IpAddr) -> (Pace, bool) {
        self.visitor(ip, |v, now| {
            let gap = now.duration_since(v.seen);
            // Replies under 2 s apart, several in a row: a tag for "likely automated".
            if gap < Duration::from_secs(2) {
                v.fast = v.fast.saturating_add(1);
            } else {
                v.fast = 0;
            }
            v.tokens = (v.tokens + gap.as_secs_f64() * RATE).min(BURST);
            v.seen = now;
            let fast = v.fast >= 3;
            if v.tokens >= 1.0 {
                v.tokens -= 1.0;
                (Pace::Go, fast)
            } else {
                // Deeper in debt, longer wait: 1 s up to 8 s.
                let debt = (1.0 - v.tokens).min(8.0);
                v.tokens -= 1.0;
                v.tokens = v.tokens.max(-8.0);
                (Pace::Slow(Duration::from_secs_f64(1.0 + debt)), fast)
            }
        })
    }

    /// Failed sign-ins from `ip` within the lockout window.
    pub fn fails(&self, ip: IpAddr) -> usize {
        self.visitor(ip, |v, now| {
            v.fails.retain(|t| now.duration_since(*t) < LOCK_FOR);
            v.fails.len()
        })
    }

    pub fn fail(&self, ip: IpAddr) {
        self.visitor(ip, |v, now| {
            v.fails.retain(|t| now.duration_since(*t) < LOCK_FOR);
            if v.fails.len() < 32 {
                v.fails.push(now);
            }
        });
    }

    /// Count an unknown path; true exactly when this one makes the address a scanner.
    pub fn miss(&self, ip: IpAddr) -> bool {
        self.visitor(ip, |v, now| {
            if now.duration_since(v.misses_since) > SCAN_WINDOW {
                v.misses = 0;
                v.misses_since = now;
            }
            v.misses = v.misses.saturating_add(1);
            v.misses == SCAN_MISSES
        })
    }

    /// Spend `bytes` of today's egress; false when the budget is gone.
    pub fn spend(&self, day: i64, bytes: u64) -> bool {
        let mut g = self.egress.lock().unwrap_or_else(|p| p.into_inner());
        if g.0 != day {
            *g = (day, 0);
        }
        if g.1.saturating_add(bytes) > DAILY_EGRESS {
            return false;
        }
        g.1 += bytes;
        true
    }
}

/// True for addresses on the inside: private, CGNAT and mesh VPN ranges,
/// link-local and loopback. With exposure "lan" nothing else gets an answer.
pub fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                // 100.64.0.0/10: CGNAT, and Tailscale's addresses.
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback()
                // fc00::/7 unique local (also most mesh VPNs), fe80::/10 link-local.
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// What the listener does with a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Yes,
    /// LAN only and the peer is outside it.
    Outside,
    /// LAN only and the peer is the container's own gateway: a proxy or
    /// port forwarder (rootless Docker, Podman, docker-proxy, a reverse
    /// proxy) hides the real address, so LAN-only can't be told apart.
    Hidden,
}

/// Fail closed: in LAN mode a peer that is the default gateway is refused,
/// because every client looks like that address when sources are hidden.
pub fn admit(internet: bool, ip: IpAddr, gateways: &[IpAddr]) -> Admit {
    if internet {
        return Admit::Yes;
    }
    let ip = ip.to_canonical();
    if gateways.contains(&ip) {
        return Admit::Hidden;
    }
    if is_local(ip) {
        Admit::Yes
    } else {
        Admit::Outside
    }
}

/// Default gateways from `/proc/net/route` and `/proc/net/ipv6_route`.
pub fn gateways() -> Vec<IpAddr> {
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let mut out = parse_route(&v4);
    out.extend(parse_ipv6_route(&v6));
    out
}

/// IPv4 default routes: destination 00000000, gateway in little-endian hex.
pub fn parse_route(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            continue;
        }
        if let Ok(g) = u32::from_str_radix(f[2], 16)
            && g != 0
        {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(g.to_le_bytes()));
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// IPv6 default routes (::/0) with a non-zero next hop.
pub fn parse_ipv6_route(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 || f[0].len() != 32 || f[4].len() != 32 {
            continue;
        }
        if f[0].bytes().any(|b| b != b'0') || f[1] != "00" {
            continue;
        }
        let Ok(n) = u128::from_str_radix(f[4], 16) else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let ip = IpAddr::V6(std::net::Ipv6Addr::from(n));
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn lan_filter() {
        for a in [
            "10.1.2.3",
            "192.168.1.9",
            "172.20.0.1",
            "100.82.0.5",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fd7a:115c:a1e0::1",
            "fe80::1",
            "::ffff:192.168.0.2",
        ] {
            assert!(is_local(ip(a)), "{a}");
        }
        for a in [
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "2001:db8::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(!is_local(ip(a)), "{a}");
        }
    }

    #[test]
    fn per_ip_cap_and_release() {
        let l = Limits::default();
        let a = ip("192.0.2.1");
        let held: Vec<_> = (0..PER_IP).map(|_| l.enter(a).expect("slot")).collect();
        assert!(l.enter(a).is_none());
        assert!(l.enter(ip("192.0.2.2")).is_some());
        drop(held);
        assert!(l.enter(a).is_some());
    }

    #[test]
    fn rate_goes_slow_after_the_burst() {
        let l = Limits::default();
        let a = ip("192.0.2.3");
        for _ in 0..BURST as usize {
            assert_eq!(l.pace(a).0, Pace::Go);
        }
        assert!(matches!(l.pace(a).0, Pace::Slow(_)));
    }

    #[test]
    fn scan_fires_once_and_budget_runs_out() {
        let l = Limits::default();
        let a = ip("192.0.2.4");
        let fired = (0..30).filter(|_| l.miss(a)).count();
        assert_eq!(fired, 1);
        assert!(l.spend(1, DAILY_EGRESS));
        assert!(!l.spend(1, 1));
        assert!(l.spend(2, 1));
        for _ in 0..LOCK_AFTER {
            l.fail(a);
        }
        assert_eq!(l.fails(a), LOCK_AFTER);
    }

    #[test]
    fn gateway_peers_are_refused_in_lan_mode() {
        let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\n\
eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n";
        let gw = parse_route(route);
        assert_eq!(gw, vec![ip("172.18.0.1")]);
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n";
        assert_eq!(parse_ipv6_route(v6), vec![ip("fd00::1")]);

        assert_eq!(admit(false, ip("172.18.0.1"), &gw), Admit::Hidden);
        assert_eq!(admit(false, ip("::ffff:172.18.0.1"), &gw), Admit::Hidden);
        assert_eq!(admit(false, ip("192.168.1.20"), &gw), Admit::Yes);
        assert_eq!(admit(false, ip("8.8.8.8"), &gw), Admit::Outside);
        assert_eq!(admit(true, ip("172.18.0.1"), &gw), Admit::Yes);
        assert_eq!(admit(true, ip("8.8.8.8"), &gw), Admit::Yes);
    }
}
