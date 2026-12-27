//! Outgoing alerts: plain JSON webhooks, Discord, Slack/Mattermost, ntfy and Gotify.
//! Every request is pinned to addresses checked against the SSRF policy,
//! redirects are off and the URL is never logged.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use reqwest::Url;
use serde::Serialize;
use tokio::sync::mpsc;

use crate::config::{Config, WebhookEvents};
use crate::db::jobs;

const QUEUE: usize = 100;
const WORKERS: usize = 2;
const ATTEMPTS: u32 = 3;
/// A test send waits at most this long.
pub const TEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Test sends per admin per minute.
const TESTS_PER_MINUTE: u32 = 5;
/// Most destinations one instance sends to.
pub const MAX_TARGETS: usize = 5;

/// What a webhook call reports. Field names follow the Java payload.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub event: &'static str,
    pub job_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub target: String,
    pub endpoint: String,
    pub submitted_by: Option<String>,
    pub verdict: String,
    pub found_viruses: Vec<String>,
    pub detections: BTreeMap<String, Vec<String>>,
    pub files_scanned: i64,
    pub file_errors: usize,
    pub error_code: Option<String>,
    pub error: Option<String>,
    pub finished_at: String,
}

impl Event {
    /// Detections, failures, unscannable files and anything that is not a plain finish.
    pub fn is_alert(&self) -> bool {
        self.event != "scan.finished" || self.verdict != jobs::OK || self.file_errors > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.bits)
    }
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (ip, bits) = match s.split_once('/') {
            Some((ip, b)) => (ip, Some(b)),
            None => (s, None),
        };
        let net: IpAddr = ip.parse().map_err(|_| format!("bad CIDR {s:?}"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b
                .parse::<u8>()
                .ok()
                .filter(|b| *b <= max)
                .ok_or_else(|| format!("bad CIDR {s:?}"))?,
            None => max,
        };
        Ok(Self { net, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, canonical(ip)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.bits))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }

    /// Whether the two ranges share any address.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        self.contains(other.net) || other.contains(self.net)
    }
}

/// Check one CIDR or address for the settings page.
pub fn parse_cidr(s: &str) -> Result<(), String> {
    Cidr::parse(s).map(|_| ())
}

/// IPv4-mapped IPv6 addresses are judged as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn v4_special(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || a.is_documentation()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn v6_special(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        // NAT64 well-known prefix: judge the embedded IPv4 address.
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0]
            && v4_special(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8)))
}

/// Cloud metadata services, refused even with WEBHOOK_ALLOW_PRIVATE.
fn metadata(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(a) => a == Ipv4Addr::new(169, 254, 169, 254),
        IpAddr::V6(a) => a == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    }
}

/// Which addresses destinations may reach. Clones share the same rules, so a
/// change on the Settings page reaches every destination already built with them.
#[derive(Debug, Clone)]
pub struct Policy(Arc<RwLock<Arc<Reach>>>);

#[derive(Debug)]
struct Reach {
    allow_private: bool,
    cidrs: Vec<Cidr>,
}

impl Reach {
    fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let cidrs = cfg
            .webhook_allowed_cidrs
            .iter()
            .filter(|c| !c.trim().is_empty())
            .map(|c| Cidr::parse(c))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow::anyhow!("WEBHOOK_ALLOWED_CIDRS: {e}"))?;
        Ok(Self {
            allow_private: cfg.webhook_allow_private,
            cidrs,
        })
    }

    fn permits(&self, ip: IpAddr) -> bool {
        if self.cidrs.iter().any(|c| c.contains(ip)) {
            return true;
        }
        let special = match canonical(ip) {
            IpAddr::V4(a) => v4_special(a),
            IpAddr::V6(a) => v6_special(a),
        };
        !special || (self.allow_private && !metadata(ip))
    }
}

impl Policy {
    /// WEBHOOK_ALLOWED_CIDRS and WEBHOOK_ALLOW_PRIVATE; they apply to every destination.
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        Ok(Self::of(Reach::from_config(cfg)?))
    }

    fn of(r: Reach) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(r))))
    }

    /// Public addresses only.
    pub(crate) fn strict() -> Self {
        Self::of(Reach {
            allow_private: false,
            cidrs: Vec::new(),
        })
    }

    /// Take over the rules in `cfg`, here and in every clone.
    fn update(&self, cfg: &Config) -> anyhow::Result<()> {
        let new = Arc::new(Reach::from_config(cfg)?);
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new;
        Ok(())
    }

    pub(crate) fn permits(&self, ip: IpAddr) -> bool {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .permits(ip)
    }
}

/// How a destination wants the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Discord,
    Slack,
    Ntfy,
    Gotify,
}

impl Format {
    pub const ALL: [Self; 5] = [
        Self::Json,
        Self::Discord,
        Self::Slack,
        Self::Ntfy,
        Self::Gotify,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Discord => "Discord",
            Self::Slack => "Slack / Mattermost",
            Self::Ntfy => "ntfy",
            Self::Gotify => "Gotify",
        }
    }

    /// The stored name, also the WEBHOOK_URL prefix.
    pub fn key(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Discord => "discord",
            Self::Slack => "slack",
            Self::Ntfy => "ntfy",
            Self::Gotify => "gotify",
        }
    }

    pub fn from_key(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "discord" => Some(Self::Discord),
            "slack" | "mattermost" => Some(Self::Slack),
            "ntfy" => Some(Self::Ntfy),
            "gotify" => Some(Self::Gotify),
            _ => None,
        }
    }

    /// Whether a separate bearer token makes sense (Discord and Slack URLs carry their own).
    pub fn takes_token(self) -> bool {
        matches!(self, Self::Json | Self::Ntfy | Self::Gotify)
    }
}

#[derive(Clone)]
pub struct Target {
    url: Url,
    format: Format,
    /// Sent as `Authorization: Bearer`; only set for destinations added in the UI.
    token: Option<String>,
    policy: Policy,
}

/// Never prints the URL or the token: both may be secrets.
impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("host", &self.url.host_str())
            .field("format", &self.format)
            .field("token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl Target {
    /// Every configured destination (none when unset); an error for a bad URL or CIDR.
    pub fn from_config(cfg: &Config) -> anyhow::Result<Vec<Self>> {
        Self::from_config_with(cfg, &Policy::from_config(cfg)?)
    }

    fn from_config_with(cfg: &Config, policy: &Policy) -> anyhow::Result<Vec<Self>> {
        let raw = match &cfg.webhook_url_file {
            Some(p) => std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("cannot read WEBHOOK_URL_FILE {}: {e}", p.display()))?
                .trim()
                .to_owned(),
            None => cfg
                .webhook_url
                .clone()
                .unwrap_or_default()
                .trim()
                .to_owned(),
        };
        let parts: Vec<&str> = raw
            .split([',', '\n'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() > MAX_TARGETS {
            anyhow::bail!("WEBHOOK_URL: at most {MAX_TARGETS} destinations");
        }
        parts
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Self::parse(p, policy.clone())
                    .map_err(|e| anyhow::anyhow!("WEBHOOK_URL destination {}: {e}", i + 1))
            })
            .collect()
    }

    /// `https://…` (JSON, or Discord by host), or `ntfy+`, `gotify+`, `slack+`, `json+` in front.
    fn parse(raw: &str, policy: Policy) -> anyhow::Result<Self> {
        let (forced, rest) = match raw.split_once('+') {
            Some((p, rest)) if rest.starts_with("http") && !p.contains(':') => {
                let f = Format::from_key(p).ok_or_else(|| {
                    anyhow::anyhow!("unknown prefix; use ntfy+, gotify+, slack+ or json+")
                })?;
                (Some(f), rest)
            }
            _ => (None, raw),
        };
        Self::build(forced, rest, None, policy)
    }

    /// A destination from its parts. `format` None picks Discord by host, else JSON.
    pub fn build(
        forced: Option<Format>,
        raw: &str,
        token: Option<String>,
        policy: Policy,
    ) -> anyhow::Result<Self> {
        // The URL may hold a token, so errors never quote it.
        let url = Url::parse(raw.trim()).map_err(|_| anyhow::anyhow!("not a valid URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            anyhow::bail!("must be an http or https URL with a host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            anyhow::bail!("must not contain credentials");
        }
        let discord = matches!(
            url.host_str(),
            Some("discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com")
        ) && url.path().starts_with("/api/webhooks/");
        let format = forced.unwrap_or(if discord {
            Format::Discord
        } else {
            Format::Json
        });
        if let Some(t) = &token {
            if !format.takes_token() {
                anyhow::bail!(
                    "Discord and Slack URLs carry their own secret; leave the token empty"
                );
            }
            if t.is_empty() || t.len() > 1024 || !t.bytes().all(|b| b.is_ascii_graphic()) {
                anyhow::bail!("the token must be 1 to 1024 visible ASCII characters, no spaces");
            }
        }
        if format == Format::Ntfy
            && url
                .path_segments()
                .and_then(|mut s| s.next_back())
                .is_none_or(str::is_empty)
        {
            anyhow::bail!("an ntfy URL ends with the topic, e.g. ntfy+https://ntfy.sh/my-topic");
        }
        if format == Format::Gotify
            && token.is_none()
            && !url.query_pairs().any(|(k, _)| k == "token")
        {
            anyhow::bail!("a Gotify URL needs ?token=<app token>");
        }
        Ok(Self {
            url,
            format,
            token,
            policy,
        })
    }

    /// Follow `policy` (and its later changes) instead of the one it was built with.
    pub fn follow(&mut self, policy: &Policy) {
        self.policy = policy.clone();
    }

    pub fn host(&self) -> String {
        self.url.host_str().unwrap_or("").to_owned()
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Resolve the host and apply the address policy, as every send does.
    pub async fn check_addrs(&self) -> Result<(), String> {
        self.addrs().await.map(|_| ())
    }

    /// Resolve and check every address; all must pass so DNS cannot mix in a private one.
    async fn addrs(&self) -> Result<Vec<SocketAddr>, String> {
        let port = self.url.port_or_known_default().unwrap_or(443);
        let addrs: Vec<SocketAddr> = match self.url.host() {
            Some(url::Host::Ipv4(a)) => vec![SocketAddr::new(IpAddr::V4(a), port)],
            Some(url::Host::Ipv6(a)) => vec![SocketAddr::new(IpAddr::V6(a), port)],
            Some(url::Host::Domain(d)) => {
                tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((d, port)))
                    .await
                    .map_err(|_| "DNS lookup timed out".to_owned())?
                    .map_err(|e| format!("DNS lookup failed: {e}"))?
                    .collect()
            }
            None => Vec::new(),
        };
        if addrs.is_empty() {
            return Err("host has no addresses".into());
        }
        if let Some(bad) = addrs.iter().find(|a| !self.policy.permits(a.ip())) {
            return Err(format!(
                "address {} is not allowed; add it to WEBHOOK_ALLOWED_CIDRS",
                bad.ip()
            ));
        }
        Ok(addrs)
    }

    /// Where to POST and what JSON to send.
    fn request(&self, e: &Event) -> (Url, serde_json::Value) {
        let sev = severity(e);
        match self.format {
            Format::Json => (
                self.url.clone(),
                serde_json::to_value(e).unwrap_or_default(),
            ),
            Format::Discord => (
                self.url.clone(),
                serde_json::json!({ "content": discord_text(e), "allowed_mentions": { "parse": [] } }),
            ),
            Format::Slack => (
                self.url.clone(),
                // Slack reads <…> as links and mentions, so escape as its docs require.
                serde_json::json!({ "text": discord_text(e)
                    .replace("**", "*")
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;") }),
            ),
            Format::Gotify => {
                let mut u = self.url.clone();
                u.set_path(&format!(
                    "{}/message",
                    self.url
                        .path()
                        .trim_end_matches('/')
                        .trim_end_matches("/message")
                ));
                (
                    u,
                    serde_json::json!({
                        "title": title(e),
                        "message": body_text(e),
                        "priority": gotify_priority(sev),
                        "extras": { "client::display": { "contentType": "text/markdown" } },
                    }),
                )
            }
            Format::Ntfy => {
                // JSON publishing goes to the server root with the topic in the body,
                // which keeps non-ASCII titles out of headers.
                let mut u = self.url.clone();
                let mut segs: Vec<String> = self
                    .url
                    .path_segments()
                    .map(|s| s.map(str::to_owned).collect())
                    .unwrap_or_default();
                let topic = segs.pop().unwrap_or_default();
                u.set_path(&format!("{}/", segs.join("/")));
                (
                    u,
                    serde_json::json!({
                        "topic": topic,
                        "title": title(e),
                        "message": body_text(e),
                        "priority": sev,
                        "tags": [tag(e)],
                        "markdown": true,
                    }),
                )
            }
        }
    }

    /// POST `e`, retrying server errors up to `attempts` times. Ok is the HTTP status.
    async fn deliver(&self, e: &Event, attempts: u32) -> Result<u16, String> {
        let (url, body) = self.request(e);
        self.post(url, &body, attempts).await
    }

    /// A client pinned to the checked addresses: no proxy, no redirects.
    async fn client(&self) -> Result<reqwest::Client, String> {
        let addrs = self.addrs().await?;
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("palisade/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(tls());
        if let Some(d) = self.url.domain() {
            b = b.resolve_to_addrs(d, &addrs);
        }
        b.build().map_err(|e| format!("client: {e}"))
    }

    /// GET the URL as it is, as push monitors (Healthchecks.io, Uptime Kuma) expect; one retry.
    pub async fn ping(&self) -> Result<u16, String> {
        let client = self.client().await?;
        let mut last = String::new();
        for attempt in 1..=2 {
            if attempt > 1 {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            match client.get(self.url.clone()).send().await {
                Ok(r) if r.status().is_success() => return Ok(r.status().as_u16()),
                Ok(r) => last = format!("HTTP {}", r.status().as_u16()),
                Err(err) => last = err.without_url().to_string(),
            }
        }
        Err(last)
    }

    /// POST `body` to `url` (pinned to checked addresses), with retries as above.
    async fn post(&self, url: Url, body: &serde_json::Value, attempts: u32) -> Result<u16, String> {
        let client = self.client().await?;
        let mut last = String::new();
        for attempt in 1..=attempts.max(1) {
            if attempt > 1 {
                tokio::time::sleep(Duration::from_secs(if attempt == 2 { 1 } else { 5 })).await;
            }
            let mut req = client.post(url.clone()).json(body);
            if let Some(t) = &self.token {
                req = req.bearer_auth(t);
            }
            match req.send().await {
                Ok(r) if r.status().is_success() => return Ok(r.status().as_u16()),
                Ok(r) => {
                    let s = r.status();
                    last = format!("HTTP {}", s.as_u16());
                    if !(s.is_server_error() || s.as_u16() == 429) {
                        break;
                    }
                }
                // Strip the URL from transport errors.
                Err(err) => last = err.without_url().to_string(),
            }
        }
        Err(last)
    }

    /// POST `body` to this destination's own URL once, with the same address checks
    /// and pinning (audit forwarding over OTLP).
    pub(crate) async fn post_json(&self, body: &serde_json::Value) -> Result<u16, String> {
        self.post(self.url.clone(), body, 1).await
    }

    /// One attempt, bounded by [`TEST_TIMEOUT`], for "Send test".
    async fn deliver_test(&self, e: &Event) -> Result<u16, String> {
        tokio::time::timeout(TEST_TIMEOUT, self.deliver(e, 1))
            .await
            .unwrap_or_else(|_| Err(format!("no answer within {} s", TEST_TIMEOUT.as_secs())))
    }
}

fn tls() -> rustls::ClientConfig {
    client_tls(None).unwrap_or_else(|_| client_tls_roots(webpki_roots_store()))
}

fn webpki_roots_store() -> rustls::RootCertStore {
    rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

fn client_tls_roots(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Client TLS with the public web roots plus an optional PEM bundle.
pub(crate) fn client_tls(
    extra_ca: Option<&std::path::Path>,
) -> anyhow::Result<rustls::ClientConfig> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = webpki_roots_store();
    if let Some(p) = extra_ca {
        let mut n = 0;
        for c in CertificateDer::pem_file_iter(p)
            .map_err(|e| anyhow::anyhow!("cannot read CA file {}: {e}", p.display()))?
        {
            let c = c.map_err(|e| anyhow::anyhow!("bad certificate in {}: {e}", p.display()))?;
            roots
                .add(c)
                .map_err(|e| anyhow::anyhow!("bad certificate in {}: {e}", p.display()))?;
            n += 1;
        }
        if n == 0 {
            anyhow::bail!("no certificates in {}", p.display());
        }
    }
    Ok(client_tls_roots(roots))
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// 1 (min) to 5 (urgent), on ntfy's scale.
fn severity(e: &Event) -> u8 {
    match (e.event, e.verdict.as_str()) {
        ("canary.tripped" | "honeytoken.tripped" | "incident.correlated", _) => 5,
        ("falco.alert", _) if matches!(e.kind.as_str(), "CRITICAL" | "ALERT" | "EMERGENCY") => 5,
        ("falco.alert" | "crowdsec.lapi_down" | "decoy.alert" | "response.blocked", _) => 4,
        ("response.breaker", _) => 5,
        ("crowdsec.lapi_up", _) => 2,
        (h, _) if h.starts_with("health.") => {
            if crate::health::is_problem(h) {
                4
            } else {
                2
            }
        }
        ("eicar.control_failed" | "integrity.findings", _) | (_, jobs::VIRUS_FOUND) => 4,
        ("test", _) | (_, jobs::ERROR) => 3,
        _ if e.file_errors > 0 => 3,
        _ => 2,
    }
}

fn gotify_priority(sev: u8) -> u8 {
    match sev {
        5 => 10,
        4 => 8,
        3 => 5,
        _ => 2,
    }
}

fn tag(e: &Event) -> &'static str {
    match severity(e) {
        5 => "rotating_light",
        4 => "biohazard",
        3 => "warning",
        _ => "white_check_mark",
    }
}

/// One line for a notification title.
fn title(e: &Event) -> String {
    let t = match (e.event, e.verdict.as_str()) {
        ("test", _) => "Test from palisade".to_owned(),
        ("canary.tripped", _) => format!("Canary file touched on {}", e.endpoint),
        ("honeytoken.tripped", _) => format!("Honeytoken from {} used", e.endpoint),
        ("decoy.alert", _) => format!("Decoy {}: {}", e.endpoint, e.target),
        ("response.blocked", _) => format!("Blocked {} automatically", e.target),
        ("response.breaker", _) => "Response engine paused itself".to_owned(),
        ("eicar.control_failed", _) => format!("EICAR check failed on {}", e.endpoint),
        ("falco.alert", _) => format!("Falco: {} on {}", e.target, e.endpoint),
        ("incident.correlated", _) => format!("Incident on {}", e.endpoint),
        ("crowdsec.lapi_down", _) => "CrowdSec LAPI unreachable".to_owned(),
        ("crowdsec.lapi_up", _) => "CrowdSec LAPI reachable again".to_owned(),
        (h, _) if h.starts_with("health.") => crate::health::title(e),
        ("integrity.findings", _) => format!(
            "{} found changes on {}",
            e.kind.to_ascii_lowercase(),
            e.endpoint
        ),
        (_, jobs::VIRUS_FOUND) if e.kind == crate::appscan::KIND => {
            format!("Malware found in a file from {}", e.target)
        }
        (_, jobs::VIRUS_FOUND) => format!("Malware found on {}", e.endpoint),
        (_, jobs::ERROR) => format!("Scan failed on {}", e.endpoint),
        _ => format!("Scan finished on {}", e.endpoint),
    };
    clip(
        &t.chars()
            .map(|c| if is_bidi_control(c) { '\u{FFFD}' } else { c })
            .collect::<String>(),
        120,
    )
}

/// The chat text without its first line, which the title already says.
fn body_text(e: &Event) -> String {
    let full = discord_text(e);
    match full.split_once('\n') {
        Some((_, rest)) if !rest.trim().is_empty() => rest.to_owned(),
        _ => full.replace("**", ""),
    }
}

/// Bidirectional overrides can make `evil\u{202E}fdp.exe` read as `evil.exe.pdf`.
pub fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn discord_text(e: &Event) -> String {
    let clean = |s: &str| {
        s.chars()
            .map(|c| if is_bidi_control(c) { '\u{FFFD}' } else { c })
            .collect::<String>()
            .replace('`', "'")
    };
    let head = match (e.event, e.verdict.as_str()) {
        ("test", _) => "Test message from palisade.".to_owned(),
        ("canary.tripped", _) => format!(
            "**Canary file touched** on `{}`: `{}` ({}). Someone may be inside.",
            clean(&e.endpoint),
            clean(&e.target),
            e.error.as_deref().unwrap_or("accessed")
        ),
        ("honeytoken.tripped", _) => format!(
            "**Honeytoken used**: `{}` planted on `{}`. Someone has secrets from that host. {}",
            clean(&e.target),
            clean(&e.endpoint),
            clean(e.error.as_deref().unwrap_or_default())
        ),
        ("decoy.alert", _) => format!(
            "**Decoy touched**: `{}`. {}",
            clean(&e.endpoint),
            clean(e.error.as_deref().unwrap_or_default())
        ),
        ("response.blocked", _) => format!(
            "**Blocked automatically**: `{}` on `{}`. {}",
            clean(&e.target),
            clean(&e.endpoint),
            clean(e.error.as_deref().unwrap_or_default())
        ),
        ("response.breaker", _) => format!(
            "**Response engine paused**: {} New trips get the Ban button only.",
            clean(e.error.as_deref().unwrap_or_default())
        ),
        ("eicar.control_failed", _) => format!(
            "**EICAR check failed** on `{}`: scan results cannot be trusted.",
            clean(&e.endpoint)
        ),
        ("incident.correlated", _) => format!(
            "**Incident** on `{}`: {} saw something. {}",
            clean(&e.endpoint),
            e.kind.to_ascii_lowercase().replace('+', " and "),
            clean(&e.target)
        ),
        ("crowdsec.lapi_down", _) => format!(
            "**CrowdSec LAPI unreachable** at `{}`: {}. Ban lists in Palisade are stale.",
            clean(&e.target),
            clean(e.error.as_deref().unwrap_or("no answer"))
        ),
        ("crowdsec.lapi_up", _) => format!(
            "**CrowdSec LAPI reachable again** at `{}`.",
            clean(&e.target)
        ),
        (h, _) if h.starts_with("health.") => format!(
            "**{}**\n{}",
            clean(&crate::health::title(e)),
            clean(e.error.as_deref().unwrap_or(""))
        ),
        ("falco.alert", _) => format!(
            "**Falco {}** on `{}`: {}",
            e.kind.to_ascii_lowercase(),
            clean(&e.endpoint),
            clean(&e.target)
        ),
        ("integrity.findings", _) => format!(
            "**{} found changes** on `{}`: {}",
            e.kind.to_ascii_lowercase(),
            clean(&e.endpoint),
            clean(&e.target)
        ),
        (_, jobs::VIRUS_FOUND) if e.kind == crate::appscan::KIND => format!(
            "**Malware found** in a file from app `{}` (clamd `{}`):",
            clean(&e.target),
            clean(&e.endpoint)
        ),
        (_, jobs::VIRUS_FOUND) => format!(
            "**Malware found** by `{}` ({} scan of `{}`):",
            clean(&e.endpoint),
            e.kind,
            clean(&e.target)
        ),
        (_, jobs::ERROR) => format!(
            "**Scan failed** on `{}` ({} scan of `{}`)",
            clean(&e.endpoint),
            e.kind,
            clean(&e.target)
        ),
        _ => format!(
            "Scan finished on `{}` ({} scan of `{}`): {}, {} file(s)",
            clean(&e.endpoint),
            e.kind,
            clean(&e.target),
            e.verdict,
            e.files_scanned
        ),
    };
    let mut lines = vec![head];
    for (path, sigs) in e.detections.iter().take(10) {
        lines.push(format!(
            "- `{}` in `{}`",
            clean(&sigs.join(", ")),
            clean(path)
        ));
    }
    if e.detections.len() > 10 {
        lines.push(format!("- and {} more", e.detections.len() - 10));
    }
    if e.file_errors > 0 {
        lines.push(format!(
            "{} file(s) could not be fully scanned.",
            e.file_errors
        ));
    }
    match &e.error {
        Some(m) if e.event == "integrity.findings" => {
            lines.extend(m.lines().map(|f| format!("- `{}`", clean(f))));
        }
        Some(m)
            if !matches!(
                e.event,
                "canary.tripped"
                    | "honeytoken.tripped"
                    | "decoy.alert"
                    | "crowdsec.lapi_down"
                    | "response.blocked"
                    | "response.breaker"
            ) && !e.event.starts_with("health.") =>
        {
            lines.push(format!("Reason: {}", clean(m)))
        }
        _ => {}
    }
    if !e.job_id.is_empty() {
        lines.push(format!("Job `{}`", e.job_id));
    }
    clip(&lines.join("\n"), 1900)
}

#[derive(Debug, Clone)]
pub struct Delivery {
    pub at: i64,
    pub ok: bool,
    pub detail: String,
}

/// What an event is about, for per-destination choices. Kinds this code does
/// not know (added later) count as health, so they are delivered by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// Finished scans: detections, failures and unscannable files (clean ones optional).
    Scans,
    /// Canary and honeytoken hits, Falco alerts, correlated incidents, file-integrity findings.
    Intrusion,
    /// Everything else: EICAR checks, CrowdSec, clamd and agent state.
    Health,
}

pub fn category(event: &str) -> Category {
    match event {
        "scan.finished" => Category::Scans,
        "canary.tripped"
        | "honeytoken.tripped"
        | "decoy.alert"
        | "response.blocked"
        | "response.breaker"
        | "falco.alert"
        | "incident.correlated"
        | "integrity.findings" => Category::Intrusion,
        _ => Category::Health,
    }
}

/// Which events one destination receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filter {
    pub scans: bool,
    /// Also scans that found nothing and had no errors (WEBHOOK_EVENTS=all).
    pub clean: bool,
    pub intrusion: bool,
    pub health: bool,
}

impl Filter {
    pub fn wants(&self, e: &Event) -> bool {
        match category(e.event) {
            _ if e.event == "test" => true,
            Category::Scans => self.scans && (self.clean || e.is_alert()),
            Category::Intrusion => self.intrusion,
            Category::Health => self.health,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// WEBHOOK_URL or WEBHOOK_URL_FILE: read-only in the UI.
    Env,
    /// Added in Settings > Integrations, stored sealed.
    Ui,
}

/// One place alerts go.
#[derive(Debug, Clone)]
pub struct Dest {
    /// `env-1`… for the environment, else the row id.
    pub id: String,
    pub name: String,
    pub source: Source,
    pub target: Target,
    pub filter: Filter,
    pub enabled: bool,
}

/// What the Settings page decides about notifications.
#[derive(Debug)]
struct Rules {
    events: WebhookEvents,
    /// Lower-case signature prefixes that never notify on their own.
    ignore: Vec<String>,
}

impl Rules {
    fn from_config(cfg: &Config) -> Self {
        Self {
            events: cfg.webhook_events,
            ignore: cfg
                .webhook_ignore_signatures
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }
}

/// Queues events for a small worker pool so scans never wait on the network.
pub struct Notifier {
    /// WEBHOOK_URL or WEBHOOK_URL_FILE is set: its destinations win and UI ones are not used.
    env_set: bool,
    env: Vec<Dest>,
    ui: RwLock<Arc<Vec<Dest>>>,
    /// UI rows that cannot be used, by id: why (never a secret).
    problems: RwLock<HashMap<String, String>>,
    policy: Policy,
    rules: RwLock<Arc<Rules>>,
    tx: mpsc::Sender<Event>,
    rx: Mutex<Option<mpsc::Receiver<Event>>>,
    last: Mutex<HashMap<String, Delivery>>,
    tests: crate::auth::ratelimit::RateLimit,
}

/// Whether the environment names alert destinations (an empty value does not count).
pub fn env_set(cfg: &Config) -> bool {
    cfg.webhook_url_file.is_some()
        || cfg
            .webhook_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
}

fn test_event() -> Event {
    Event {
        event: "test",
        job_id: String::new(),
        kind: "TEST".into(),
        target: String::new(),
        endpoint: String::new(),
        submitted_by: None,
        verdict: jobs::OK.into(),
        found_viruses: Vec::new(),
        detections: BTreeMap::new(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: None,
        finished_at: crate::timefmt::rfc3339(crate::db::now_ms()),
    }
}

impl Notifier {
    pub fn new(cfg: &Config) -> Self {
        let policy = Policy::from_config(cfg).unwrap_or_else(|_| Policy::strict());
        let targets = Target::from_config_with(cfg, &policy).unwrap_or_else(|e| {
            tracing::error!(event = "webhook.config_invalid", error = %e, "webhook disabled");
            Vec::new()
        });
        let var = if cfg.webhook_url_file.is_some() {
            "WEBHOOK_URL_FILE"
        } else {
            "WEBHOOK_URL"
        };
        let filter = Filter {
            scans: true,
            clean: false, // set from WEBHOOK_EVENTS in env_dests
            intrusion: true,
            health: true,
        };
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            env_set: env_set(cfg),
            env: targets
                .into_iter()
                .enumerate()
                .map(|(i, target)| Dest {
                    id: format!("env-{}", i + 1),
                    name: format!("{var} #{}", i + 1),
                    source: Source::Env,
                    target,
                    filter,
                    enabled: true,
                })
                .collect(),
            ui: RwLock::new(Arc::new(Vec::new())),
            problems: RwLock::default(),
            policy,
            rules: RwLock::new(Arc::new(Rules::from_config(cfg))),
            tx,
            rx: Mutex::new(Some(rx)),
            last: Mutex::default(),
            tests: crate::auth::ratelimit::RateLimit::new(
                TESTS_PER_MINUTE,
                Duration::from_secs(60),
            ),
        }
    }

    /// The environment sets the destinations; UI ones are kept but not used.
    pub fn env_set(&self) -> bool {
        self.env_set
    }

    pub fn env_dests(&self) -> Vec<Dest> {
        let clean = self.events() == WebhookEvents::All;
        let mut v = self.env.clone();
        for d in &mut v {
            d.filter.clean = clean;
        }
        v
    }

    fn rules(&self) -> Arc<Rules> {
        self.rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Take over the notification settings in `cfg`; queued events follow them too.
    pub fn reconfigure(&self, cfg: &Config) {
        if let Err(e) = self.policy.update(cfg) {
            tracing::error!(event = "webhook.config_invalid", error = %e, "keeping the current webhook networks");
        }
        *self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(Rules::from_config(cfg));
    }

    /// Every usable destination stored in the UI, enabled or not.
    pub fn ui_dests(&self) -> Arc<Vec<Dest>> {
        self.ui.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Why a stored destination cannot be used, if it cannot.
    pub fn problem(&self, id: &str) -> Option<String> {
        self.problems.read().ok().and_then(|g| g.get(id).cloned())
    }

    /// The address policy every destination is held to.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Where events go now: the environment's destinations when set, else the enabled UI ones.
    pub fn active(&self) -> Vec<Dest> {
        if self.env_set {
            return self.env_dests();
        }
        self.ui_dests()
            .iter()
            .filter(|d| d.enabled)
            .cloned()
            .collect()
    }

    /// Swap in the UI destinations (after a change); later events use them.
    pub fn set_ui(&self, dests: Vec<Dest>, problems: HashMap<String, String>) {
        if let Ok(mut g) = self.last.lock() {
            g.retain(|id, _| id.starts_with("env-") || dests.iter().any(|d| d.id == *id));
        }
        if let Ok(mut g) = self.ui.write() {
            *g = Arc::new(dests);
        }
        if let Ok(mut g) = self.problems.write() {
            *g = problems;
        }
    }

    pub fn targets(&self) -> Vec<Target> {
        self.active().into_iter().map(|d| d.target).collect()
    }

    /// Signature prefixes that never raise a notification on their own.
    pub fn ignored(&self) -> Vec<String> {
        self.rules().ignore.clone()
    }

    /// A detection whose every signature is on the ignore list, with nothing else wrong.
    fn muted(&self, e: &Event) -> bool {
        let rules = self.rules();
        e.event == "scan.finished"
            && e.verdict == jobs::VIRUS_FOUND
            && e.file_errors == 0
            && !e.found_viruses.is_empty()
            && e.found_viruses.iter().all(|v| {
                let v = v.to_ascii_lowercase();
                rules.ignore.iter().any(|p| v.starts_with(p.as_str()))
            })
    }

    pub fn events(&self) -> WebhookEvents {
        self.rules().events
    }

    /// The latest delivery to any destination.
    pub fn last(&self) -> Option<Delivery> {
        let ids: Vec<String> = self.active().into_iter().map(|d| d.id).collect();
        self.last.lock().ok().and_then(|g| {
            g.iter()
                .filter(|(id, _)| ids.contains(id))
                .map(|(_, d)| d)
                .max_by_key(|d| d.at)
                .cloned()
        })
    }

    /// The latest delivery per active destination, in the order of [`Self::targets`].
    pub fn last_each(&self) -> Vec<Option<Delivery>> {
        self.active().iter().map(|d| self.last_for(&d.id)).collect()
    }

    pub fn last_for(&self, id: &str) -> Option<Delivery> {
        self.last.lock().ok().and_then(|g| g.get(id).cloned())
    }

    pub fn notify(&self, e: Event) {
        if !self.active().iter().any(|d| d.filter.wants(&e)) {
            return;
        }
        if self.muted(&e) {
            tracing::info!(event = "webhook.muted", job_id = %e.job_id, "detection matches WEBHOOK_IGNORE_SIGNATURES; not sent");
            return;
        }
        if self.tx.try_send(e).is_err() {
            tracing::warn!(
                event = "webhook.dropped",
                "webhook queue full; event dropped"
            );
        }
    }

    /// The events waiting to be sent, taken out of the queue.
    #[cfg(test)]
    pub(crate) fn drain(&self) -> Vec<Event> {
        let mut g = self.rx.lock().expect("queue");
        let rx = g.as_mut().expect("no worker took the queue");
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    /// Count a test send for `who`; false when over the limit.
    pub fn allow_test(&self, who: &str) -> bool {
        self.tests.allow(who) && self.tests.allow("*all*")
    }

    /// Send a test event to every active destination now and report the result.
    pub async fn test(&self) -> Result<(), String> {
        let dests = self.active();
        if dests.is_empty() {
            return Err("No webhook is configured.".into());
        }
        let e = test_event();
        let mut errs = Vec::new();
        for d in &dests {
            let r = d.target.deliver_test(&e).await;
            self.record(d, &e, &r);
            if let Err(m) = r {
                errs.push(if dests.len() > 1 {
                    format!("{} ({}): {m}", d.target.host(), d.target.format.label())
                } else {
                    m
                });
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    /// Send a test event to one destination (active or not), once, within
    /// [`TEST_TIMEOUT`]. None when there is no such destination.
    pub async fn test_one(&self, id: &str) -> Option<(Dest, Result<u16, String>)> {
        let d = self
            .env_dests()
            .into_iter()
            .find(|d| d.id == id)
            .or_else(|| self.ui_dests().iter().find(|d| d.id == id).cloned())?;
        let e = test_event();
        let r = d.target.deliver_test(&e).await;
        self.record(&d, &e, &r);
        Some((d, r))
    }

    fn record(&self, d: &Dest, e: &Event, r: &Result<u16, String>) {
        self.record_as(d, e.event, &e.job_id, r);
    }

    fn record_as(&self, d: &Dest, event: &str, job_id: &str, r: &Result<u16, String>) {
        let host = d.target.host();
        match r {
            Ok(_) => {
                tracing::info!(event = "webhook.delivered", host = %host, webhook_event = event, job_id = %job_id, "webhook delivered");
            }
            Err(m) => {
                tracing::error!(event = "webhook.failed", host = %host, webhook_event = event, job_id = %job_id, reason = %m, "webhook delivery failed");
            }
        }
        let Ok(mut g) = self.last.lock() else { return };
        g.insert(
            d.id.clone(),
            Delivery {
                at: crate::db::now_ms(),
                ok: r.is_ok(),
                detail: match r {
                    Ok(s) => format!("HTTP {s}"),
                    Err(m) => m.clone(),
                },
            },
        );
    }
}

/// A stored row as a destination: opens the sealed URL and token and checks them.
pub fn ui_dest(
    sealer: &crate::auth::sealed::Sealer,
    policy: &Policy,
    r: &crate::db::alerts::AlertDest,
) -> Result<Dest, String> {
    use crate::db::alerts::{token_context, url_context};
    let url = sealer
        .open(&r.url_sealed, &url_context(&r.id))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("the stored URL cannot be decrypted (SECRET_KEY_FILE changed?)")?;
    let token = match &r.token_sealed {
        Some(t) => Some(
            sealer
                .open(t, &token_context(&r.id))
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or("the stored token cannot be decrypted (SECRET_KEY_FILE changed?)")?,
        ),
        None => None,
    };
    let format = Format::from_key(&r.format).ok_or("unknown kind")?;
    let target =
        Target::build(Some(format), &url, token, policy.clone()).map_err(|e| e.to_string())?;
    Ok(Dest {
        id: r.id.clone(),
        name: r.name.clone(),
        source: Source::Ui,
        target,
        filter: Filter {
            scans: r.send_scans,
            clean: r.send_clean,
            intrusion: r.send_intrusion,
            health: r.send_health,
        },
        enabled: r.enabled,
    })
}

/// Load the UI destinations from the database into the notifier. Runs at start
/// and after every change, so a change applies without a restart.
pub async fn reload(st: &crate::app::AppState) {
    let rows = match st.db.list_alert_dests().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(event = "webhook.reload_failed", error = %e, "cannot read alert destinations; keeping the current ones");
            return;
        }
    };
    let mut dests = Vec::new();
    let mut problems = HashMap::new();
    for r in &rows {
        match ui_dest(&st.sealer, st.notifier.policy(), r) {
            Ok(d) => dests.push(d),
            Err(m) => {
                tracing::error!(event = "webhook.dest_unusable", id = %r.id, host = %r.host, reason = %m, "alert destination skipped");
                problems.insert(r.id.clone(), m);
            }
        }
    }
    st.notifier.set_ui(dests, problems);
}

/// Start the delivery workers.
pub fn spawn(st: Arc<crate::app::AppState>) {
    let Some(rx) = st.notifier.rx.lock().ok().and_then(|mut g| g.take()) else {
        return;
    };
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    for _ in 0..WORKERS {
        let (st, rx) = (st.clone(), rx.clone());
        tokio::spawn(async move {
            loop {
                let Some(e) = rx.lock().await.recv().await else {
                    return;
                };
                // The destinations as they are now, so a change applies to queued events too.
                for d in st.notifier.active().iter().filter(|d| d.filter.wants(&e)) {
                    let r = d.target.deliver(&e, ATTEMPTS).await;
                    st.notifier.record(d, &e, &r);
                }
            }
        });
    }
}

/// A summary message (the weekly digest): its own text and JSON, sent through
/// the same destinations, address checks and retries as alerts.
#[derive(Debug, Clone)]
pub struct Summary {
    /// The log and `event` name, e.g. `digest.weekly`.
    pub event: &'static str,
    /// One line for a notification title.
    pub title: String,
    /// Chat text: a bold first line, then Markdown lines. Already cleaned.
    pub text: String,
    /// What JSON destinations get.
    pub json: serde_json::Value,
    /// 1 (min) to 5 (urgent), on ntfy's scale.
    pub severity: u8,
}

impl Summary {
    /// The text without its first line, which the title already says.
    fn body(&self) -> String {
        match self.text.split_once('\n') {
            Some((_, rest)) if !rest.trim().is_empty() => rest.to_owned(),
            _ => self.text.replace("**", ""),
        }
    }
}

impl Target {
    /// Where to POST a summary and what JSON to send, per destination kind.
    fn summary_request(&self, s: &Summary) -> (Url, serde_json::Value) {
        let text = clip(&s.text, 1900);
        let title = clip(
            &s.title
                .chars()
                .map(|c| if is_bidi_control(c) { '\u{FFFD}' } else { c })
                .collect::<String>(),
            120,
        );
        match self.format {
            Format::Json => (self.url.clone(), s.json.clone()),
            Format::Discord => (
                self.url.clone(),
                serde_json::json!({ "content": text, "allowed_mentions": { "parse": [] } }),
            ),
            Format::Slack => (
                self.url.clone(),
                serde_json::json!({ "text": text
                    .replace("**", "*")
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;") }),
            ),
            Format::Gotify => {
                let mut u = self.url.clone();
                u.set_path(&format!(
                    "{}/message",
                    self.url
                        .path()
                        .trim_end_matches('/')
                        .trim_end_matches("/message")
                ));
                (
                    u,
                    serde_json::json!({
                        "title": title,
                        "message": clip(&s.body(), 3900),
                        "priority": gotify_priority(s.severity),
                        "extras": { "client::display": { "contentType": "text/markdown" } },
                    }),
                )
            }
            Format::Ntfy => {
                let mut u = self.url.clone();
                let mut segs: Vec<String> = self
                    .url
                    .path_segments()
                    .map(|s| s.map(str::to_owned).collect())
                    .unwrap_or_default();
                let topic = segs.pop().unwrap_or_default();
                u.set_path(&format!("{}/", segs.join("/")));
                (
                    u,
                    serde_json::json!({
                        "topic": topic,
                        "title": title,
                        "message": clip(&s.body(), 3900),
                        "priority": s.severity,
                        "tags": ["bar_chart"],
                        "markdown": true,
                    }),
                )
            }
        }
    }

    /// Send a summary, retrying server errors up to `attempts` times.
    pub async fn deliver_summary(&self, s: &Summary, attempts: u32) -> Result<u16, String> {
        let (url, body) = self.summary_request(s);
        self.post(url, &body, attempts).await
    }
}

impl Notifier {
    /// Where summaries go now: active destinations that send service health.
    pub fn summary_dests(&self) -> Vec<Dest> {
        self.active()
            .into_iter()
            .filter(|d| d.filter.health)
            .collect()
    }

    /// Log a summary's delivery and show it as the destination's last delivery.
    pub fn record_summary(&self, d: &Dest, s: &Summary, r: &Result<u16, String>) {
        self.record_as(d, s.event, "", r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn policy(private: bool, cidrs: &[&str]) -> Policy {
        Policy::of(Reach {
            allow_private: private,
            cidrs: cidrs
                .iter()
                .map(|c| Cidr::parse(c).expect("cidr"))
                .collect(),
        })
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn blocks_private_ranges_by_default() {
        let p = policy(false, &[]);
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.82.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert!(!p.permits(ip(a)), "{a}");
        }
        for a in [
            "1.1.1.1",
            "162.159.135.232",
            "2606:4700::1111",
            "64:ff9b::101:101",
        ] {
            assert!(p.permits(ip(a)), "{a}");
        }
    }

    #[test]
    fn allowlist_and_private_switch() {
        let p = policy(false, &["100.82.0.0/16"]);
        assert!(p.permits(ip("100.82.4.5")));
        assert!(!p.permits(ip("100.83.0.1")));
        let p = policy(true, &[]);
        assert!(p.permits(ip("192.168.1.1")));
        assert!(!p.permits(ip("169.254.169.254")), "metadata stays blocked");
        let p = policy(false, &["169.254.169.254"]);
        assert!(p.permits(ip("169.254.169.254")), "explicit allow wins");
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope").is_err());
        assert!(
            Cidr::parse("0.0.0.0/0")
                .expect("all")
                .contains(ip("8.8.8.8"))
        );
    }

    #[test]
    fn discord_text_is_clipped_and_mention_safe() {
        let mut d = BTreeMap::new();
        for i in 0..50 {
            d.insert(
                format!("/data/{}/`x`", "a".repeat(80) + &i.to_string()),
                vec!["Eicar".into()],
            );
        }
        let e = Event {
            event: "scan.finished",
            job_id: "j".into(),
            kind: "PATH".into(),
            target: "/data".into(),
            endpoint: "default".into(),
            submitted_by: None,
            verdict: jobs::VIRUS_FOUND.into(),
            found_viruses: vec!["Eicar".into()],
            detections: d,
            files_scanned: 50,
            file_errors: 0,
            error_code: None,
            error: None,
            finished_at: String::new(),
        };
        assert!(e.is_alert());
        let t = discord_text(&e);
        assert!(t.chars().count() <= 1900);
        assert!(t.contains("and 40 more"));
        assert!(!t.contains("`x`"));
    }

    fn hit(sigs: &[&str]) -> Event {
        let mut d = BTreeMap::new();
        d.insert(
            "/data/tv/x.mkv".to_owned(),
            sigs.iter().map(|s| (*s).to_owned()).collect(),
        );
        Event {
            event: "scan.finished",
            job_id: "j".into(),
            kind: "WATCH".into(),
            target: "/data/tv/x.mkv".into(),
            endpoint: "nas".into(),
            submitted_by: None,
            verdict: jobs::VIRUS_FOUND.into(),
            found_viruses: sigs.iter().map(|s| (*s).to_owned()).collect(),
            detections: d,
            files_scanned: 1,
            file_errors: 0,
            error_code: None,
            error: None,
            finished_at: String::new(),
        }
    }

    #[test]
    fn app_detections_name_the_app() {
        let mut e = hit(&["Eicar-Test-Signature"]);
        e.kind = crate::appscan::KIND.into();
        e.target = "Nextcloud".into();
        assert_eq!(title(&e), "Malware found in a file from Nextcloud");
        assert!(discord_text(&e).contains("from app `Nextcloud`"));
        assert_eq!(severity(&e), 4);
    }

    fn target(raw: &str) -> anyhow::Result<Target> {
        Target::parse(raw, policy(false, &[]))
    }

    #[test]
    fn formats_from_prefix_and_host() {
        assert_eq!(
            target("https://hooks.example/x").expect("t").format,
            Format::Json
        );
        assert_eq!(
            target("https://discord.com/api/webhooks/1/abc")
                .expect("t")
                .format,
            Format::Discord
        );
        assert_eq!(
            target("ntfy+https://ntfy.sh/alerts").expect("t").format,
            Format::Ntfy
        );
        assert_eq!(
            target("slack+https://chat.example/hooks/x")
                .expect("t")
                .format,
            Format::Slack
        );
        assert!(target("ntfy+https://ntfy.sh/").is_err(), "topic needed");
        assert!(target("gotify+https://g.example/").is_err(), "token needed");
        assert!(target("smtp+https://x.example/").is_err());
        let err = target("gotify+https://u:secret@g.example/?token=t").expect_err("creds");
        assert!(!err.to_string().contains("secret"));
    }

    #[test]
    fn ntfy_and_gotify_requests() {
        let e = hit(&["Win.Trojan.Agent"]);
        let (u, b) = target("ntfy+https://ntfy.example/sub/alerts?auth=abc")
            .expect("t")
            .request(&e);
        assert_eq!(u.as_str(), "https://ntfy.example/sub/?auth=abc");
        assert_eq!(b["topic"], "alerts");
        assert_eq!(b["priority"], 4);
        assert_eq!(b["title"], "Malware found on nas");
        assert!(
            b["message"]
                .as_str()
                .is_some_and(|m| m.contains("Win.Trojan.Agent"))
        );
        let (u, b) = target("gotify+https://g.example/?token=t")
            .expect("t")
            .request(&e);
        assert_eq!(u.as_str(), "https://g.example/message?token=t");
        assert_eq!(b["priority"], 8);
        let (_, b) = target("slack+https://chat.example/h")
            .expect("t")
            .request(&hit(&["<!channel>"]));
        assert!(
            b["text"]
                .as_str()
                .is_some_and(|t| !t.contains("<!channel>"))
        );
        let (_, b) = target("slack+https://chat.example/h")
            .expect("t")
            .request(&e);
        assert!(
            b["text"]
                .as_str()
                .is_some_and(|t| t.starts_with("*Malware found*"))
        );
    }

    #[test]
    fn ignored_signatures_mute_only_pure_matches() {
        let cfg = crate::config::Cli::try_parse_from([
            "palisade",
            "--webhook-url",
            "https://hooks.example/x",
            "--webhook-ignore-signatures",
            "PUA.,Heuristics.Encrypted",
        ])
        .expect("parse")
        .config;
        let n = Notifier::new(&cfg);
        assert!(n.muted(&hit(&["PUA.Win.Packer"])));
        assert!(n.muted(&hit(&["pua.x", "Heuristics.Encrypted.Zip"])));
        assert!(!n.muted(&hit(&["PUA.Win.Packer", "Win.Trojan.Agent"])));
        let mut failed = hit(&["PUA.Win.Packer"]);
        failed.file_errors = 1;
        assert!(!n.muted(&failed));
    }

    #[test]
    fn several_destinations_capped() {
        let parse = |u: &str| {
            let c = crate::config::Cli::try_parse_from(["palisade", "--webhook-url", u])
                .expect("parse")
                .config;
            Target::from_config(&c)
        };
        let two = parse("https://a.example/x, ntfy+https://ntfy.sh/t").expect("two");
        assert_eq!(two.len(), 2);
        assert!(parse(&["https://a.example/x"; 6].join(",")).is_err());
        assert!(parse("").expect("none").is_empty());
    }

    #[test]
    fn unknown_event_kinds_count_as_health_and_are_delivered() {
        let all = Filter {
            scans: true,
            clean: false,
            intrusion: true,
            health: true,
        };
        let mut e = hit(&["Eicar"]);
        assert!(all.wants(&e));
        e.event = "agent.offline";
        assert_eq!(category(e.event), Category::Health);
        assert!(all.wants(&e), "a kind added later is delivered by default");
        let no_health = Filter {
            health: false,
            ..all
        };
        assert!(!no_health.wants(&e));
        e.event = "canary.tripped";
        assert!(no_health.wants(&e));
        let mut clean = hit(&[]);
        clean.verdict = jobs::OK.into();
        clean.found_viruses.clear();
        clean.detections.clear();
        assert!(!all.wants(&clean));
        assert!(Filter { clean: true, ..all }.wants(&clean));
        clean.event = "test";
        let none = Filter {
            scans: false,
            clean: false,
            intrusion: false,
            health: false,
        };
        assert!(none.wants(&clean), "a test always goes out");
    }

    #[test]
    fn env_destinations_keep_webhook_events_semantics() {
        let cfg = crate::config::Cli::try_parse_from([
            "palisade",
            "--webhook-url",
            "https://hooks.example/x",
        ])
        .expect("parse")
        .config;
        let n = Notifier::new(&cfg);
        assert!(n.env_set());
        let d = &n.active()[0];
        assert_eq!(d.source, Source::Env);
        assert!(!d.filter.clean, "alerts only by default");
        let mut clean = hit(&[]);
        clean.verdict = jobs::OK.into();
        clean.found_viruses.clear();
        clean.detections.clear();
        assert!(!d.filter.wants(&clean));
        // An empty WEBHOOK_URL is not "set".
        let cfg = crate::config::Cli::try_parse_from(["palisade", "--webhook-url", " "])
            .expect("parse")
            .config;
        assert!(!env_set(&cfg));
    }

    #[test]
    fn tokens_are_checked_and_never_printed() {
        let p = policy(false, &[]);
        let t = Target::build(
            Some(Format::Ntfy),
            "https://ntfy.example/alerts",
            Some("tk_abc".into()),
            p.clone(),
        )
        .expect("ntfy with token");
        let dbg = format!("{t:?}");
        assert!(!dbg.contains("tk_abc") && !dbg.contains("alerts"), "{dbg}");
        assert!(
            Target::build(
                Some(Format::Gotify),
                "https://g.example/",
                Some("t".into()),
                p.clone()
            )
            .is_ok(),
            "a token stands in for ?token="
        );
        for bad in ["", "has space", "line\nbreak"] {
            assert!(
                Target::build(
                    Some(Format::Json),
                    "https://h.example/",
                    Some(bad.into()),
                    p.clone()
                )
                .is_err(),
                "{bad:?}"
            );
        }
        assert!(
            Target::build(
                Some(Format::Slack),
                "https://chat.example/h",
                Some("t".into()),
                p
            )
            .is_err()
        );
        for f in Format::ALL {
            assert_eq!(Format::from_key(f.key()), Some(f));
        }
    }
}
