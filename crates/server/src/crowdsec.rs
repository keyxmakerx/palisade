//! CrowdSec console. Palisade signs in to a Local API as a watcher (a machine
//! added with `cscli machines add`, or one it registered itself from the Connect
//! page), keeps the last week of alerts and every active decision in memory, and
//! adds or removes bans when an admin asks. Alerts and decisions are never stored,
//! so a restart re-reads the LAPI.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde_json::{Value, json};

use crate::app::AppState;
use crate::config::Config;
use crate::webhook::Event;

/// Alerts kept in memory at most; the oldest go first.
pub const MAX_ALERTS: usize = 20_000;
/// Event metadata pairs kept per alert.
const MAX_META: usize = 40;
const TICK: Duration = Duration::from_secs(60);
/// A full re-read drops alerts deleted on the LAPI side.
const FULL_EVERY: u32 = 60;
/// Failed refreshes in a row before the LAPI counts as down.
const DOWN_AFTER: u32 = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub id: i64,
    pub alert_id: i64,
    pub origin: String,
    /// ban, captcha, throttle...
    pub kind: String,
    pub scope: String,
    pub value: String,
    pub scenario: String,
    /// Unix ms when it ends.
    pub until: i64,
    pub simulated: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Alert {
    pub id: i64,
    pub created_at: i64,
    pub scenario: String,
    pub message: String,
    /// The watcher that raised it, usually the host name.
    pub machine: String,
    pub events: i64,
    pub simulated: bool,
    pub scope: String,
    pub value: String,
    pub as_name: String,
    pub as_number: String,
    pub country: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub decisions: Vec<Decision>,
    pub meta: Vec<(String, String)>,
}

impl Alert {
    /// Where it came from: an IP, a range, or whatever the scope names.
    pub fn source(&self) -> &str {
        &self.value
    }

    /// Whether a CrowdSec machine saw this. A ban Palisade added is an alert too, told by its
    /// scenario, as Palisade may sign in as a machine that also watches. A blocklist has no machine.
    pub fn seen_by_machine(&self) -> bool {
        real_machine(&self.machine) && !by_palisade(&self.scenario)
    }
}

/// CrowdSec writes "N/A" as the machine of an alert that belongs to none.
pub fn real_machine(name: &str) -> bool {
    !name.is_empty() && name != "N/A"
}

/// Whether a scenario is one [`CrowdSec::ban`] wrote.
fn by_palisade(scenario: &str) -> bool {
    scenario.starts_with("manual '") && scenario.contains("' from Palisade user ")
}

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub configured: bool,
    pub up: bool,
    pub last_ok: Option<i64>,
    pub error: Option<String>,
    pub read_only: bool,
    pub url: String,
    /// Show admins the one-time "bans are read-only now" notice.
    pub notice: bool,
    /// The name Palisade signs in with.
    pub machine: String,
    /// Registered, but nobody ran `cscli machines validate` for it yet.
    pub waiting: bool,
}

#[derive(Default)]
struct Snapshot {
    alerts: BTreeMap<i64, Alert>,
    /// Active decisions by id, from the last active-decisions read.
    active: BTreeMap<i64, Decision>,
    status: Status,
    failures: u32,
    /// Whether "down" was already logged and notified.
    told_down: bool,
}

struct Lapi {
    base: url::Url,
    machine: String,
    password: String,
    include_capi: bool,
    lookback_h: u32,
    client: reqwest::Client,
    /// The session, and when it ends.
    token: Mutex<Option<(String, i64)>>,
}

/// The LAPI knows this machine but nobody approved it.
#[derive(Debug)]
struct NotValidated(String);

impl std::fmt::Display for NotValidated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CrowdSec knows Palisade as {0} but nobody approved it; run: cscli machines validate {0}",
            self.0
        )
    }
}

impl std::error::Error for NotValidated {}

#[derive(Default)]
pub struct Console {
    lapi: RwLock<Option<Arc<Lapi>>>,
    read_only: bool,
    snap: RwLock<Snapshot>,
    /// Serialises refreshes so a ban and the timer don't race.
    busy: tokio::sync::Mutex<u32>,
    notice: std::sync::atomic::AtomicBool,
}

/// Settings key that records the read-only notice was dismissed.
pub const NOTICE_DISMISSED: &str = "notice.crowdsec_read_only";
/// Bans from Palisade this recent make the notice worth showing.
const NOTICE_LOOKBACK_MS: i64 = 90 * 86_400_000;

/// At start: an install that banned from Palisade in the last 90 days, now read-only
/// (the new default), gets a one-time notice until an admin dismisses it.
pub async fn check_notice(st: &AppState) {
    if !st.crowdsec.configured() || !st.cfg.crowdsec_read_only {
        return;
    }
    if st
        .db
        .setting(NOTICE_DISMISSED)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return;
    }
    let since = crate::db::now_ms() - NOTICE_LOOKBACK_MS;
    let banned = st
        .db
        .audit_by_action("CROWDSEC_BAN", since)
        .await
        .is_ok_and(|v| !v.is_empty());
    st.crowdsec.set_notice(banned);
}

/// Go duration (`3h59m12.5s`, `-1m`, `150ms`) to milliseconds.
pub fn parse_go_duration(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    if rest.is_empty() {
        return None;
    }
    let mut total = 0f64;
    while !rest.is_empty() {
        let n = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let num: f64 = rest[..n].parse().ok()?;
        rest = &rest[n..];
        let u = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let mult = match &rest[..u] {
            "h" => 3_600_000.0,
            "m" => 60_000.0,
            "s" => 1_000.0,
            "ms" => 1.0,
            "us" | "µs" => 0.001,
            "ns" => 0.000_001,
            _ => return None,
        };
        rest = &rest[u..];
        total += num * mult;
    }
    #[allow(clippy::cast_possible_truncation)]
    let ms = total.round() as i64;
    Some(if neg { -ms } else { ms })
}

fn text(v: &Value, n: usize) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    };
    s.chars()
        .filter(|c| !c.is_control() && !crate::webhook::is_bidi_control(*c))
        .take(n)
        .collect()
}

fn decision(v: &Value, alert_id: i64, now: i64) -> Option<Decision> {
    let id = v["id"].as_i64()?;
    let until = v["until"]
        .as_str()
        .and_then(crate::timefmt::parse_rfc3339)
        .or_else(|| {
            v["duration"]
                .as_str()
                .and_then(parse_go_duration)
                .map(|d| now + d)
        })
        .unwrap_or(now);
    Some(Decision {
        id,
        alert_id,
        origin: text(&v["origin"], 64),
        kind: text(&v["type"], 32),
        scope: text(&v["scope"], 32),
        value: text(&v["value"], 128),
        scenario: text(&v["scenario"], 256),
        until,
        simulated: v["simulated"].as_bool().unwrap_or(false),
    })
}

/// One alert from `GET /v1/alerts`; anything malformed is skipped.
pub fn parse_alert(v: &Value, now: i64) -> Option<Alert> {
    let id = v["id"].as_i64()?;
    let src = &v["source"];
    let mut meta: Vec<(String, String)> = Vec::new();
    let pairs = v["meta"].as_array().into_iter().flatten().chain(
        v["events"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|e| e["meta"].as_array().into_iter().flatten()),
    );
    for m in pairs {
        let k = text(&m["key"], 64);
        let val = text(&m["value"], 512);
        if k.is_empty() || val.is_empty() || meta.iter().any(|(a, b)| *a == k && *b == val) {
            continue;
        }
        if meta.len() >= MAX_META {
            break;
        }
        meta.push((k, val));
    }
    let value = match text(&src["value"], 128) {
        v if v.is_empty() => text(&src["ip"], 128),
        v => v,
    };
    Some(Alert {
        id,
        created_at: v["created_at"]
            .as_str()
            .and_then(crate::timefmt::parse_rfc3339)
            .or_else(|| {
                v["start_at"]
                    .as_str()
                    .and_then(crate::timefmt::parse_rfc3339)
            })
            .unwrap_or(now),
        scenario: text(&v["scenario"], 256),
        message: text(&v["message"], 512),
        machine: text(&v["machine_id"], 128),
        events: v["events_count"].as_i64().unwrap_or(0),
        simulated: v["simulated"].as_bool().unwrap_or(false),
        scope: text(&src["scope"], 32),
        value,
        as_name: text(&src["as_name"], 128),
        as_number: text(&src["as_number"], 16),
        country: text(&src["cn"], 8).to_ascii_uppercase(),
        lat: src["latitude"]
            .as_f64()
            .filter(|x| x.is_finite() && x.abs() <= 90.0),
        lon: src["longitude"]
            .as_f64()
            .filter(|x| x.is_finite() && x.abs() <= 180.0),
        decisions: v["decisions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| decision(d, id, now))
            .collect(),
        meta,
    })
}

/// Step-up actions: each needs a fresh passkey.
pub const BAN: &str = "crowdsec.ban";
pub const UNBAN: &str = "crowdsec.unban";
pub const UNBAN_ALL: &str = "crowdsec.unban_all";

/// What a ban request becomes once checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ban {
    pub scope: &'static str,
    pub value: String,
    pub kind: String,
    /// Go duration, e.g. `4h`.
    pub duration: String,
    pub reason: String,
}

/// Check an admin's ban form. `me` is the admin's own address, which is refused.
pub fn check_ban(
    value: &str,
    kind: &str,
    duration: &str,
    reason: &str,
    me: Option<IpAddr>,
) -> Result<Ban, String> {
    let value = value.trim();
    let me = me.map(|m| m.to_canonical());
    let (scope, net, bits) = if value.contains('/') {
        let c = crate::webhook::Cidr::parse(value)?;
        let (ip, bits) = value.split_once('/').unwrap_or((value, ""));
        let ip: IpAddr = ip.parse().map_err(|_| format!("bad range {value:?}"))?;
        let bits: u8 = bits.parse().map_err(|_| format!("bad range {value:?}"))?;
        // An IPv4 address written as IPv6 is the same address: it must not slip past the checks below.
        if ip.is_ipv6() && ip.to_canonical().is_ipv4() {
            return Err(format!("Write {value} as an IPv4 range."));
        }
        let min = if ip.is_ipv4() { 8 } else { 32 };
        if bits < min {
            return Err(format!(
                "{value} is too wide; use /{min} or narrower so one click can't cut off most of the internet."
            ));
        }
        if me.is_some_and(|m| c.contains(m)) {
            return Err(format!(
                "{value} contains your own address; you would lock yourself out."
            ));
        }
        ("Range", ip, bits)
    } else {
        let ip: IpAddr = value
            .parse()
            .map_err(|_| format!("{value:?} is not an IP address or range."))?;
        let ip = ip.to_canonical();
        if me == Some(ip) {
            return Err("That is your own address; you would lock yourself out.".into());
        }
        ("Ip", ip, if ip.is_ipv4() { 32 } else { 128 })
    };
    if net.is_loopback() || net.is_unspecified() || net.is_multicast() {
        return Err(format!("{value} cannot be banned."));
    }
    let kind = match kind.trim() {
        "" | "ban" => "ban",
        "captcha" => "captcha",
        _ => return Err("Type must be ban or captcha.".into()),
    };
    let d = duration.trim().to_ascii_lowercase();
    let (n, unit) = d.split_at(d.len().saturating_sub(1));
    let n: u32 = n
        .parse()
        .map_err(|_| "Duration looks like 30m, 4h or 7d.".to_owned())?;
    let hours = match unit {
        "m" if (1..=525_600).contains(&n) => None,
        "h" if (1..=8_760).contains(&n) => Some(n),
        "d" if (1..=365).contains(&n) => Some(n * 24),
        _ => return Err("Duration looks like 30m, 4h or 7d, at most a year.".into()),
    };
    let duration = hours.map_or_else(|| format!("{n}m"), |h| format!("{h}h"));
    let reason: String = reason
        .chars()
        .filter(|c| !c.is_control() && !crate::webhook::is_bidi_control(*c))
        .take(120)
        .collect::<String>()
        .trim()
        .to_owned();
    if reason.is_empty() {
        return Err("Say why, so the next person knows.".into());
    }
    let value = if scope == "Range" {
        format!("{net}/{bits}")
    } else {
        net.to_string()
    };
    Ok(Ban {
        scope,
        value,
        kind: kind.to_owned(),
        duration,
        reason,
    })
}

/// A LAPI address, ending in a slash so that paths join onto it.
fn parse_base(raw: &str) -> Result<url::Url, String> {
    let mut base = url::Url::parse(raw.trim()).map_err(|e| format!("is not a URL: {e}"))?;
    if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
        return Err("must be http:// or https:// with a host".into());
    }
    if !base.username().is_empty() || base.password().is_some() {
        return Err("must not carry credentials; use CROWDSEC_PASSWORD".into());
    }
    if base.query().is_some() || base.fragment().is_some() {
        return Err("must end after the address".into());
    }
    if !base.path().ends_with('/') {
        let p = format!("{}/", base.path());
        base.set_path(&p);
    }
    Ok(base)
}

/// The LAPI's own words about a refusal.
async fn message(r: reqwest::Response) -> String {
    // The address may be anything an admin typed, so read only a little.
    let mut r = r;
    let mut body = Vec::new();
    while let Ok(Some(c)) = r.chunk().await {
        body.extend_from_slice(&c);
        if body.len() > 16 * 1024 {
            return String::new();
        }
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    text(&v["message"], 200)
}

fn client(cfg: &Config) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("palisade/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(crate::webhook::client_tls(cfg.crowdsec_ca_file.as_deref())?)
        .build()?)
}

impl Lapi {
    fn new(
        cfg: &Config,
        base: url::Url,
        machine: String,
        password: String,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            base,
            machine,
            password,
            include_capi: cfg.crowdsec_include_capi,
            lookback_h: cfg.crowdsec_lookback_hours.clamp(1, 720),
            client: client(cfg)?,
            token: Mutex::default(),
        })
    }

    fn url(&self, path: &str) -> anyhow::Result<url::Url> {
        Ok(self.base.join(path)?)
    }

    async fn login(&self) -> anyhow::Result<String> {
        let r = self
            .client
            .post(self.url("v1/watchers/login")?)
            .json(&json!({"machine_id": self.machine, "password": self.password, "scenarios": []}))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("CrowdSec {}", failure(&e)))?;
        let code = r.status();
        if code == reqwest::StatusCode::UNAUTHORIZED || code == reqwest::StatusCode::FORBIDDEN {
            if message(r).await.contains("not validated") {
                return Err(NotValidated(self.machine.clone()).into());
            }
            anyhow::bail!(
                "the LAPI refused machine {:?}; its password is wrong, or it was removed there",
                self.machine
            );
        }
        if !code.is_success() {
            anyhow::bail!("login: HTTP {}", code.as_u16());
        }
        let v: Value = r.json().await.map_err(|e| anyhow::anyhow!("login: {e}"))?;
        let token = v["token"]
            .as_str()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("login: no token in the answer"))?
            .to_owned();
        let exp = v["expire"]
            .as_str()
            .and_then(crate::timefmt::parse_rfc3339)
            .unwrap_or_else(|| crate::db::now_ms() + 30 * 60_000);
        if let Ok(mut g) = self.token.lock() {
            *g = Some((token.clone(), exp));
        }
        Ok(token)
    }

    async fn token(&self) -> anyhow::Result<String> {
        let now = crate::db::now_ms();
        let cached = self
            .token
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .filter(|(_, exp)| *exp > now + 60_000);
        match cached {
            Some((t, _)) => Ok(t),
            None => self.login().await,
        }
    }

    fn forget_token(&self) {
        if let Ok(mut g) = self.token.lock() {
            *g = None;
        }
    }

    /// One authenticated call; a 401 signs in again once.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> anyhow::Result<Value> {
        for attempt in 0..2 {
            let token = self.token().await?;
            let mut u = self.url(path)?;
            if !query.is_empty() {
                u.query_pairs_mut()
                    .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
            }
            let mut req = self.client.request(method.clone(), u).bearer_auth(&token);
            if let Some(b) = body {
                req = req.json(b);
            }
            let r = req
                .send()
                .await
                .map_err(|e| anyhow::anyhow!("CrowdSec {}", failure(&e)))?;
            let code = r.status();
            if code == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.forget_token();
                continue;
            }
            if code == reqwest::StatusCode::FORBIDDEN {
                anyhow::bail!("the LAPI refused this ({path}): HTTP 403");
            }
            if !code.is_success() {
                anyhow::bail!("{path}: HTTP {}", code.as_u16());
            }
            let bytes = r
                .bytes()
                .await
                .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
            if bytes.is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_slice(&bytes).map_err(|e| anyhow::anyhow!("{path}: {e}"));
        }
        anyhow::bail!("{path}: signed out twice")
    }
}

impl Console {
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        // Also for a connection made later, on the Connect page.
        let me = Self {
            read_only: cfg.crowdsec_read_only,
            ..Self::default()
        };
        let raw = cfg.crowdsec_lapi_url.as_deref().unwrap_or("").trim();
        if raw.is_empty() {
            return Ok(me);
        }
        let base = parse_base(raw).map_err(|e| anyhow::anyhow!("CROWDSEC_LAPI_URL {e}"))?;
        let password = match &cfg.crowdsec_password_file {
            Some(p) => std::fs::read_to_string(p).map_err(|e| {
                anyhow::anyhow!("cannot read CROWDSEC_PASSWORD_FILE {}: {e}", p.display())
            })?,
            None => cfg.crowdsec_password.clone().unwrap_or_default(),
        }
        .trim_end_matches(['\r', '\n'])
        .to_owned();
        let machine = cfg.crowdsec_machine_id.trim().to_owned();
        if machine.is_empty() || password.is_empty() {
            anyhow::bail!("CROWDSEC_LAPI_URL needs CROWDSEC_MACHINE_ID and CROWDSEC_PASSWORD");
        }
        me.put(Some(Lapi::new(cfg, base, machine, password)?));
        Ok(me)
    }

    /// Start over with this LAPI, or none.
    fn put(&self, lapi: Option<Lapi>) {
        let status = lapi.as_ref().map(|l| Status {
            configured: true,
            read_only: self.read_only,
            url: l.base.as_str().trim_end_matches('/').to_owned(),
            machine: l.machine.clone(),
            ..Status::default()
        });
        crate::web::menu::set_crowdsec_configured(lapi.is_some());
        if let (Ok(mut l), Ok(mut s)) = (self.lapi.write(), self.snap.write()) {
            *l = lapi.map(Arc::new);
            *s = Snapshot {
                status: status.unwrap_or_default(),
                ..Snapshot::default()
            };
        }
    }

    /// As `put`, once no refresh is under way that would write the old LAPI's answers.
    async fn switch(&self, lapi: Option<Lapi>) {
        let mut n = self.busy.lock().await;
        *n = 0;
        self.put(lapi);
    }

    /// Drop the connection from memory only.
    pub async fn forget(&self) {
        self.switch(None).await;
    }

    fn lapi(&self) -> anyhow::Result<Arc<Lapi>> {
        self.lapi
            .read()
            .ok()
            .and_then(|l| l.clone())
            .ok_or_else(|| anyhow::anyhow!("CrowdSec is not configured"))
    }

    /// Sign in again before the next call: a session outlives a machine deleted in CrowdSec.
    pub fn drop_session(&self) {
        if let Ok(l) = self.lapi() {
            l.forget_token();
        }
    }

    pub fn configured(&self) -> bool {
        self.lapi().is_ok()
    }

    pub fn status(&self) -> Status {
        let mut s = self
            .snap
            .read()
            .map(|s| s.status.clone())
            .unwrap_or_default();
        s.notice = self.notice.load(std::sync::atomic::Ordering::Relaxed);
        s
    }

    pub fn set_notice(&self, on: bool) {
        self.notice.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn lookback_ms(&self) -> i64 {
        self.lapi().map_or(168, |l| i64::from(l.lookback_h)) * 3_600_000
    }

    /// Alerts since `since`, newest first, that `keep` accepts.
    pub fn alerts(&self, since: i64, keep: impl Fn(&Alert) -> bool) -> Vec<Alert> {
        let Ok(s) = self.snap.read() else {
            return Vec::new();
        };
        let mut v: Vec<Alert> = s
            .alerts
            .values()
            .rev()
            .filter(|a| a.created_at >= since && keep(a))
            .cloned()
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        v
    }

    pub fn alert(&self, id: i64) -> Option<Alert> {
        self.snap.read().ok()?.alerts.get(&id).cloned()
    }

    /// Active decisions, longest-lasting first.
    pub fn active(&self) -> Vec<Decision> {
        let now = crate::db::now_ms();
        let Ok(s) = self.snap.read() else {
            return Vec::new();
        };
        let mut v: Vec<Decision> = s
            .active
            .values()
            .filter(|d| d.until > now)
            .cloned()
            .collect();
        v.sort_by_key(|d| std::cmp::Reverse(d.until));
        v
    }

    /// Decisions that ended within the look-back window, newest first.
    pub fn expired(&self) -> Vec<Decision> {
        let now = crate::db::now_ms();
        let Ok(s) = self.snap.read() else {
            return Vec::new();
        };
        let mut v: Vec<Decision> = s
            .alerts
            .values()
            .flat_map(|a| a.decisions.iter())
            .filter(|d| d.until <= now && !s.active.contains_key(&d.id))
            .cloned()
            .collect();
        v.sort_by_key(|d| std::cmp::Reverse(d.until));
        v.dedup_by_key(|d| d.id);
        v
    }

    async fn fetch_alerts(&self, extra: &[(&str, String)]) -> anyhow::Result<Vec<Alert>> {
        let l = self.lapi()?;
        let mut q: Vec<(&str, String)> = vec![
            ("limit", MAX_ALERTS.to_string()),
            ("simulated", "true".into()),
            ("include_capi", l.include_capi.to_string()),
        ];
        q.extend_from_slice(extra);
        let v = l.call(reqwest::Method::GET, "v1/alerts", &q, None).await?;
        let now = crate::db::now_ms();
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| parse_alert(a, now))
            .collect())
    }

    /// Read new alerts and every active decision. `full` re-reads the whole window.
    async fn sync(&self, full: bool) -> anyhow::Result<()> {
        let lookback_h = self.lapi()?.lookback_h;
        let now = crate::db::now_ms();
        let last_ok = self.status().last_ok;
        let since = match (full, last_ok) {
            (false, Some(t)) => format!("{}s", (now - t) / 1000 + 300),
            _ => format!("{lookback_h}h"),
        };
        let fresh = self.fetch_alerts(&[("since", since)]).await?;
        let active = self
            .fetch_alerts(&[("has_active_decision", "true".into())])
            .await?;
        let cutoff = now - i64::from(lookback_h) * 3_600_000;
        let Ok(mut s) = self.snap.write() else {
            anyhow::bail!("state lock poisoned");
        };
        if full || last_ok.is_none() {
            s.alerts.clear();
        }
        s.active = active
            .iter()
            .flat_map(|a| a.decisions.iter())
            .filter(|d| d.until > now)
            .map(|d| (d.id, d.clone()))
            .collect();
        for a in fresh.into_iter().chain(active) {
            s.alerts.insert(a.id, a);
        }
        let keep: HashSet<i64> = s.active.values().map(|d| d.alert_id).collect();
        s.alerts
            .retain(|id, a| a.created_at >= cutoff || keep.contains(id));
        while s.alerts.len() > MAX_ALERTS {
            let Some(oldest) = s.alerts.keys().find(|id| !keep.contains(id)).copied() else {
                break;
            };
            s.alerts.remove(&oldest);
        }
        Ok(())
    }

    /// Refresh now and record the outcome. Returns whether the LAPI just went down or came back.
    pub async fn refresh(&self, full: bool) -> Option<bool> {
        let mut n = self.busy.lock().await;
        self.lapi().ok()?;
        let full = full || *n % FULL_EVERY == 0;
        *n = n.wrapping_add(1);
        let r = self.sync(full).await;
        let Ok(mut s) = self.snap.write() else {
            return None;
        };
        match r {
            Ok(()) => {
                s.failures = 0;
                s.status.up = true;
                s.status.waiting = false;
                s.status.error = None;
                s.status.last_ok = Some(crate::db::now_ms());
                if s.told_down {
                    s.told_down = false;
                    return Some(true);
                }
                None
            }
            Err(e) => {
                s.status.waiting = e.is::<NotValidated>();
                if s.status.waiting && s.status.last_ok.is_none() {
                    // Expected until an admin approves it: no alert.
                    s.status.error = None;
                    return None;
                }
                s.failures = s.failures.saturating_add(1);
                s.status.error = Some(e.to_string());
                if s.failures >= DOWN_AFTER || s.status.last_ok.is_none() {
                    s.status.up = false;
                    if !s.told_down {
                        s.told_down = true;
                        return Some(false);
                    }
                }
                None
            }
        }
    }

    fn writable(&self) -> anyhow::Result<()> {
        if !self.configured() {
            anyhow::bail!("CrowdSec is not configured.");
        }
        if self.read_only {
            anyhow::bail!("CROWDSEC_READ_ONLY is on.");
        }
        Ok(())
    }

    /// Add a decision the way `cscli decisions add` does: a manual alert carrying it.
    pub async fn ban(&self, b: &Ban, by: &str) -> anyhow::Result<()> {
        self.writable()?;
        let now = crate::timefmt::rfc3339(crate::db::now_ms());
        let scenario = format!("manual '{}' from Palisade user {by}: {}", b.kind, b.reason);
        let body = json!([{
            "scenario": scenario,
            "scenario_hash": "",
            "scenario_version": "",
            "message": scenario,
            "events_count": 1,
            "start_at": now,
            "stop_at": now,
            "capacity": 0,
            "leakspeed": "0",
            "simulated": false,
            "remediation": true,
            "events": [],
            "source": {"scope": b.scope, "value": b.value},
            "decisions": [{
                "duration": b.duration,
                "origin": "cscli",
                "scenario": scenario,
                "scope": b.scope,
                "type": b.kind,
                "value": b.value,
            }],
        }]);
        self.lapi()?
            .call(reqwest::Method::POST, "v1/alerts", &[], Some(&body))
            .await?;
        Ok(())
    }

    /// Remove one decision. Returns how many the LAPI deleted.
    pub async fn unban(&self, id: i64) -> anyhow::Result<u64> {
        self.writable()?;
        let v = self
            .lapi()?
            .call(
                reqwest::Method::DELETE,
                &format!("v1/decisions/{id}"),
                &[],
                None,
            )
            .await?;
        Ok(deleted(&v))
    }

    /// Remove the active decisions Palisade itself put on `net`, asking the LAPI rather than
    /// the last snapshot. None left is fine; an error means some may still be in force.
    pub async fn unban_own(&self, net: crate::banset::Net) -> anyhow::Result<()> {
        self.writable()?;
        let want = net.to_string();
        let key = if want.contains('/') { "range" } else { "ip" };
        let found = self
            .fetch_alerts(&[(key, want.clone()), ("has_active_decision", "true".into())])
            .await?;
        let now = crate::db::now_ms();
        for d in found.iter().flat_map(|a| a.decisions.iter()) {
            if d.value == want && d.until > now && by_palisade(&d.scenario) {
                self.unban(d.id).await?;
            }
        }
        let _ = self.refresh(false).await;
        Ok(())
    }

    /// Remove every decision on one IP or range.
    pub async fn unban_value(&self, value: &str) -> anyhow::Result<u64> {
        self.writable()?;
        let value = value.trim();
        let key = if value.contains('/') {
            crate::webhook::Cidr::parse(value).map_err(|e| anyhow::anyhow!(e))?;
            "range"
        } else {
            value
                .parse::<IpAddr>()
                .map_err(|_| anyhow::anyhow!("{value:?} is not an IP address or range"))?;
            "ip"
        };
        let v = self
            .lapi()?
            .call(
                reqwest::Method::DELETE,
                "v1/decisions",
                &[(key, value.to_owned())],
                None,
            )
            .await?;
        Ok(deleted(&v))
    }
}

fn deleted(v: &Value) -> u64 {
    v["nbDeleted"]
        .as_u64()
        .or_else(|| v["nbDeleted"].as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

fn lapi_event(up: bool, url: &str, error: Option<String>) -> Event {
    Event {
        event: if up {
            "crowdsec.lapi_up"
        } else {
            "crowdsec.lapi_down"
        },
        job_id: String::new(),
        kind: "CROWDSEC".into(),
        target: url.to_owned(),
        endpoint: crate::canary::hostname(),
        submitted_by: None,
        verdict: if up { "OK" } else { "ALERT" }.into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error,
        finished_at: crate::timefmt::rfc3339(crate::db::now_ms()),
    }
}

/// Refresh, then log and notify when the LAPI goes down or comes back.
pub async fn tick(st: &AppState, full: bool) {
    let Some(change) = st.crowdsec.refresh(full).await else {
        return;
    };
    let s = st.crowdsec.status();
    if change {
        tracing::info!(event = "crowdsec.lapi_up", url = %s.url, "CrowdSec LAPI reachable again");
    } else {
        tracing::error!(event = "crowdsec.lapi_down", url = %s.url, error = s.error.as_deref().unwrap_or("-"), "CrowdSec LAPI unreachable");
    }
    st.notifier.notify(lapi_event(change, &s.url, s.error));
}

pub fn spawn(st: Arc<AppState>) {
    // Always running: a connection can be made on the Connect page at any time.
    tokio::spawn(async move {
        let mut t = tokio::time::interval(TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            tick(&st, false).await;
        }
    });
}

// ---- a connection made on the Connect page ----

/// The settings row that holds it. The environment wins over it.
pub const SAVED: &str = "crowdsec.connection";
/// What its password is sealed for (secret.key).
pub const PASSWORD_CONTEXT: &str = "crowdsec:password";

#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    url: String,
    machine: String,
    /// Sealed with secret.key.
    password: String,
}

/// The sealed password in a [`SAVED`] row, for the check that secret.key still opens it.
pub fn sealed_password(row: &str) -> Option<String> {
    Some(serde_json::from_str::<Saved>(row).ok()?.password)
}

/// Whether the environment names a LAPI, which the page can't change.
pub fn from_env(cfg: &Config) -> bool {
    cfg.crowdsec_lapi_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty())
}

/// At start: use the saved connection, unless the environment has one.
pub async fn load(st: &AppState) -> Result<(), String> {
    if from_env(&st.cfg) {
        return Ok(());
    }
    let row = st.db.setting(SAVED).await.map_err(|e| e.to_string())?;
    let Some(row) = row else { return Ok(()) };
    let s: Saved = serde_json::from_str(&row).map_err(|e| e.to_string())?;
    let password = String::from_utf8(st.sealer.open(&s.password, PASSWORD_CONTEXT)?)
        .map_err(|_| "the saved password is damaged".to_owned())?;
    let lapi =
        Lapi::new(&st.cfg, parse_base(&s.url)?, s.machine, password).map_err(|e| e.to_string())?;
    st.crowdsec.switch(Some(lapi)).await;
    Ok(())
}

/// Check the address of the Connect form: (what to call, how it is shown).
pub fn check_url(st: &AppState, raw: &str) -> Result<url::Url, String> {
    if from_env(&st.cfg) {
        return Err(
            "CROWDSEC_LAPI_URL is set in the environment, which wins over this page.".into(),
        );
    }
    if st.crowdsec.configured() {
        return Err("CrowdSec is connected already. Disconnect it first.".into());
    }
    if raw.len() > 300 {
        return Err("That address is too long.".into());
    }
    parse_base(raw).map_err(|e| format!("The address {e}."))
}

/// What went wrong on the way to a LAPI, with the deepest cause and without the address.
fn failure(e: &reqwest::Error) -> String {
    let what = if e.is_timeout() {
        "did not answer in time"
    } else if e.is_connect() {
        "can't be reached"
    } else {
        "gave no usable answer"
    };
    let mut cause = std::error::Error::source(e);
    while let Some(deeper) = cause.and_then(std::error::Error::source) {
        cause = Some(deeper);
    }
    match cause {
        Some(c) => {
            let c = text(&Value::from(c.to_string()), 200);
            format!("{what} ({})", c.split(" (os error").next().unwrap_or(&c))
        }
        None => what.to_owned(),
    }
}

/// A warning when `base` is the container Palisade runs in.
fn own_container(base: &url::Url) -> &'static str {
    let here = matches!(base.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if here && crate::updates::in_container() {
        " Inside Palisade's container that address is the container itself."
    } else {
        ""
    }
}

/// Why a call to a new LAPI failed, with what to do about the usual causes.
fn unreachable(e: &reqwest::Error, base: &url::Url) -> String {
    let at = base.as_str().trim_end_matches('/');
    let mut m = format!("{at} {}.{}", failure(e), own_container(base));
    if base.scheme() == "https" {
        m.push_str(
            " CrowdSec speaks plain HTTP unless you gave it a certificate; try http:// then.",
        );
    }
    if crate::updates::in_container() {
        m.push_str(" CrowdSec in Docker: use its container name and put both on one Docker network. CrowdSec on the host itself: containers can't reach it until you run the lines this page shows for that.");
    } else {
        m.push_str(" CrowdSec on this machine listens on http://127.0.0.1:8080 unless it was changed. On another machine: first let only this one through to port 8080 in its firewall, then set listen_uri to 0.0.0.0:8080 in /etc/crowdsec/config.yaml.local there and restart CrowdSec.");
    }
    m
}

// ---- a CrowdSec on the host, for a Palisade in Docker ----

/// The lines that take [`Forward`]'s units away again.
pub const FORWARD_UNDO: &str = "sudo systemctl disable --now crowdsec-for-docker.socket\nsudo systemctl stop crowdsec-for-docker.service\nsudo rm /etc/systemd/system/crowdsec-for-docker.socket /etc/systemd/system/crowdsec-for-docker.service\nsudo systemctl daemon-reload\nsudo userdel crowdsec-forward\n# With SELinux, and if nothing else needs them: sudo setsebool -P systemd_socket_proxyd_bind_any=0 systemd_socket_proxyd_connect_any=0";

/// How a container reaches a CrowdSec that listens on the host's 127.0.0.1 only. Its own
/// settings stay: with `listen_uri` on Docker's gateway its engine and bouncers lose it, and
/// with 0.0.0.0 every network reaches it.
pub struct Forward {
    /// What to enter on the Connect page afterwards.
    pub url: String,
    /// What the admin runs on the host.
    pub script: String,
}

impl Forward {
    pub fn new(gateway: Ipv4Addr, network: &str, port: u16) -> Self {
        Self {
            url: format!("http://{gateway}:{port}"),
            script: include_str!("install/crowdsec-for-docker.sh")
                .replace("@GATEWAY@", &gateway.to_string())
                .replace("@NETWORK@", network)
                .replace("@PORT@", &port.to_string()),
        }
    }

    /// For the Docker network this container is on. None outside one, and in the host's network,
    /// where 127.0.0.1 is the host's own.
    pub fn here() -> Option<Self> {
        let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        if !crate::updates::in_container() || read("/proc/net/dev").contains("docker0:") {
            return None;
        }
        let (gateway, network) = docker_network(&read("/proc/net/route"))?;
        Some(Self::new(gateway, &network, 8080))
    }
}

/// The default gateway and the network it is in, from /proc/net/route (little-endian hex).
fn docker_network(route: &str) -> Option<(Ipv4Addr, String)> {
    // (destination, gateway, mask)
    let rows: Vec<(u32, u32, u32)> = route
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let n = |i: usize| Some(u32::from_str_radix(f.get(i)?, 16).ok()?.swap_bytes());
            Some((n(1)?, n(2)?, n(7)?))
        })
        .collect();
    let gw = rows.iter().find(|r| r.0 == 0 && r.2 == 0 && r.1 != 0)?.1;
    let (net, _, mask) = rows
        .iter()
        .find(|(net, via, mask)| *via == 0 && *mask != 0 && gw & mask == *net)?;
    let network = format!("{}/{}", Ipv4Addr::from(*net), mask.leading_ones());
    Some((Ipv4Addr::from(gw), network))
}

/// Register Palisade as a new machine at `base` and keep the connection. CrowdSec answers
/// it only once its admin validates the machine. Returns the machine's name.
pub async fn connect(st: &AppState, base: url::Url, by: &str) -> Result<String, String> {
    let http = client(&st.cfg).map_err(|e| e.to_string())?;
    let password = crate::auth::token::random_secret();
    let to = base.join("v1/watchers").map_err(|e| e.to_string())?;
    let mut machine = "palisade".to_owned();
    for attempt in 0..3 {
        let r = http
            .post(to.clone())
            .json(&json!({"machine_id": machine, "password": password}))
            .send()
            .await
            .map_err(|e| unreachable(&e, &base))?;
        let code = r.status().as_u16();
        match code {
            201 | 202 => {
                let sealed = st.sealer.seal(password.as_bytes(), PASSWORD_CONTEXT)?;
                let row = Saved {
                    url: base.as_str().to_owned(),
                    machine: machine.clone(),
                    password: sealed,
                };
                let row = serde_json::to_string(&row).map_err(|e| e.to_string())?;
                let lapi = Lapi::new(&st.cfg, base, machine.clone(), password)
                    .map_err(|e| e.to_string())?;
                st.db
                    .set_setting(SAVED, &row, Some(by))
                    .await
                    .map_err(|_| "The database is not available.".to_owned())?;
                st.crowdsec.switch(Some(lapi)).await;
                tick(st, true).await;
                return Ok(machine);
            }
            // An older registration has the name; ours is a new one.
            403 if attempt < 2 && message(r).await.contains("already exist") => {
                let id = crate::db::new_id().replace('-', "");
                machine = format!("palisade-{}", &id[id.len().saturating_sub(6)..]);
            }
            _ => {
                return Err(format!(
                    "{} answered, but not as a CrowdSec Local API that takes new machines (HTTP {code}).{}",
                    base.as_str().trim_end_matches('/'),
                    own_container(&base)
                ));
            }
        }
    }
    Err("CrowdSec has machines with every name tried; try again.".into())
}

/// Forget the saved connection. Returns the machine's name, to delete it in CrowdSec.
pub async fn disconnect(st: &AppState) -> Result<String, String> {
    if from_env(&st.cfg) {
        return Err(
            "CROWDSEC_LAPI_URL is set in the environment, which wins over this page.".into(),
        );
    }
    let machine = st.crowdsec.status().machine;
    st.db
        .delete_setting(SAVED)
        .await
        .map_err(|_| "The database is not available.".to_owned())?;
    st.crowdsec.forget().await;
    Ok(machine)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forward_is_for_palisades_own_network() {
        let head =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        let other = "eth1\t000015AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let route = format!(
            "{head}eth0\t00000000\t014D1EAC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n{other}eth0\t004D1EAC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
        );
        let (gw, net) = docker_network(&route).expect("a network");
        assert_eq!(
            (gw.to_string().as_str(), net.as_str()),
            ("172.30.77.1", "172.30.77.0/24")
        );
        assert!(
            docker_network(&format!("{head}{other}")).is_none(),
            "no way out"
        );
        assert!(docker_network("").is_none());
        let f = Forward::new(gw, &net, 8080);
        assert_eq!(f.url, "http://172.30.77.1:8080");
        for line in [
            "ListenStream=172.30.77.1:8080",
            "IPAddressDeny=any\nIPAddressAllow=172.30.77.0/24",
            "systemd-socket-proxyd 127.0.0.1:8080",
        ] {
            assert!(f.script.contains(line), "{line}");
        }
        assert!(!f.script.contains('@') && !f.script.contains("0.0.0.0"));
    }

    #[test]
    fn go_durations() {
        assert_eq!(parse_go_duration("3h59m12.5s"), Some(14_352_500));
        assert_eq!(parse_go_duration("-1m"), Some(-60_000));
        assert_eq!(parse_go_duration("150ms"), Some(150));
        assert_eq!(parse_go_duration("4h"), Some(14_400_000));
        assert_eq!(parse_go_duration(""), None);
        assert_eq!(parse_go_duration("4d"), None);
        assert_eq!(parse_go_duration("h"), None);
    }

    #[test]
    fn alerts_parse_leniently() {
        let v: Value = serde_json::from_str(
            r#"{"id":7,"scenario":"crowdsecurity/ssh-bf","machine_id":"nas","created_at":"2026-11-14T10:00:00Z",
            "events_count":6,"simulated":false,"message":"Ip 1.2.3.4 performed ssh-bf\u202e",
            "source":{"scope":"Ip","value":"1.2.3.4","as_name":"EVIL","as_number":"666","cn":"nl","latitude":52.3,"longitude":4.9},
            "decisions":[{"id":11,"origin":"crowdsec","type":"ban","scope":"Ip","value":"1.2.3.4","duration":"3h59m","scenario":"crowdsecurity/ssh-bf"},{"bad":1}],
            "events":[{"meta":[{"key":"service","value":"ssh"},{"key":"service","value":"ssh"},{"key":"user","value":"root"}]}]}"#,
        )
        .expect("json");
        let a = parse_alert(&v, 1000).expect("alert");
        assert_eq!(a.id, 7);
        assert_eq!(a.country, "NL");
        assert_eq!(a.machine, "nas");
        assert!(!a.message.contains('\u{202e}'));
        assert_eq!(a.decisions.len(), 1);
        assert_eq!(a.decisions[0].until, 1000 + 239 * 60_000);
        assert_eq!(
            a.meta,
            vec![
                ("service".to_owned(), "ssh".to_owned()),
                ("user".to_owned(), "root".to_owned())
            ]
        );
        assert!(parse_alert(&json!({"scenario": "x"}), 0).is_none());
    }

    #[test]
    fn bans_are_checked() {
        let me: IpAddr = "100.82.0.9".parse().expect("ip");
        let b = check_ban(" 1.2.3.4 ", "", "7d", "brute force", Some(me)).expect("ok");
        assert_eq!(
            (
                b.scope,
                b.value.as_str(),
                b.kind.as_str(),
                b.duration.as_str()
            ),
            ("Ip", "1.2.3.4", "ban", "168h")
        );
        assert_eq!(
            check_ban("10.1.0.0/16", "captcha", "30m", "x", None)
                .expect("ok")
                .duration,
            "30m"
        );
        for (v, d, r) in [
            ("100.82.0.9", "4h", "x"),
            ("100.82.0.0/16", "4h", "x"),
            ("::ffff:100.82.0.9", "4h", "x"),
            ("::ffff:127.0.0.1", "4h", "x"),
            ("::ffff:100.82.0.0/112", "4h", "x"),
            ("127.0.0.1", "4h", "x"),
            ("0.0.0.0/0", "4h", "x"),
            ("1.0.0.0/4", "4h", "x"),
            ("nope", "4h", "x"),
            ("1.2.3.4", "4w", "x"),
            ("1.2.3.4", "400d", "x"),
            ("1.2.3.4", "4h", "  "),
        ] {
            assert!(
                check_ban(v, "ban", d, r, Some(me)).is_err(),
                "{v} {d} {r:?}"
            );
        }
        assert_eq!(
            check_ban("::ffff:1.2.3.4", "ban", "4h", "x", Some(me))
                .expect("ok")
                .value,
            "1.2.3.4"
        );
        assert!(check_ban("1.2.3.4", "drop", "4h", "x", None).is_err());
    }
}
