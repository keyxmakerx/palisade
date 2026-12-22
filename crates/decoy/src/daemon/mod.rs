//! The decoy service: listener, faces, link to Palisade, probes.

pub mod budget;
pub mod burn;
pub mod events;
pub mod faces;
pub mod link;
pub mod probe;
pub mod server;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, RwLock};

use crate::maze::Maze;
use crate::panel::Panel;
use crate::persona::{CredKind, Persona, Seed};

/// One JSON line on stderr. Never given a secret, a seed or a visitor's password.
pub fn log(level: &str, event: &str, msg: &str) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    eprintln!(
        "{}",
        serde_json::json!({ "ts": ts, "level": level, "event": event, "msg": msg })
    );
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn today() -> i64 {
    now_ms().div_euclid(86_400_000)
}

/// What Palisade switched on for this decoy, besides its seed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub internet: bool,
    pub puzzle: bool,
    /// The context bomb's text; empty is off.
    pub bomb: String,
}

/// The persona in force, with lookups built once.
pub struct Live {
    pub persona: Persona,
    pub maze: Maze,
    pub seed: Seed,
    pub internet: bool,
    /// The puzzle, when it is on.
    pub panel: Option<Panel>,
    pub bomb: String,
    /// Lowercased user name to (password, bait id).
    pub logins: HashMap<String, (String, &'static str)>,
    /// Planted key (or AWS key id) to bait id.
    pub keys: HashMap<String, &'static str>,
    /// Session cookie value to user name.
    pub sessions: HashMap<String, String>,
}

impl Live {
    pub fn new(seed: Seed, o: Options) -> Self {
        let persona = Persona::derive(&seed);
        let mut logins = HashMap::new();
        let mut keys = HashMap::new();
        let mut sessions = HashMap::new();
        for c in &persona.creds {
            match c.kind {
                CredKind::Login => {
                    logins.insert(c.user.to_lowercase(), (c.secret.clone(), c.source));
                    sessions.insert(session_value(&seed, &c.user), c.user.clone());
                }
                CredKind::Key => {
                    keys.insert(c.secret.clone(), c.source);
                    if !c.user.is_empty() {
                        keys.insert(c.user.clone(), c.source);
                    }
                }
            }
        }
        Self {
            maze: Maze::new(&persona, &seed),
            panel: o.puzzle.then(|| Panel::new(&persona, &seed)),
            bomb: o.bomb,
            persona,
            seed,
            internet: o.internet,
            logins,
            keys,
            sessions,
        }
    }

    /// The bait id a session's user name was planted in.
    pub fn source_of(&self, user: &str) -> &'static str {
        self.logins
            .get(&user.to_lowercase())
            .map_or("login", |(_, s)| s)
    }
}

/// A session cookie for `user`: unguessable without the seed, the same every time.
pub fn session_value(seed: &Seed, user: &str) -> String {
    use base64::Engine;
    let m = seed.mac("session", user.to_lowercase().as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&m[..24])
}

pub struct Shared {
    pub live: RwLock<Option<Arc<Live>>>,
    pub spool: events::Spool,
    pub limits: budget::Limits,
    pub served: AtomicU64,
    /// Default gateways, read at start: a peer equal to one is a hidden source.
    pub gateways: Vec<std::net::IpAddr>,
    /// Connections refused because the source address was hidden.
    pub hidden: AtomicU64,
    /// Time spent in the maze, per address.
    pub trail: burn::Trail,
    /// Time spent on the puzzle, per address; reported with the maze's.
    pub panel_trail: burn::Trail,
    /// The "no default route in LAN mode" warning was logged.
    pub warned_no_gateway: AtomicBool,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            live: RwLock::new(None),
            spool: events::Spool::default(),
            limits: budget::Limits::default(),
            served: AtomicU64::new(0),
            gateways: Vec::new(),
            hidden: AtomicU64::new(0),
            trail: burn::Trail::default(),
            panel_trail: burn::Trail::default(),
            warned_no_gateway: AtomicBool::new(false),
        }
    }
}

impl Shared {
    pub fn live(&self) -> Option<Arc<Live>> {
        self.live.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// LAN-only with no default route seen: a proxy that hides client addresses
    /// can't be detected. Logged once; the Decoy service page shows it too.
    pub fn check_gateway(&self, internet: bool) -> bool {
        let blind = !internet && self.gateways.is_empty();
        if blind
            && !self
                .warned_no_gateway
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            log(
                "warn",
                "decoy.no_gateway",
                "no default route found in /proc/net/route or /proc/net/ipv6_route (gVisor can hide it), so LAN-only can't spot a proxy that hides client addresses; check that the Decoy service page shows real client addresses",
            );
        }
        blind
    }
}

/// Settings from the environment.
pub struct Settings {
    pub server: reqwest::Url,
    pub token: String,
    pub fingerprint: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub listen: SocketAddr,
    pub preflight: PathBuf,
}

pub const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
pub const DEFAULT_PREFLIGHT: &str = "/run/palisade/preflight.json";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

impl Settings {
    pub fn from_env() -> Result<Self, String> {
        let url = env("DECOY_SERVER_URL")
            .ok_or("set DECOY_SERVER_URL to the Palisade server as this host reaches it")?;
        let server = reqwest::Url::parse(url.trim())
            .map_err(|e| format!("DECOY_SERVER_URL is not a URL: {e}"))?;
        if server.scheme() != "https" {
            return Err("DECOY_SERVER_URL must be https://: the decoy never sends its token or events unencrypted".into());
        }
        let file = env("DECOY_TOKEN_FILE").ok_or(
            "set DECOY_TOKEN_FILE to the file holding the token from Traps > Decoy service",
        )?;
        let token = std::fs::read_to_string(file.trim())
            .map_err(|e| format!("cannot read DECOY_TOKEN_FILE: {e}"))?
            .trim()
            .to_owned();
        if !token.starts_with(crate::proto::TOKEN_PREFIX) || token.len() > 128 {
            return Err(format!(
                "DECOY_TOKEN_FILE must hold a decoy token ({}...) from Traps > Decoy service; agent and API tokens are refused",
                crate::proto::TOKEN_PREFIX
            ));
        }
        let listen = env("DECOY_LISTEN")
            .unwrap_or_else(|| DEFAULT_LISTEN.into())
            .parse()
            .map_err(|e| format!("DECOY_LISTEN must be an address:port: {e}"))?;
        Ok(Self {
            server,
            token,
            fingerprint: env("DECOY_SERVER_FINGERPRINT"),
            ca_file: env("DECOY_CA_FILE").map(PathBuf::from),
            listen,
            preflight: env("DECOY_PREFLIGHT_FILE")
                .map_or_else(|| PathBuf::from(DEFAULT_PREFLIGHT), PathBuf::from),
        })
    }
}

/// The build line gVisor's Sentry reports in /proc/version. Its release number
/// moves (4.4.0, now 4.19.0-gvisor); no real kernel has this line.
fn is_gvisor(version: &str) -> bool {
    version.contains("#1 SMP Sun Jan 10 15:06:54 PST 2016")
}

/// The kernel release, and whether it is gVisor's or the host's.
pub fn runtime() -> (String, &'static str) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let version = std::fs::read_to_string("/proc/version").unwrap_or_default();
    let runtime = if is_gvisor(&version) {
        "gvisor"
    } else {
        "runc"
    };
    (release, runtime)
}

/// Run the service until the process is stopped.
pub async fn run() -> Result<(), String> {
    let s = Settings::from_env()?;
    let shared = Arc::new(Shared {
        gateways: budget::gateways(),
        ..Shared::default()
    });
    let link = link::Link::new(&s)?;
    let listener = tokio::net::TcpListener::bind(s.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", s.listen))?;
    let (kernel, rt) = runtime();
    log(
        "info",
        "decoy.start",
        &format!(
            "decoyd {} listening on {} (kernel {kernel}, {rt}); nothing is answered until Palisade sends a config",
            env!("CARGO_PKG_VERSION"),
            s.listen
        ),
    );
    tokio::spawn(link.run(shared.clone(), s.preflight.clone()));
    server::serve(listener, shared).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn gvisor_is_known_by_its_build_line_not_its_release() {
        for release in ["4.4.0", "4.19.0-gvisor", "5.15.0-gvisor"] {
            assert!(super::is_gvisor(&format!(
                "Linux version {release} #1 SMP Sun Jan 10 15:06:54 PST 2016"
            )));
        }
        assert!(!super::is_gvisor(
            "Linux version 6.8.0-generic (gcc 13.3.0) #1 SMP PREEMPT_DYNAMIC Mon Jan 1 00:00:00 UTC 2026"
        ));
    }
}
