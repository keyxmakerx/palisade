//! What decoyd and Palisade send each other over the decoy link.
//!
//! The decoy authenticates with `Authorization: Bearer pal_decoy_...` over
//! HTTPS pinned to the server's certificate, the same way agents do. A decoy
//! token can fetch its own config and post events and preflight results; it
//! can never poll jobs, so a decoy taken over gets nothing to run.

use serde::{Deserialize, Serialize};

pub const TOKEN_PREFIX: &str = "pal_decoy_";
pub const CONFIG_PATH: &str = "/decoy/v1/config";
pub const EVENTS_PATH: &str = "/decoy/v1/events";
pub const PREFLIGHT_PATH: &str = "/decoy/v1/preflight";

/// Most events in one post.
pub const MAX_BATCH: usize = 100;
/// Longest text field kept from an event; the rest is cut.
pub const MAX_TEXT: usize = 256;

/// The decoy's view of itself, sent with every config request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub version: String,
    /// `/proc/sys/kernel/osrelease` inside the container.
    pub kernel: String,
    /// "gvisor" when the kernel inside is gVisor's, else "runc".
    pub runtime: String,
    /// Requests answered and events dropped since start.
    pub served: u64,
    pub dropped: u64,
    /// LAN-only connections refused since start because a proxy hid the source.
    pub hidden: u64,
    /// No default route inside the container, so a hidden source can't be told apart.
    pub no_gateway: bool,
}

/// What the decoy should do now.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// False: answer nothing (connections are closed) until this turns true.
    pub run: bool,
    /// Why not, when `run` is false.
    pub why: String,
    /// The persona seed, base64; empty when `run` is false.
    pub seed: String,
    /// "lan" (default) or "internet".
    pub exposure: String,
    /// Serve the puzzle. Older servers leave it out: no puzzle.
    pub puzzle: bool,
    /// Text for AI agents, added to bait and the puzzle's key ("context bomb"); empty is off.
    pub bomb: String,
    /// Seconds until the next config request.
    pub refresh: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Signal {
    /// Scanner noise: many unknown paths. Timeline only.
    Weak,
    /// Fetched bait, tried the sign-in or an API key. Alert.
    Medium,
    /// Used a planted credential. Alert with a Ban button.
    Strong,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Weak => "weak",
            Self::Medium => "medium",
            Self::Strong => "strong",
        }
    }
}

/// One thing a visitor did. Every text field is attacker-written.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub at: i64,
    pub ip: String,
    /// "bait", "login", "dashboard", "api", "maze", "panel" or "scan".
    pub face: String,
    pub signal: Signal,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub user_agent: String,
    /// A short line for the page, e.g. "fetched /.env".
    #[serde(default)]
    pub detail: String,
    /// Strong events: the bait id, "dashboard" or "panel" the credential came from.
    /// Puzzle events: how far it got, so each step is reported.
    #[serde(default)]
    pub source: String,
    /// Strong login: the user name. Failed logins: the name tried (capped).
    #[serde(default)]
    pub user: String,
    /// Strong key use: the planted key (fake; Palisade checks it against the seed).
    #[serde(default)]
    pub key: String,
    /// Failed logins: 8 hex of a salted hash of the password, to group repeats.
    /// The password itself is never kept or sent.
    #[serde(default)]
    pub pw: String,
    /// "fast", "script", "ai-agent", "no-sec-fetch", "context-bomb": labels, never a ban reason alone.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Most maze reports in one post.
pub const MAX_BURNS: usize = 200;

/// Time one address spent in the crawler maze since the last report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Burn {
    /// When it was counted, ms since 1970.
    pub at: i64,
    pub ip: String,
    /// Maze pages served in this stretch.
    pub pages: u64,
    /// Wall time from its first maze page to the end of its last one, in this stretch.
    pub ms: u64,
    /// The first report of a visit: counts a visitor.
    pub new: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Batch {
    pub events: Vec<Event>,
    /// Events the decoy dropped since its last post (spool full or deduped flood).
    #[serde(default)]
    pub dropped: u64,
    /// Crawler maze time, for the "time burned" chart. Older servers ignore it.
    #[serde(default)]
    pub maze: Vec<Burn>,
}

/// The host facts `decoy-preflight.sh` collects. Every field may be missing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    pub cores: Option<u32>,
    pub load15: Option<f64>,
    pub mem_available_mb: Option<u64>,
    pub arch: Option<String>,
    pub kernel: Option<String>,
    /// "v1" or "v2".
    pub cgroup: Option<String>,
    pub seccomp: Option<bool>,
    /// Docker can apply CPU and memory limits.
    pub limits: Option<bool>,
    /// `runsc --version` first line, e.g. "runsc version release-20261130.0".
    pub runsc: Option<String>,
    /// Docker has a runtime named runsc.
    pub runsc_runtime: Option<bool>,
    /// That runtime passes --directfs=false.
    pub directfs_off: Option<bool>,
    /// A test sandbox started and ran the probes.
    pub sandbox_ok: Option<bool>,
    /// Idle CPU of a sandbox, in percent of one core.
    pub idle_pct: Option<f64>,
    /// CPU per HTTP request inside the sandbox, in ms.
    pub req_ms: Option<f64>,
    /// CPU per file stat+open+read inside the sandbox, in microseconds.
    pub file_us: Option<f64>,
    pub kvm: Option<bool>,
    /// systemd-detect-virt, e.g. "none", "kvm".
    pub virt: Option<String>,
    pub disk_free_mb: Option<u64>,
    /// Something other than the decoy listens on the decoy's port.
    pub port_taken: Option<bool>,
    /// The host has a single address that real services use too.
    pub shared_ip: Option<bool>,
    pub containers: Option<u32>,
    /// A NAS OS name, when one was recognised.
    pub nas: Option<String>,
    /// Rootless Docker or Podman: published ports hide the client's address.
    pub rootless: Option<bool>,
}

/// The preflight file as the script writes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Preflight {
    /// Seconds since 1970 when it ran.
    pub ran_at: i64,
    pub script: String,
    pub facts: Facts,
}

/// Cut attacker text to `n` characters and drop control and bidi characters.
pub fn clean(s: &str, n: usize) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .take(n)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_controls_and_caps() {
        assert_eq!(clean("a\u{1b}[31mb\u{202E}c\n", 10), "a[31mbc");
        assert_eq!(clean(&"x".repeat(999), MAX_TEXT).len(), MAX_TEXT);
    }

    #[test]
    fn events_round_trip_and_tolerate_missing_fields() {
        let e: Event =
            serde_json::from_str(r#"{"at":1,"ip":"192.0.2.1","face":"bait","signal":"medium"}"#)
                .expect("parse");
        assert_eq!(e.signal, Signal::Medium);
        assert!(e.tags.is_empty());
        let f: Preflight =
            serde_json::from_str(r#"{"ran_at":5,"facts":{"cores":4,"extra":1}}"#).expect("parse");
        assert_eq!(f.facts.cores, Some(4));
    }
}
