//! Wire format between agent and server. Bump `PROTOCOL` when a job kind or field is added.

use serde::{Deserialize, Serialize};

/// 2: agents list the job kinds they run, the server can cancel running jobs.
/// Optional fields with defaults (relay mode) extend 2 without a bump, so old and new sides still talk.
pub const PROTOCOL: u32 = 2;
/// Oldest agent protocol the server still talks to.
pub const MIN_PROTOCOL: u32 = 1;

/// Job kinds a protocol-1 agent runs (it does not list them).
pub const LEGACY_KINDS: [&str; 5] = [
    crate::scan::KIND_PATH,
    crate::schedule::KIND_CONTROL,
    crate::hostchecks::KIND,
    crate::firewall::KIND,
    crate::quarantine::KIND,
];

/// Job kinds this build's agent runs.
pub const KINDS: [&str; 5] = LEGACY_KINDS;

/// Failure code from an agent that does not know a job kind.
pub const UNSUPPORTED: &str = "AGENT_UNSUPPORTED";

/// Entries kept from one report; the rest are dropped with a note.
const MAX_ENTRIES: usize = 20_000;
/// The server refuses agent bodies over 32 MiB; agents trim reports to this first.
pub const MAX_BODY: usize = 24 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct PollRequest {
    pub protocol: u32,
    pub version: String,
    #[serde(default)]
    pub clamd_version: Option<String>,
    #[serde(default)]
    pub roots: Vec<String>,
    /// Jobs the agent can run at once.
    pub slots: u32,
    /// Jobs it can take now.
    pub free: u32,
    /// Ids of jobs it is running.
    #[serde(default)]
    pub running: Vec<String>,
    /// Hold the request open until work arrives.
    #[serde(default)]
    pub wait: bool,
    /// Whether each canary could be watched, by path.
    #[serde(default)]
    pub canaries: Vec<CanaryState>,
    /// This agent writes bait kit files from their contents; older agents omit it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bait: bool,
    /// Which Palisade host-check units this host has, read every few minutes.
    #[serde(default)]
    pub host_checks: Option<crate::hostchecks::UnitStates>,
    /// Job kinds this agent runs (protocol 2+).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// This host has no clamd and relays files to the server (its AGENT_RELAY); older agents omit it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay: bool,
    /// Pending OS updates on this host, sent after each check and only to a server that
    /// lists [`FEATURE_UPDATES`]. Older agents omit it; older servers ignore it.
    /// A snapshot this server cannot read is dropped, never the heartbeat with it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_updates"
    )]
    pub updates: Option<crate::updates::Snapshot>,
    /// This host runs some jobs only with a signed approval (its AGENT_TRUSTED_KEYS_FILE);
    /// public keys only. Older agents omit it; older servers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningInfo>,
    /// Extra signatures on this host, from an agent with AGENT_SIGNATURES_DIR, sent only to a
    /// server that lists [`FEATURE_SIGNATURES`]. Agents that did not opt in never send it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_signatures"
    )]
    pub signatures: Option<crate::sigsets::AgentReport>,
    /// The next server key this agent keeps and would accept ([`ServerPins::next`]).
    /// Agents that do not pin the server's certificate, and older ones, omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_pin: Option<String>,
    /// This host's AUTOBLOCK and what its ban sets hold. Omitted when it is off and by older
    /// agents; older servers ignore it. One this server cannot read counts as off.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_autoblock"
    )]
    pub autoblock: Option<super::autoblock::Report>,
}

/// What an agent host requires approvals for, and whose keys it trusts. Set on that host only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningInfo {
    /// AGENT_ALLOW names of the actions that need an approval.
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Trusted public keys, as AGENT_TRUSTED_KEYS_FILE lines without comments.
    #[serde(default)]
    pub keys: Vec<String>,
    /// AGENT_APPROVAL_ORIGIN: where passkey approvals must be made.
    #[serde(default)]
    pub origin: Option<String>,
}

impl SigningInfo {
    /// Bounded and cleaned, as the server stores it.
    pub fn cleaned(self) -> Self {
        Self {
            kinds: self.kinds.iter().take(16).map(|k| clean(k, 32)).collect(),
            keys: self.keys.iter().take(64).map(|k| clean(k, 2048)).collect(),
            origin: self.origin.map(|o| clean(&o, 255)),
        }
    }
}

fn lenient_signatures<'de, D>(d: D) -> Result<Option<crate::sigsets::AgentReport>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

fn lenient_autoblock<'de, D>(d: D) -> Result<Option<super::autoblock::Report>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

fn lenient_updates<'de, D>(d: D) -> Result<Option<crate::updates::Snapshot>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

/// In [`PollResponse::features`]: this server stores pending-updates snapshots.
pub const FEATURE_UPDATES: &str = "updates";
/// In [`PollResponse::features`]: this server shows extra-signature reports from agents.
pub const FEATURE_SIGNATURES: &str = "signatures";

/// `POST /agent/v1/enroll`: trade an enrollment code for an agent token.
#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The code's secret part (`pal_enroll_...`); a trailing `.fingerprint` is ignored.
    pub code: String,
    /// The name the agent asks for; a name set on the code wins.
    #[serde(default)]
    pub name: Option<String>,
    /// Stable id of the host, so enrolling the same host again finds its agent.
    pub host_id: String,
    #[serde(default)]
    pub version: String,
    /// The agent's protocol; checked like a poll when sent.
    #[serde(default)]
    pub protocol: Option<u32>,
    /// Replace the token of the agent this host already has.
    #[serde(default)]
    pub force: bool,
    /// A random secret the agent made at its first enrollment and keeps (0600) next to
    /// its host id; it proves a later `force` or a retry comes from the same host.
    /// Same characters as a code (base64url). Older agents omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_secret: Option<String>,
}

/// 201 answer to an enrollment.
#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: i64,
    pub name: String,
    pub token: String,
    /// AGENT_ALLOW the admin suggested with the code; the host decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryState {
    pub path: String,
    pub armed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PollResponse {
    pub jobs: Vec<Assignment>,
    /// The canaries an admin set for this agent (on top of its CANARY_FILES).
    #[serde(default)]
    pub canaries: Option<Vec<crate::canary::Spec>>,
    /// Running jobs to stop at once: cancelled on the server.
    #[serde(default)]
    pub cancel: Vec<String>,
    /// For an agent in relay mode: whether and how it may relay right now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayGrant>,
    /// Optional fields this server understands in a poll (see [`FEATURE_UPDATES`]); an agent
    /// sends them only when listed here, so it never sends a server more than it reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// The extra-signature generation (a hash) the server wants on hosts that opted in
    /// with AGENT_SIGNATURES_DIR; others ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<String>,
    /// The server's own TLS keys, when it serves HTTPS itself. An agent takes them only
    /// over a connection its pin already checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pins: Option<ServerPins>,
    /// Every automatic block this host should hold, sent when it differs from the list the
    /// agent said it has. Only to agents that reported an AUTOBLOCK; others ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks: Option<super::autoblock::BlockList>,
}

/// SHA-256 of the server's TLS public keys (SubjectPublicKeyInfo), 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerPins {
    /// The key the server uses now.
    pub current: String,
    /// The key it changes to next, when it has one ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// What the server lets a relay agent send. The server checks every file again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayGrant {
    pub allowed: bool,
    /// Why not, when not allowed: one of the `RELAY_*` codes.
    #[serde(default)]
    pub code: Option<String>,
    /// Largest file the server takes; bigger ones are reported as not scanned.
    pub max_bytes: u64,
    /// Files this agent may send at once.
    pub concurrency: u32,
}

/// Header on `POST /agent/v1/relay/scan` with the relay wire version.
pub const RELAY_HEADER: &str = "x-palisade-relay";
/// Relay wire version: the body is the raw file, the answer a [`RelayReply`].
pub const RELAY_VERSION: u32 = 1;

/// Answer to a relayed file: a report, or a code saying why not.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RelayReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assignment {
    pub id: String,
    pub kind: String,
    pub target: String,
    /// A signed approval for this job, from a server that holds jobs for one; older sides omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<super::approval::Approval>,
    /// Leave out files known clean; older agents ignore it and scan everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip: Option<crate::skip::Plan>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub ok: u64,
    #[serde(default)]
    pub detections: Vec<Entry>,
    #[serde(default)]
    pub errors: Vec<Entry>,
    /// Files left out as unchanged; `None` from an agent that scanned everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<u64>,
    /// File systems whose files are scanned every time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always: Vec<String>,
    /// This host's clamd reports files over its size limits; `None` when that can't be seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<bool>,
}

/// `text` is the signature for a detection and the reason for an error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub text: String,
    /// SHA-256 of a detected file whose bytes were streamed (relay); older sides omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Failure {
    pub code: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ResultRequest {
    #[serde(default)]
    pub report: Option<Report>,
    #[serde(default)]
    pub failure: Option<Failure>,
    /// A file this job moved into quarantine.
    #[serde(default)]
    pub quarantine: Option<crate::quarantine::Held>,
    /// When the job ended by the agent's clock (unix ms); older agents send none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<i64>,
}

/// 2020-01-01: a clock before this was never set.
const CLOCK_SET: i64 = 1_577_836_800_000;

/// The time an agent says something happened, for something that arrived at `now`. It is a
/// claim: never later than `now`, and `None` from an agent whose clock was not set.
pub fn claimed_time(at: Option<i64>, now: i64) -> Option<i64> {
    at.filter(|t| *t >= CLOCK_SET).map(|t| t.min(now))
}

/// Something the agent saw on its own: a real-time scan or a touched canary.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum AgentEvent {
    Scan {
        path: String,
        #[serde(default)]
        report: Option<Report>,
        #[serde(default)]
        failure: Option<Failure>,
        /// When it happened by the agent's clock (unix ms); older agents send none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<i64>,
    },
    Canary {
        path: String,
        what: String,
        /// When it happened by the agent's clock (unix ms); older agents send none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<i64>,
    },
    /// Falco alerts from the agent's host.
    Falco { alerts: Vec<crate::falco::Alert> },
    /// A new AIDE or rkhunter run on the agent's host.
    Integrity { report: crate::integrity::Report },
    /// What the host's drift check unit wrote, with the report's mtime (unix ms).
    Drift { snapshot: String, ran_at: i64 },
    /// What the host's mirror facts unit wrote, with the file's mtime (unix ms).
    Mirror { snapshot: String, ran_at: i64 },
    /// Which changes the host's AIDE unit found package updates for, with the file's mtime (unix ms).
    Updates { notes: String, ran_at: i64 },
    /// What the host's firewall snapshot unit wrote.
    Firewall { snapshot: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody<'a> {
    pub error: &'a str,
}

pub fn clean(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

impl Report {
    pub fn from_clamd(r: clamd::ScanReport) -> Self {
        Self {
            ok: r.ok,
            detections: r
                .detections
                .into_iter()
                .map(|d| Entry {
                    path: d.path,
                    text: d.signature,
                    sha256: d.sha256,
                })
                .collect(),
            errors: r
                .errors
                .into_iter()
                .map(|e| Entry {
                    path: e.path,
                    text: e.message,
                    sha256: None,
                })
                .collect(),
            skipped: None,
            always: Vec::new(),
            limits: None,
        }
    }

    /// The file systems scanned every time, bounded: an agent's words end up on a page.
    pub fn always_text(&self) -> Option<String> {
        let names: Vec<String> = self.always.iter().take(8).map(|n| clean(n, 24)).collect();
        (!names.is_empty()).then(|| names.join(", "))
    }

    /// Trim to what the server accepts: detections are kept first, then errors, with a note for the rest.
    pub fn fit(&mut self, max_bytes: usize) {
        let size = |e: &Entry| e.path.len() + e.text.len() + 32;
        for e in self.detections.iter_mut().chain(self.errors.iter_mut()) {
            e.path = clean(&e.path, 4096);
            e.text = clean(&e.text, 512);
        }
        let mut budget = max_bytes.saturating_sub(4096);
        let mut dropped = 0usize;
        let mut keep = |list: &mut Vec<Entry>| {
            let mut n = 0;
            for e in list.iter() {
                let s = size(e);
                if n >= MAX_ENTRIES || s > budget {
                    break;
                }
                budget -= s;
                n += 1;
            }
            dropped += list.len() - n;
            list.truncate(n);
        };
        keep(&mut self.detections);
        keep(&mut self.errors);
        if dropped > 0 {
            self.errors.push(Entry {
                path: String::new(),
                text: format!(
                    "{dropped} more result line(s) were dropped by the agent; its log has them all."
                ),
                sha256: None,
            });
        }
    }

    /// Back to a clamd report, with sizes bounded: the agent is trusted to scan, not to fill the database.
    pub fn into_report(self) -> clamd::ScanReport {
        let dropped = self.detections.len().saturating_sub(MAX_ENTRIES)
            + self.errors.len().saturating_sub(MAX_ENTRIES);
        let mut errors: Vec<clamd::FileError> = self
            .errors
            .into_iter()
            .take(MAX_ENTRIES)
            .map(|e| clamd::FileError {
                path: clean(&e.path, 4096),
                message: clean(&e.text, 512),
            })
            .collect();
        if dropped > 0 {
            errors.push(clamd::FileError {
                path: String::new(),
                message: format!("{dropped} more result line(s) were dropped."),
            });
        }
        clamd::ScanReport {
            ok: self.ok,
            detections: self
                .detections
                .into_iter()
                .take(MAX_ENTRIES)
                .map(|d| clamd::Detection {
                    path: clean(&d.path, 4096),
                    signature: clean(&d.text, 256),
                    // Only a well-formed hash is kept: it ends up in a link.
                    sha256: d.sha256.filter(|h| crate::signature::is_sha256(h)),
                })
                .collect(),
            errors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_times_are_optional_and_only_a_claim() {
        let old: AgentEvent =
            serde_json::from_str(r#"{"type":"canary","path":"/c","what":"opened"}"#).expect("old");
        assert!(matches!(old, AgentEvent::Canary { at: None, .. }));
        // What an older version wrote to its queue or sends reads the same without the field.
        assert!(
            !serde_json::to_string(&old)
                .expect("json")
                .contains("\"at\"")
        );
        assert!(
            serde_json::from_str::<ResultRequest>("{}")
                .expect("old")
                .at
                .is_none()
        );

        let now = 1_800_000_000_000;
        assert_eq!(claimed_time(None, now), None);
        assert_eq!(claimed_time(Some(now - 5), now), Some(now - 5));
        assert_eq!(claimed_time(Some(i64::MAX), now), Some(now), "never later");
        for unset in [i64::MIN, 0, CLOCK_SET - 1] {
            assert_eq!(claimed_time(Some(unset), now), None);
        }
    }

    #[test]
    fn reports_fit_the_server_limit() {
        let mut r = Report {
            skipped: None,
            always: vec![],
            limits: None,
            ok: 3,
            detections: vec![Entry {
                path: "/d/x".into(),
                text: "Eicar".into(),
                sha256: None,
            }],
            errors: (0..50_000)
                .map(|i| Entry {
                    path: format!("/d/{i}/{}", "p".repeat(400)),
                    text: "Permission denied".into(),
                    sha256: None,
                })
                .collect(),
        };
        r.fit(1024 * 1024);
        let body = serde_json::to_vec(&r).expect("json");
        assert!(body.len() < 1024 * 1024, "{}", body.len());
        assert_eq!(r.detections.len(), 1, "detections kept first");
        assert!(
            r.errors
                .last()
                .is_some_and(|e| e.text.contains("dropped by the agent"))
        );
    }

    #[test]
    fn reports_are_bounded_and_cleaned() {
        let r = Report {
            skipped: None,
            always: vec![],
            limits: None,
            ok: 1,
            detections: vec![Entry {
                path: "/d/a\u{1b}[31m".into(),
                text: "X".repeat(1000),
                sha256: Some("AB".repeat(32)),
            }],
            errors: (0..MAX_ENTRIES + 5)
                .map(|i| Entry {
                    path: format!("/d/{i}"),
                    text: "e".into(),
                    sha256: None,
                })
                .collect(),
        }
        .into_report();
        assert_eq!(r.detections[0].path, "/d/a[31m");
        assert_eq!(r.detections[0].signature.len(), 256);
        assert_eq!(
            r.detections[0].sha256, None,
            "only lowercase hex hashes are kept"
        );
        assert_eq!(r.errors.len(), MAX_ENTRIES + 1);
        assert!(
            r.errors
                .last()
                .is_some_and(|e| e.message.starts_with("5 more"))
        );
    }
}
