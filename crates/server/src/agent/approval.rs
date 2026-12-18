//! Jobs an agent can check were approved by a person: signed with a passkey (WebAuthn)
//! or with an offline Ed25519 key. Turned on and set up on the agent host only
//! (`AGENT_TRUSTED_KEYS_FILE`, `AGENT_REQUIRE_SIGNED`, `AGENT_APPROVAL_ORIGIN`); the
//! server never decides which jobs need an approval or which keys count.
//!
//! What is signed is a canonical JSON payload ([`Payload`]): this agent's binding (derived
//! from its token), the jobs (id, kind, target), a validity window and a random nonce.
//! Passkey: the WebAuthn challenge is SHA-256 of [`DOMAIN`] and the payload. Offline key:
//! Ed25519 over [`DOMAIN`] and the payload.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use ring::signature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::policy::Perm;
use crate::auth::webauthn::{self, b64u, unb64u};

/// Failure code: the job needs an approval and came without one.
pub const UNSIGNED: &str = "AGENT_UNSIGNED";
/// Failure code: the approval did not verify, was for something else, or was used before.
pub const REFUSED: &str = "AGENT_APPROVAL_REFUSED";
/// Failure code: the approval's validity window is over.
pub const EXPIRED: &str = "AGENT_APPROVAL_EXPIRED";

/// In [`super::proto::PollResponse::features`]: this server holds jobs until they are approved.
pub const FEATURE: &str = "signed-jobs";

/// Prefix of everything signed, so a signature can never count for anything else.
pub const DOMAIN: &[u8] = b"palisade job approval v1\n";
const BINDING_DOMAIN: &str = "palisade agent binding v1\n";
pub const VERSION: u32 = 1;
/// Most jobs one approval covers.
pub const MAX_JOBS: usize = 50;
/// Largest payload, so approvals stay small in the database and on the wire.
pub const MAX_PAYLOAD: usize = 256 * 1024;
/// How long an approval the server prepares is valid.
pub const TTL_SECS: i64 = 2 * 3600;
/// The longest validity window an agent accepts.
pub const MAX_TTL_SECS: i64 = 24 * 3600;
/// Clock difference allowed between the signer and the agent.
pub const SKEW_SECS: i64 = 300;
/// Used approvals an agent remembers; with more still valid it refuses new ones (fails closed).
pub const MAX_USED: usize = 20_000;
/// Most trusted keys in one file.
pub const MAX_KEYS: usize = 64;
/// What needs an approval when AGENT_TRUSTED_KEYS_FILE is set and AGENT_REQUIRE_SIGNED is not.
pub const DEFAULT_KINDS: [Perm; 4] = [
    Perm::Timers,
    Perm::Baseline,
    Perm::Firewall,
    Perm::Quarantine,
];
/// What `palisade sign-job` prints and the approvals page takes.
pub const SIG_PREFIX: &str = "pal_sig1.";
/// File in DATA_DIR where an agent remembers the approvals it used.
pub const USED_FILE: &str = "approvals-used";

/// One job as it is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRef {
    pub id: String,
    pub kind: String,
    pub target: String,
}

/// What a person approves. Encoded as compact JSON with the fields in this order;
/// an agent accepts only that exact encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub v: u32,
    /// The agent's binding: see [`binding`].
    pub agent: String,
    pub jobs: Vec<JobRef>,
    /// Valid from (unix seconds).
    pub nbf: i64,
    /// Valid until (unix seconds).
    pub exp: i64,
    /// 128 random bits, base64url.
    pub nonce: String,
}

impl Payload {
    pub fn new(agent: String, jobs: Vec<JobRef>, now: i64) -> Self {
        let mut n = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut n);
        Self {
            v: VERSION,
            agent,
            jobs,
            nbf: now,
            exp: now + TTL_SECS,
            nonce: b64u(&n),
        }
    }

    /// The canonical bytes that are signed.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Read a payload; anything but its canonical encoding is refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_PAYLOAD {
            return Err("the payload is too large".into());
        }
        let p: Self =
            serde_json::from_slice(bytes).map_err(|_| "the payload is not readable".to_owned())?;
        if p.encode() != bytes {
            return Err("the payload is not in canonical form".into());
        }
        if p.v != VERSION {
            return Err(format!("payload version {} is not supported", p.v));
        }
        if p.jobs.is_empty() || p.jobs.len() > MAX_JOBS {
            return Err("the payload names no jobs or too many".into());
        }
        Ok(p)
    }

    pub fn covers(&self, job: &JobRef) -> bool {
        self.jobs.iter().any(|j| j == job)
    }
}

/// SHA-256 of [`DOMAIN`] and the payload: the WebAuthn challenge.
pub fn digest(payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(payload);
    h.finalize().into()
}

/// The WebAuthn challenge for a payload, as the browser's client data carries it.
pub fn challenge(payload: &[u8]) -> String {
    b64u(&digest(payload))
}

/// An agent's binding from the stored hash of its token: both sides can work it out,
/// and it changes with the token. It does not reveal the hash.
pub fn binding(token_hash: &str) -> String {
    let d = Sha256::digest(format!("{BINDING_DOMAIN}{token_hash}").as_bytes());
    d.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// The binding of the agent holding `token`.
pub fn binding_for_token(token: &str) -> String {
    binding(&crate::auth::token::hash_secret(token))
}

/// The proof sent with a payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Proof {
    /// A WebAuthn assertion whose challenge is [`challenge`] of the payload (all base64url).
    Passkey {
        credential: String,
        authenticator_data: String,
        client_data_json: String,
        signature: String,
    },
    /// Ed25519 over [`DOMAIN`] and the payload (base64url).
    Ed25519 { key: String, signature: String },
}

/// A signed payload, stored with each job it covers and sent to the agent with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The canonical payload, base64url.
    pub payload: String,
    pub proof: Proof,
}

/// A key an agent host trusts, from AGENT_TRUSTED_KEYS_FILE. Public halves only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedKey {
    /// A passkey: its credential id and COSE public key, both base64url.
    Passkey { credential: String, cose: String },
    /// An offline Ed25519 public key (32 bytes).
    Ed25519 { public: Vec<u8> },
}

impl TrustedKey {
    /// The line for AGENT_TRUSTED_KEYS_FILE, without a comment.
    pub fn line(&self) -> String {
        match self {
            Self::Passkey { credential, cose } => format!("passkey {credential} {cose}"),
            Self::Ed25519 { public } => format!("ed25519 {}", b64u(public)),
        }
    }
}

/// Read AGENT_TRUSTED_KEYS_FILE: one key per line, `passkey CREDENTIAL_ID COSE_KEY [comment]`
/// or `ed25519 PUBLIC_KEY [comment]`; `#` starts a comment line.
pub fn parse_trusted(text: &str) -> Result<Vec<TrustedKey>, String> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |m: &str| format!("line {}: {m}", n + 1);
        let mut f = line.split_whitespace();
        let key = match (f.next(), f.next(), f.next()) {
            (Some("passkey"), Some(cred), Some(cose)) => {
                let id = unb64u(cred).map_err(|_| at("the credential id is not base64url"))?;
                if id.is_empty() || id.len() > 1023 {
                    return Err(at("the credential id has a wrong length"));
                }
                webauthn::check_public_key(cose).map_err(|e| at(&e))?;
                TrustedKey::Passkey {
                    credential: b64u(&id),
                    cose: cose.trim_end_matches('=').to_owned(),
                }
            }
            (Some("ed25519"), Some(k), _) => {
                let public = unb64u(k).map_err(|_| at("the key is not base64url"))?;
                if public.len() != 32 {
                    return Err(at("an Ed25519 public key is 32 bytes"));
                }
                TrustedKey::Ed25519 { public }
            }
            _ => {
                return Err(at(
                    "expected `passkey CREDENTIAL_ID COSE_KEY` or `ed25519 PUBLIC_KEY`",
                ));
            }
        };
        if !out.contains(&key) {
            out.push(key);
        }
        if out.len() > MAX_KEYS {
            return Err(format!("more than {MAX_KEYS} keys"));
        }
    }
    Ok(out)
}

/// Where passkey approvals must have been made: (origin, relying-party id).
pub fn origin_parts(origin: &url::Url) -> Result<(String, String), String> {
    let host = origin
        .host_str()
        .filter(|_| matches!(origin.scheme(), "https" | "http"))
        .ok_or("AGENT_APPROVAL_ORIGIN must be the address users open Palisade at, like https://palisade.example.com")?;
    if origin.path() != "/" || origin.query().is_some() {
        return Err(
            "AGENT_APPROVAL_ORIGIN is an origin only: scheme, host and port, no path".into(),
        );
    }
    let rp = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let rp = if host.starts_with('[') {
        format!("[{rp}]")
    } else {
        rp
    };
    Ok((origin.origin().ascii_serialization(), rp))
}

/// Why an approval was refused: the failure code and a reason for this host's log.
pub type Refusal = (&'static str, String);

/// Check an approval for one job: the signature by a trusted key, the payload's
/// agent and job, and its validity window. Replays are checked by [`Signing::check`].
pub fn verify(
    a: &Approval,
    keys: &[TrustedKey],
    origin: Option<&(String, String)>,
    agent: &str,
    job: &JobRef,
    now: i64,
) -> Result<Payload, Refusal> {
    let bad = |m: &str| (REFUSED, m.to_owned());
    let payload = unb64u(&a.payload).map_err(|_| bad("the payload is not base64url"))?;
    if payload.len() > MAX_PAYLOAD {
        return Err(bad("the payload is too large"));
    }
    match &a.proof {
        Proof::Passkey {
            credential,
            authenticator_data,
            client_data_json,
            signature,
        } => {
            let Some(cose) = keys.iter().find_map(|k| match k {
                TrustedKey::Passkey {
                    credential: c,
                    cose,
                } if c == credential.trim_end_matches('=') => Some(cose),
                _ => None,
            }) else {
                return Err(bad("signed with a passkey this host does not trust"));
            };
            let Some((origin, rp_id)) = origin else {
                return Err(bad("AGENT_APPROVAL_ORIGIN is not set"));
            };
            let (Ok(ad), Ok(cd), Ok(sig)) = (
                unb64u(authenticator_data),
                unb64u(client_data_json),
                unb64u(signature),
            ) else {
                return Err(bad("the passkey answer is not base64url"));
            };
            webauthn::verify_assertion(&cd, &ad, &sig, &challenge(&payload), origin, rp_id, cose)
                .map_err(|e| (REFUSED, format!("the passkey signature was refused: {e}")))?;
        }
        Proof::Ed25519 { key, signature } => {
            let public = unb64u(key).map_err(|_| bad("the key is not base64url"))?;
            if !keys
                .iter()
                .any(|k| matches!(k, TrustedKey::Ed25519 { public: p } if *p == public))
            {
                return Err(bad("signed with a key this host does not trust"));
            }
            let sig = unb64u(signature).map_err(|_| bad("the signature is not base64url"))?;
            let mut msg = DOMAIN.to_vec();
            msg.extend_from_slice(&payload);
            signature::UnparsedPublicKey::new(&signature::ED25519, &public)
                .verify(&msg, &sig)
                .map_err(|_| bad("the Ed25519 signature does not verify"))?;
        }
    }
    let p = Payload::decode(&payload).map_err(|e| (REFUSED, e))?;
    if p.agent != agent {
        return Err(bad(
            "the approval is for another agent (or this agent's token changed)",
        ));
    }
    if !p.covers(job) {
        return Err(bad(
            "the approval does not cover this job: its id, kind or target differ",
        ));
    }
    if p.exp <= p.nbf || p.exp - p.nbf > MAX_TTL_SECS {
        return Err(bad("the approval's validity window is longer than a day"));
    }
    if p.nbf > now + SKEW_SECS {
        return Err(bad("the approval is not valid yet (check the clocks)"));
    }
    if now > p.exp + SKEW_SECS {
        return Err((EXPIRED, "the approval has expired".into()));
    }
    Ok(p)
}

/// The key under which a used approval is remembered: its nonce and the job.
fn used_key(nonce: &str, job: &str) -> String {
    let mut h = Sha256::new();
    h.update(nonce.as_bytes());
    h.update([0]);
    h.update(job.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Approvals already used, until they expire; kept in a file so a restart does not forget them.
struct Used {
    path: Option<PathBuf>,
    /// key to the time (unix seconds) after which it can be forgotten.
    seen: HashMap<String, i64>,
}

impl Used {
    fn load(path: Option<PathBuf>, now: i64) -> Result<Self, String> {
        let mut seen = HashMap::new();
        if let Some(p) = &path {
            match std::fs::read_to_string(p) {
                Ok(text) => {
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        let parsed = line
                            .split_once(' ')
                            .and_then(|(t, k)| Some((t.parse::<i64>().ok()?, k)))
                            .filter(|(_, k)| {
                                k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit())
                            });
                        let Some((until, k)) = parsed else {
                            return Err(format!(
                                "{} is damaged; fix or remove it (approvals used in the last day could then be replayed)",
                                p.display()
                            ));
                        };
                        if until >= now {
                            seen.insert(k.to_owned(), until);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
            }
        }
        let u = Self { path, seen };
        u.save()?;
        Ok(u)
    }

    fn save(&self) -> Result<(), String> {
        let Some(p) = &self.path else {
            return Ok(());
        };
        let mut body = String::with_capacity(self.seen.len() * 80);
        for (k, t) in &self.seen {
            body.push_str(&format!("{t} {k}\n"));
        }
        super::client::write_atomic(p, body.as_bytes(), 0o600)
            .map_err(|e| format!("cannot write {}: {e}", p.display()))
    }

    /// Remember a use; refused if it was seen, if too many are remembered, or if it cannot be kept.
    fn take(&mut self, key: String, until: i64, now: i64) -> Result<(), Refusal> {
        self.seen.retain(|_, t| *t >= now);
        if self.seen.contains_key(&key) {
            return Err((REFUSED, "the approval was already used for this job".into()));
        }
        if self.seen.len() >= MAX_USED {
            return Err((
                REFUSED,
                "too many approvals in the last day to remember another one".into(),
            ));
        }
        self.seen.insert(key.clone(), until);
        if let Err(e) = self.save() {
            self.seen.remove(&key);
            return Err((REFUSED, e));
        }
        Ok(())
    }
}

/// This agent host's signed-jobs settings.
pub struct Signing {
    kinds: BTreeSet<Perm>,
    keys: Vec<TrustedKey>,
    origin: Option<(String, String)>,
    agent: String,
    used: std::sync::Mutex<Used>,
}

impl Signing {
    /// `kinds` from AGENT_REQUIRE_SIGNED (empty: [`DEFAULT_KINDS`]), the trusted keys,
    /// AGENT_APPROVAL_ORIGIN, this agent's token, and the file of used approvals.
    pub fn new(
        kinds: BTreeSet<Perm>,
        keys: Vec<TrustedKey>,
        origin: Option<&url::Url>,
        token: &str,
        used: Option<PathBuf>,
    ) -> Result<Self, String> {
        if keys.is_empty() {
            return Err("AGENT_TRUSTED_KEYS_FILE holds no keys".into());
        }
        let origin = origin.map(origin_parts).transpose()?;
        if origin.is_none() && keys.iter().any(|k| matches!(k, TrustedKey::Passkey { .. })) {
            return Err(
                "AGENT_TRUSTED_KEYS_FILE trusts a passkey: set AGENT_APPROVAL_ORIGIN to the address users open Palisade at"
                    .into(),
            );
        }
        let kinds = if kinds.is_empty() {
            DEFAULT_KINDS.into_iter().collect()
        } else {
            kinds
        };
        Ok(Self {
            kinds,
            keys,
            origin,
            agent: binding_for_token(token),
            used: std::sync::Mutex::new(Used::load(used, now_secs())?),
        })
    }

    /// Load the settings from the agent's configuration; None when signed jobs are off.
    pub fn from_config(cfg: &crate::config::Config, token: &str) -> anyhow::Result<Option<Self>> {
        let Some(file) = &cfg.agent_trusted_keys_file else {
            if !cfg.agent_require_signed.is_empty() {
                anyhow::bail!(
                    "AGENT_REQUIRE_SIGNED is set but AGENT_TRUSTED_KEYS_FILE is not: name the file with the approvers' public keys"
                );
            }
            return Ok(None);
        };
        let text = std::fs::read_to_string(file).map_err(|e| {
            anyhow::anyhow!(
                "cannot read AGENT_TRUSTED_KEYS_FILE {}: {e}",
                file.display()
            )
        })?;
        let keys = parse_trusted(&text)
            .map_err(|e| anyhow::anyhow!("AGENT_TRUSTED_KEYS_FILE {}: {e}", file.display()))?;
        let kinds = super::policy::parse(&cfg.agent_require_signed).map_err(|e| {
            anyhow::anyhow!("AGENT_REQUIRE_SIGNED: {}", e.replace("AGENT_ALLOW ", ""))
        })?;
        // Where used approvals are remembered; a write error below says what is wrong.
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        let used = cfg.data_dir.join(USED_FILE);
        Self::new(
            kinds,
            keys,
            cfg.agent_approval_origin.as_ref(),
            token,
            Some(used),
        )
        .map(Some)
        .map_err(|e| anyhow::anyhow!(e))
    }

    pub fn requires(&self, p: Perm) -> bool {
        self.kinds.contains(&p)
    }

    pub fn kinds(&self) -> String {
        self.kinds
            .iter()
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn agent(&self) -> &str {
        &self.agent
    }

    /// What the agent tells the server, so it can hold jobs for an approval: public data only.
    pub fn info(&self) -> super::proto::SigningInfo {
        super::proto::SigningInfo {
            kinds: self.kinds.iter().map(|p| p.name().to_owned()).collect(),
            keys: self.keys.iter().map(TrustedKey::line).collect(),
            origin: self.origin.as_ref().map(|(o, _)| o.clone()),
        }
    }

    /// Check a job's approval and use it up.
    pub fn check(
        &self,
        approval: Option<&Approval>,
        job: &JobRef,
        now: i64,
    ) -> Result<Payload, Refusal> {
        let Some(a) = approval else {
            return Err((UNSIGNED, "the job came without an approval".into()));
        };
        let p = verify(a, &self.keys, self.origin.as_ref(), &self.agent, job, now)?;
        let mut used = self
            .used
            .lock()
            .map_err(|_| (REFUSED, "internal error".to_owned()))?;
        used.take(used_key(&p.nonce, &job.id), p.exp + SKEW_SECS, now)?;
        Ok(p)
    }
}

pub fn now_secs() -> i64 {
    crate::db::now_ms() / 1000
}

/// Does a job of this kind and target need an approval on an agent with these settings?
pub fn needed(info: &super::proto::SigningInfo, kind: &str, target: &str) -> bool {
    super::policy::classify(kind, target).is_some_and(|p| info.kinds.iter().any(|k| k == p.name()))
}

/// Job kinds whose permission does not depend on the target, so the server can hold
/// them (until approved) in its query: the ones an agent with these settings requires.
pub fn held_kinds(info: &super::proto::SigningInfo) -> Vec<&'static str> {
    [
        crate::scan::KIND_PATH,
        crate::schedule::KIND_CONTROL,
        crate::quarantine::KIND,
    ]
    .into_iter()
    .filter(|k| needed(info, k, ""))
    .collect()
}

/// Parse a pasted `pal_sig1.KEY.SIGNATURE` into an Ed25519 proof.
pub fn parse_sig_token(s: &str) -> Option<Proof> {
    let rest = s.trim().strip_prefix(SIG_PREFIX)?;
    let (key, sig) = rest.split_once('.')?;
    let (k, g) = (unb64u(key).ok()?, unb64u(sig).ok()?);
    (k.len() == 32 && g.len() == 64).then(|| Proof::Ed25519 {
        key: b64u(&k),
        signature: b64u(&g),
    })
}

// ---- the offline key: `palisade sign-job` ----

fn pem(der: &[u8]) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    // nosemgrep: secrets.gitleaks.private-key, secrets.gitleaks.private-key.private-key -- the PEM header literal, not a key
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

/// Read an Ed25519 private key: PKCS#8 PEM, as `sign-job --new-key` or `openssl genpkey -algorithm ed25519` write it.
pub fn load_key(path: &Path) -> anyhow::Result<signature::Ed25519KeyPair> {
    use base64::Engine;
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read the key file {}: {e}", path.display()))?;
    let b: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b)
        .map_err(|_| anyhow::anyhow!("{} is not a PEM private key", path.display()))?;
    signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
        .map_err(|_| anyhow::anyhow!("{} is not an Ed25519 private key", path.display()))
}

/// The AGENT_TRUSTED_KEYS_FILE line for a key pair.
pub fn public_line(k: &signature::Ed25519KeyPair, comment: &str) -> String {
    use signature::KeyPair;
    let line = TrustedKey::Ed25519 {
        public: k.public_key().as_ref().to_vec(),
    }
    .line();
    if comment.is_empty() {
        line
    } else {
        format!("{line} {comment}")
    }
}

/// Make a new key file (mode 0600, never overwritten); returns its public line.
pub fn new_key(path: &Path) -> anyhow::Result<String> {
    if path.exists() {
        anyhow::bail!("{} already exists; it is never overwritten", path.display());
    }
    let rng = ring::rand::SystemRandom::new();
    let doc = signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("could not make a key"))?;
    super::client::write_atomic(path, pem(doc.as_ref()).as_bytes(), 0o600)?;
    let k = load_key(path)?;
    Ok(public_line(&k, "offline"))
}

/// A readable summary of a payload, for the person about to sign it.
pub fn describe(p: &Payload) -> String {
    let mut s = format!(
        "Agent: {}\n  (compare with `agent.signing binding=` in that agent's log)\nValid: {} to {}\nJobs ({}):\n",
        p.agent,
        crate::timefmt::rfc3339(p.nbf.saturating_mul(1000)),
        crate::timefmt::rfc3339(p.exp.saturating_mul(1000)),
        p.jobs.len()
    );
    for j in &p.jobs {
        s.push_str(&format!(
            "  {} {} (job {})\n",
            crate::agent::proto::clean(&j.kind, 32),
            crate::agent::proto::clean(&j.target, 4096),
            crate::agent::proto::clean(&j.id, 64)
        ));
    }
    s
}

/// Read a pasted payload (base64url): (payload, its bytes).
pub fn read_payload(text: &str) -> anyhow::Result<(Payload, Vec<u8>)> {
    let bytes = unb64u(text.trim()).map_err(|_| anyhow::anyhow!("the payload is not base64url"))?;
    let p = Payload::decode(&bytes).map_err(|e| anyhow::anyhow!(e))?;
    Ok((p, bytes))
}

/// Sign a payload: the `pal_sig1.` line to paste back into Palisade.
pub fn sign(k: &signature::Ed25519KeyPair, payload: &[u8]) -> String {
    use signature::KeyPair;
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(payload);
    format!(
        "{SIG_PREFIX}{}.{}",
        b64u(k.public_key().as_ref()),
        b64u(k.sign(&msg).as_ref())
    )
}

/// `palisade sign-job`.
pub fn sign_job_main(a: &crate::config::SignJobArgs) -> anyhow::Result<()> {
    use std::io::BufRead;
    if a.new_key {
        println!("{}", new_key(&a.key)?);
        eprintln!(
            "Key written to {} (mode 0600). Add the line above to AGENT_TRUSTED_KEYS_FILE on each agent host.",
            a.key.display()
        );
        return Ok(());
    }
    let k = load_key(&a.key)?;
    if a.public {
        println!("{}", public_line(&k, "offline"));
        return Ok(());
    }
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let text = match &a.payload {
        Some(p) => p.clone(),
        None => {
            eprintln!("Paste the payload from the approvals page, then press Enter:");
            lines.next().transpose()?.unwrap_or_default()
        }
    };
    let (p, bytes) = read_payload(&text)?;
    eprint!("{}", describe(&p));
    if !a.yes {
        eprintln!("Sign this? Type yes and press Enter:");
        let answer = lines.next().transpose()?.unwrap_or_default();
        if answer.trim() != "yes" {
            anyhow::bail!("not signed");
        }
    }
    println!("{}", sign(&k, &bytes));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::webauthn::testkit::SoftKey;

    const O: &str = "https://palisade.example.com";
    const RP: &str = "palisade.example.com";

    fn job() -> JobRef {
        JobRef {
            id: "0190-job".into(),
            kind: "QUARANTINE".into(),
            target: r#"{"op":"delete","id":"ab12"}"#.into(),
        }
    }

    fn origin() -> (String, String) {
        (O.into(), RP.into())
    }

    fn payload(now: i64) -> Payload {
        Payload::new(binding_for_token("pal_agent_test"), vec![job()], now)
    }

    fn ed_key() -> signature::Ed25519KeyPair {
        let rng = ring::rand::SystemRandom::new();
        let doc = signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("gen");
        signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("key")
    }

    fn ed_trusted(k: &signature::Ed25519KeyPair) -> TrustedKey {
        use signature::KeyPair;
        TrustedKey::Ed25519 {
            public: k.public_key().as_ref().to_vec(),
        }
    }

    fn ed_approval(k: &signature::Ed25519KeyPair, p: &Payload) -> Approval {
        let bytes = p.encode();
        Approval {
            payload: b64u(&bytes),
            proof: parse_sig_token(&sign(k, &bytes)).expect("token"),
        }
    }

    fn passkey_approval(sk: &mut SoftKey, p: &Payload, origin: &str, rp: &str) -> Approval {
        let bytes = p.encode();
        let (cd, ad, sig) = sk.sign(&challenge(&bytes), origin, rp);
        Approval {
            payload: b64u(&bytes),
            proof: Proof::Passkey {
                credential: b64u(&sk.cred_id),
                authenticator_data: b64u(&ad),
                client_data_json: b64u(&cd),
                signature: b64u(&sig),
            },
        }
    }

    fn passkey_trusted(sk: &SoftKey) -> TrustedKey {
        TrustedKey::Passkey {
            credential: b64u(&sk.cred_id),
            cose: sk.public_key(),
        }
    }

    #[test]
    fn the_encoding_is_stable() {
        let p = Payload {
            v: 1,
            agent: "00112233445566778899aabbccddeeff".into(),
            jobs: vec![job()],
            nbf: 1_700_000_000,
            exp: 1_700_007_200,
            nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        let text = String::from_utf8(p.encode()).expect("utf8");
        assert_eq!(
            text,
            r#"{"v":1,"agent":"00112233445566778899aabbccddeeff","jobs":[{"id":"0190-job","kind":"QUARANTINE","target":"{\"op\":\"delete\",\"id\":\"ab12\"}"}],"nbf":1700000000,"exp":1700007200,"nonce":"AAAAAAAAAAAAAAAAAAAAAA"}"#
        );
        assert_eq!(
            challenge(text.as_bytes()),
            "GXln-pVbgnD0GwvCknfygnri7pACaigo5cnEDA9d17g",
            "the challenge is SHA-256 of the domain and the payload"
        );
        assert_eq!(Payload::decode(text.as_bytes()), Ok(p));
        // Same meaning, other bytes: refused, so a signature covers exactly one reading.
        let spaced = text.replacen(r#""v":1"#, r#""v": 1"#, 1);
        assert!(Payload::decode(spaced.as_bytes()).is_err());
        let extra = text.replacen(r#"{"v":1"#, r#"{"x":0,"v":1"#, 1);
        assert!(Payload::decode(extra.as_bytes()).is_err());
        assert_eq!(binding("ab").len(), 32);
        assert_ne!(binding("ab"), binding("ac"));
    }

    #[test]
    fn a_passkey_approval_is_accepted_and_bound_to_everything() {
        let now = now_secs();
        let mut sk = SoftKey::new();
        let keys = vec![passkey_trusted(&sk)];
        let me = binding_for_token("pal_agent_test");
        let p = payload(now);
        let a = passkey_approval(&mut sk, &p, O, RP);
        assert_eq!(
            verify(&a, &keys, Some(&origin()), &me, &job(), now),
            Ok(p.clone())
        );
        // Another job, kind or target is not covered.
        let mut other = job();
        other.target = r#"{"op":"delete","id":"ff00"}"#.into();
        assert_eq!(
            verify(&a, &keys, Some(&origin()), &me, &other, now).map_err(|e| e.0),
            Err(REFUSED)
        );
        // Another agent.
        let them = binding_for_token("pal_agent_other");
        assert!(verify(&a, &keys, Some(&origin()), &them, &job(), now).is_err());
        // A tampered payload breaks the challenge.
        let mut t = a.clone();
        let mut evil = p.clone();
        evil.jobs[0].target = r#"{"op":"delete","id":"ff00"}"#.into();
        t.payload = b64u(&evil.encode());
        assert!(
            verify(&t, &keys, Some(&origin()), &me, &evil.jobs[0], now)
                .is_err_and(|e| e.1.contains("passkey signature"))
        );
        // Made on another site, or for another relying party.
        let wrong_rp = passkey_approval(&mut sk, &p, O, "evil.example");
        assert!(verify(&wrong_rp, &keys, Some(&origin()), &me, &job(), now).is_err());
        let wrong_origin = passkey_approval(&mut sk, &p, "https://evil.example", RP);
        assert!(verify(&wrong_origin, &keys, Some(&origin()), &me, &job(), now).is_err());
        // A passkey this host does not trust.
        let mut stranger = SoftKey::new();
        stranger.cred_id = b"another".to_vec();
        let s = passkey_approval(&mut stranger, &p, O, RP);
        assert!(
            verify(&s, &keys, Some(&origin()), &me, &job(), now)
                .is_err_and(|e| e.1.contains("does not trust"))
        );
        // Same credential id, other key: the signature fails.
        let mut twin = SoftKey::new();
        twin.cred_id = sk.cred_id.clone();
        let tw = passkey_approval(&mut twin, &p, O, RP);
        assert!(verify(&tw, &keys, Some(&origin()), &me, &job(), now).is_err());
    }

    #[test]
    fn an_offline_approval_is_accepted_and_windows_are_kept() {
        let now = now_secs();
        let k = ed_key();
        let keys = vec![ed_trusted(&k)];
        let me = binding_for_token("pal_agent_test");
        let p = payload(now);
        assert!(verify(&ed_approval(&k, &p), &keys, None, &me, &job(), now).is_ok());
        // Expired, not yet valid, too long.
        let mut old = payload(now - 3 * 3600);
        old.exp = now - SKEW_SECS - 1;
        assert_eq!(
            verify(&ed_approval(&k, &old), &keys, None, &me, &job(), now).map_err(|e| e.0),
            Err(EXPIRED)
        );
        let mut later = payload(now + 3600);
        later.exp = now + 7200;
        assert!(verify(&ed_approval(&k, &later), &keys, None, &me, &job(), now).is_err());
        let mut long = payload(now);
        long.exp = now + MAX_TTL_SECS + 1;
        assert!(verify(&ed_approval(&k, &long), &keys, None, &me, &job(), now).is_err());
        // Another key.
        let other = ed_key();
        assert!(
            verify(&ed_approval(&other, &p), &keys, None, &me, &job(), now)
                .is_err_and(|e| e.1.contains("does not trust"))
        );
        // A signature over other bytes.
        let mut a = ed_approval(&k, &p);
        let mut q = p.clone();
        q.nonce = "BBBBBBBBBBBBBBBBBBBBBB".into();
        a.payload = b64u(&q.encode());
        assert!(
            verify(&a, &keys, None, &me, &job(), now)
                .is_err_and(|e| e.1.contains("does not verify"))
        );
        // A passkey answer is no use without a passkey key, and the other way round.
        let mut sk = SoftKey::new();
        let pa = passkey_approval(&mut sk, &p, O, RP);
        assert!(verify(&pa, &keys, Some(&origin()), &me, &job(), now).is_err());
    }

    #[test]
    fn approvals_work_once_even_across_restarts() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let dir = std::env::temp_dir().join(format!("palisade-approval-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join(USED_FILE);
        let k = ed_key();
        let token = "pal_agent_test";
        let mk = || {
            Signing::new(
                BTreeSet::new(),
                vec![ed_trusted(&k)],
                None,
                token,
                Some(file.clone()),
            )
            .expect("signing")
        };
        let s = mk();
        assert!(s.requires(Perm::Quarantine) && s.requires(Perm::Firewall));
        assert!(
            !s.requires(Perm::Scan),
            "plain scans stay unsigned by default"
        );
        let now = now_secs();
        let mut two = payload(now);
        let second = JobRef {
            id: "0190-job-2".into(),
            ..job()
        };
        two.jobs.push(second.clone());
        let a = ed_approval(&k, &two);
        assert_eq!(s.check(None, &job(), now).map_err(|e| e.0), Err(UNSIGNED));
        assert!(s.check(Some(&a), &job(), now).is_ok());
        assert!(
            s.check(Some(&a), &job(), now)
                .is_err_and(|e| e.1.contains("already used"))
        );
        // One approval may cover several jobs; each is used once.
        assert!(s.check(Some(&a), &second, now).is_ok());
        drop(s);
        let s = mk();
        assert!(
            s.check(Some(&a), &job(), now).is_err(),
            "remembered after a restart"
        );
        // A damaged file stops the agent instead of forgetting.
        std::fs::write(&file, "nonsense\n").expect("write");
        assert!(
            Signing::new(
                BTreeSet::new(),
                vec![ed_trusted(&k)],
                None,
                token,
                Some(file)
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_fail_closed() {
        let sk = SoftKey::new();
        assert!(Signing::new(BTreeSet::new(), Vec::new(), None, "t", None).is_err());
        assert!(
            Signing::new(BTreeSet::new(), vec![passkey_trusted(&sk)], None, "t", None)
                .is_err_and(|e| e.contains("AGENT_APPROVAL_ORIGIN"))
        );
        let o = url::Url::parse(O).expect("url");
        assert!(
            Signing::new(
                BTreeSet::new(),
                vec![passkey_trusted(&sk)],
                Some(&o),
                "t",
                None
            )
            .is_ok()
        );
        let path = url::Url::parse("https://palisade.example.com/x").expect("url");
        assert!(origin_parts(&path).is_err());
        assert_eq!(
            origin_parts(&url::Url::parse("https://h.example:8443").expect("url")),
            Ok(("https://h.example:8443".into(), "h.example".into()))
        );
    }

    #[test]
    fn trusted_key_files_are_read_strictly() {
        let sk = SoftKey::new();
        let k = ed_key();
        let text = format!(
            "# approvers\n{} alice/YubiKey\n\n{} offline\n",
            passkey_trusted(&sk).line(),
            ed_trusted(&k).line()
        );
        let keys = parse_trusted(&text).expect("parse");
        assert_eq!(keys, vec![passkey_trusted(&sk), ed_trusted(&k)]);
        assert!(parse_trusted("ed25519 AAAA").is_err_and(|e| e.starts_with("line 1")));
        assert!(parse_trusted("rsa AAAA").is_err());
        assert!(parse_trusted("passkey AAAA bm90LWNib3I").is_err());
        assert_eq!(parse_trusted("# nothing\n").expect("empty"), Vec::new());
    }

    #[test]
    fn the_signing_tool_round_trips() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let dir = std::env::temp_dir().join(format!("palisade-signjob-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("key.pem");
        let line = new_key(&path).expect("new");
        assert!(new_key(&path).is_err(), "never overwritten");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let keys = parse_trusted(&line).expect("public line parses");
        let k = load_key(&path).expect("load");
        let now = now_secs();
        let p = payload(now);
        let pasted = b64u(&p.encode());
        let (read, bytes) = read_payload(&pasted).expect("read");
        assert_eq!(read, p);
        assert!(describe(&read).contains("QUARANTINE"));
        // The binding is printed next to where to find it on the host.
        let d = describe(&read);
        assert!(d.contains(&format!("Agent: {}\n", read.agent)), "{d}");
        assert!(d.contains("agent.signing binding="), "{d}");
        let token = sign(&k, &bytes);
        let a = Approval {
            payload: pasted,
            proof: parse_sig_token(&token).expect("token"),
        };
        let me = binding_for_token("pal_agent_test");
        assert!(verify(&a, &keys, None, &me, &job(), now).is_ok());
        assert!(parse_sig_token("pal_sig1.AAAA.BBBB").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
