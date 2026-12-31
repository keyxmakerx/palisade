//! `palisade agent`: take jobs from a server and scan with the local clamd.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use reqwest::Url;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore};

use super::outbox::{Item, Outbox};
use super::proto::{
    AgentEvent, Assignment, Failure, PROTOCOL, PollRequest, PollResponse, Report, ResultRequest,
};
use crate::config::Config;
use crate::db::now_ms;
use crate::scan;

/// Unhealthy after this long without a successful poll.
const HEALTHY_WITHIN_MS: i64 = 120_000;

struct Agent {
    cfg: Config,
    http: reqwest::Client,
    /// Never reuses a connection, so a firewall confirmation proves a new one gets through.
    fresh: reqwest::Client,
    /// What this host lets the server have it do; set here, never by the server.
    policy: super::policy::Policy,
    base: Url,
    token: String,
    clamd: clamd::Client,
    /// Whether this host's clamd is down, so scans wait for it together (A1).
    health: crate::outage::ClamdHealth,
    slots: Arc<Semaphore>,
    freed: Notify,
    running: Mutex<HashSet<String>>,
    /// Stops a running scan when the server cancels it.
    stops: std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
    /// Results and events not delivered yet, sent in order.
    outbox: Outbox,
    last_ok: AtomicI64,
    clamd_version: Mutex<(i64, Option<String>)>,
    conf: crate::clamdconf::Cache,
    canaries: tokio::sync::watch::Sender<Vec<crate::canary::Spec>>,
    canary_states: std::sync::Mutex<Option<crate::canary::States>>,
    /// Palisade host-check units on this host, read every 5 minutes and after each action.
    host_units: std::sync::Mutex<Option<crate::hostchecks::UnitStates>>,
    /// Pending OS updates: the latest check, numbered, and the number the server has.
    updates: std::sync::Mutex<Option<(u64, crate::updates::Snapshot)>>,
    updates_sent: AtomicU64,
    /// The server said on its last answer that it stores updates (protocol feature).
    server_takes_updates: std::sync::atomic::AtomicBool,
    /// A firewall plan the host is waiting to hear we still reach the server for.
    firewall_pending: std::sync::Mutex<Option<(String, std::time::Instant)>>,
    /// AGENT_RELAY: no clamd here; files go to the server's clamd over this link.
    relay: Option<super::relay_client::Link>,
    /// AGENT_TRUSTED_KEYS_FILE: jobs that run only with an approval signed by one of these keys.
    signing: Option<super::approval::Signing>,
    /// Warned once that the server does not hold jobs for approvals.
    warned_unsigned_server: std::sync::atomic::AtomicBool,
    /// AGENT_SIGNATURES_DIR: extra signatures from the server go into this host's clamd.
    sigs: Option<Arc<crate::sigsets::agent::Sync>>,
    /// The server said on its last answer that it takes extra-signature reports.
    server_takes_signatures: std::sync::atomic::AtomicBool,
    /// The server keys this agent trusts, when AGENT_SERVER_FINGERPRINT pins the server over HTTPS.
    pins: Option<Arc<super::pins::Pins>>,
    /// The server moved to another key: the next poll ends its connection, so a new one uses it.
    reconnect: std::sync::atomic::AtomicBool,
    /// AUTOBLOCK: the response engine's blocks on this host.
    blocks: Arc<super::autoblock::Keeper>,
}

/// Check the agent settings and build the HTTP client, without connecting.
fn build(mut cfg: Config) -> anyhow::Result<Agent> {
    // SCAN_ROOTS= sets one empty folder.
    cfg.scan_roots.retain(|r| !r.as_os_str().is_empty());
    let Some(base) = cfg.agent_server_url.clone() else {
        anyhow::bail!("set AGENT_SERVER_URL to the server's address");
    };
    if !matches!(base.scheme(), "http" | "https") || base.host().is_none() {
        anyhow::bail!("AGENT_SERVER_URL must be an http(s) URL");
    }
    if !base.username().is_empty() || base.password().is_some() {
        anyhow::bail!("AGENT_SERVER_URL must not contain credentials");
    }
    if let Some(f) = &cfg.agent_token_file
        && let Err(e) = std::fs::read_to_string(f)
    {
        anyhow::bail!(
            "cannot read AGENT_TOKEN_FILE {}: {e}; create it as Hosts > Agents shows and run chown 10001:10001 on it",
            f.display()
        );
    }
    let Some(token) = cfg.agent_token() else {
        anyhow::bail!(
            "set AGENT_TOKEN_FILE to a file holding the token shown when the agent was added (Hosts > Agents); the file is empty or unset"
        );
    };
    if !token.starts_with(crate::db::agents::SECRET_PREFIX) {
        anyhow::bail!(
            "the agent token does not start with {}: copy the whole token from Hosts > Agents (New token makes another)",
            crate::db::agents::SECRET_PREFIX
        );
    }
    for p in &cfg.realtime_paths {
        if !super::path_in_roots(&roots_text(&cfg), &p.to_string_lossy()) {
            anyhow::bail!(
                "REALTIME_PATHS entry {} is not inside SCAN_ROOTS",
                p.display()
            );
        }
    }
    let allow =
        match &cfg.agent_allow_file {
            Some(f) => vec![std::fs::read_to_string(f).map_err(|e| {
                anyhow::anyhow!("cannot read AGENT_ALLOW_FILE {}: {e}", f.display())
            })?],
            None => cfg.agent_allow.clone(),
        };
    let policy =
        super::policy::Policy::new(super::policy::parse(&allow).map_err(|e| anyhow::anyhow!(e))?);
    if cfg.scan_roots.is_empty() && policy.allows(super::policy::Perm::Scan) {
        anyhow::bail!(
            "set SCAN_ROOTS to the folders this agent may scan, or leave scan out of AGENT_ALLOW for host checks only"
        );
    }
    tracing::info!(event = "agent.allow", allow = %policy.names(), "actions this host allows; set AGENT_ALLOW to change");
    let signing = super::approval::Signing::from_config(&cfg, &token)?;
    if let Some(s) = &signing {
        tracing::info!(event = "agent.signing", kinds = %s.kinds(), binding = %s.agent(), "these actions run only with an approval signed by a key in AGENT_TRUSTED_KEYS_FILE");
    }
    // Relay sends file contents, so it never runs over plain HTTP, whatever AGENT_ALLOW_PLAINTEXT says.
    if cfg.agent_relay && base.scheme() != "https" {
        anyhow::bail!(
            "AGENT_RELAY=true sends file contents to the server, so AGENT_SERVER_URL must be https:// (AGENT_ALLOW_PLAINTEXT does not apply to relay). Turn on HTTPS on the server (TLS_SELF_SIGNED=true) and pin it with AGENT_SERVER_FINGERPRINT"
        );
    }
    if base.scheme() == "http" {
        if !cfg.agent_allow_plaintext {
            anyhow::bail!(
                "AGENT_SERVER_URL is plain http://, which would send the token and results unencrypted, so the agent refuses it. \
                 Best: set TLS_SELF_SIGNED=true on the server, then use https:// with AGENT_SERVER_FINGERPRINT from Hosts > Agents. \
                 Only if the link is already a private VPN or mesh (WireGuard, Tailscale): set AGENT_ALLOW_PLAINTEXT=true on this host"
            );
        }
        tracing::warn!(
            event = "agent.plaintext",
            "AGENT_SERVER_URL is plain HTTP (AGENT_ALLOW_PLAINTEXT=true): the token and results are unencrypted"
        );
    }
    let pins = match configured_pin(&cfg)? {
        Some(fp) => Some(Arc::new(super::pins::Pins::load(&fp, &cfg.data_dir)?)),
        None => None,
    };
    let tls = match &pins {
        Some(p) => pinned_tls_by(p.clone())?,
        None => crate::webhook::client_tls(cfg.agent_ca_file.as_deref())?,
    };
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(super::POLL_HOLD + Duration::from_secs(35))
        // Says which certificate an answer came over, for learning the server's next key.
        .tls_info(true)
        .user_agent(concat!("palisade-agent/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(tls.clone())
        .build()?;
    let relay = if cfg.agent_relay {
        tracing::info!(
            event = "agent.relay",
            "AGENT_RELAY=true: no clamd on this host; files are sent over HTTPS to the server's clamd once an admin allows it"
        );
        Some(super::relay_client::Link::new(
            &base,
            token.clone(),
            tls.clone(),
            cfg.scan_roots.clone(),
        )?)
    } else {
        None
    };
    let fresh = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(0)
        .user_agent(concat!("palisade-agent/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(tls)
        .build()?;
    let base_is_https = base.scheme() == "https";
    let limits = clamd::Limits {
        max_stream_bytes: cfg.clamd_max_stream_mb.saturating_mul(1024 * 1024),
        scan_timeout: cfg.clamd_scan_timeout(),
        ..clamd::Limits::default()
    };
    let sigs = match &cfg.agent_signatures_dir {
        Some(_) if cfg.agent_relay => {
            tracing::warn!(
                event = "config.warning",
                "AGENT_SIGNATURES_DIR is ignored with AGENT_RELAY=true: relayed files are scanned by the server's clamd, which has the server's signatures"
            );
            None
        }
        Some(dir) => {
            tracing::info!(event = "agent.signatures", dir = %dir.display(), "AGENT_SIGNATURES_DIR is set: extra signatures enabled on the server are installed into this host's clamd");
            Some(Arc::new(crate::sigsets::agent::Sync::new(
                crate::sigsets::agent::Link {
                    http: http.clone(),
                    base: base.clone(),
                    token: token.clone(),
                },
                dir.clone(),
                &cfg.data_dir,
                clamd::Client::new(cfg.clamd_endpoint.clone(), limits.clone()),
                cfg.signatures_max_mb,
                Duration::from_secs(cfg.signatures_reload_secs),
                Duration::from_secs(cfg.agent_signatures_jitter_secs),
            )))
        }
        None => None,
    };
    Ok(Agent {
        blocks: Arc::new(super::autoblock::Keeper::new(
            cfg.autoblock,
            cfg.autoblock_protect.clone(),
        )),
        sigs,
        server_takes_signatures: std::sync::atomic::AtomicBool::new(false),
        http,
        fresh,
        policy,
        base,
        token,
        clamd: clamd::Client::new(cfg.clamd_endpoint.clone(), limits),
        health: crate::outage::ClamdHealth::default(),
        slots: Arc::new(Semaphore::new(cfg.scan_concurrency.max(1))),
        freed: Notify::new(),
        running: Mutex::new(HashSet::new()),
        stops: std::sync::Mutex::new(HashMap::new()),
        outbox: Outbox::open(cfg.agent_queue_dir.clone())?,
        last_ok: AtomicI64::new(0),
        clamd_version: Mutex::new((0, None)),
        conf: crate::clamdconf::Cache::default(),
        canaries: tokio::sync::watch::channel(Vec::new()).0,
        canary_states: std::sync::Mutex::new(None),
        host_units: std::sync::Mutex::new(None),
        updates: std::sync::Mutex::new(None),
        updates_sent: AtomicU64::new(0),
        server_takes_updates: std::sync::atomic::AtomicBool::new(false),
        firewall_pending: std::sync::Mutex::new(None),
        relay,
        signing,
        // Plain HTTP checks no pin, so it never learns one either.
        pins: pins.filter(|_| base_is_https),
        reconnect: std::sync::atomic::AtomicBool::new(false),
        warned_unsigned_server: std::sync::atomic::AtomicBool::new(false),
        cfg,
    })
}

pub async fn run(mut cfg: Config) -> anyhow::Result<()> {
    cfg.check_quarantine_never()?;
    if cfg.agent_token().is_none() && cfg.agent_enroll_code_file.is_some() {
        self_enroll(&mut cfg).await?;
    }
    if let Some(w) = crate::quarantine::prepare_dir(cfg.quarantine_dir.as_deref()) {
        tracing::warn!(event = "config.warning", "{w}");
    }
    let a = Arc::new(build(cfg)?);
    spawn_health(a.clone()).await;
    let clamd = if a.relay.is_some() {
        "relay".to_owned()
    } else if a.cfg.scan_roots.is_empty() {
        "none, host checks only".to_owned()
    } else {
        a.cfg.clamd_endpoint.to_string()
    };
    tracing::info!(event = "agent.started", server = %a.base, clamd = %clamd, roots = ?a.cfg.scan_roots, slots = a.cfg.scan_concurrency.max(1), version = env!("CARGO_PKG_VERSION"), "agent started");
    spawn_realtime(a.clone()).await;
    spawn_canaries(a.clone());
    spawn_integrity(a.clone());
    spawn_drift(a.clone());
    spawn_falco(a.clone());
    spawn_host_units(a.clone());
    spawn_updates(a.clone());
    if let Some(s) = a.sigs.clone() {
        tokio::spawn(s.run());
    }
    spawn_firewall(a.clone());
    let server = a.base.host_str().map(|h| {
        (
            h.trim_matches(['[', ']']).to_owned(),
            a.base.port_or_known_default().unwrap_or(443),
        )
    });
    tokio::spawn(a.blocks.clone().run(server));
    spawn_sender(a.clone());
    tokio::select! {
        () = poll_loop(a) => {}
        () = shutdown() => tracing::info!("agent stopping"),
    }
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = s.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// `/healthz` on loopback at the LISTEN_ADDR port, so the image HEALTHCHECK works unchanged.
/// On the host's own network another program may have that port (CrowdSec listens on
/// 127.0.0.1:8080): the agent runs on, and only its container shows as unhealthy.
async fn spawn_health(a: Arc<Agent>) {
    let port = a.cfg.listen.port();
    let app = Router::new().route(
        "/healthz",
        get(move || {
            let a = a.clone();
            async move {
                if now_ms() - a.last_ok.load(Ordering::Relaxed) < HEALTHY_WITHIN_MS {
                    (StatusCode::OK, "ok")
                } else {
                    (StatusCode::SERVICE_UNAVAILABLE, "not connected")
                }
            }
        }),
    );
    match tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await {
        Ok(l) => {
            tokio::spawn(async move {
                let _ = axum::serve(l, app).await;
            });
        }
        Err(e) => {
            tracing::warn!(event = "agent.health_port_taken", port, error = %e, "the port for this agent's own health check is not free; the agent works, but Docker shows it as unhealthy. Set LISTEN_ADDR to a free one, such as 127.0.0.1:18080");
        }
    }
}

async fn poll_loop(a: Arc<Agent>) {
    let mut backoff = Duration::from_secs(1);
    let mut connected = false;
    let mut warned: Option<String> = None;
    loop {
        let free = u32::try_from(a.slots.available_permits()).unwrap_or(u32::MAX);
        let req = PollRequest {
            protocol: PROTOCOL,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            clamd_version: clamd_version(&a).await,
            roots: roots_text(&a.cfg),
            slots: u32::try_from(a.cfg.scan_concurrency.max(1)).unwrap_or(u32::MAX),
            free,
            running: a.running.lock().await.iter().cloned().collect(),
            wait: free > 0,
            canaries: canary_states(&a),
            bait: true,
            host_checks: a.host_units.lock().ok().and_then(|g| g.clone()),
            kinds: super::proto::KINDS
                .iter()
                .map(|k| (*k).to_owned())
                .collect(),
            relay: a.relay.is_some(),
            updates: None,
            signing: signing_info(&a),
            signatures: a
                .sigs
                .as_ref()
                .filter(|_| a.server_takes_signatures.load(Ordering::Relaxed))
                .map(|s| s.report()),
            next_pin: a.pins.as_ref().and_then(|p| p.kept_next()),
            autoblock: a.blocks.report(),
        };
        let (mut req, sending) = (req, updates_to_send(&a));
        req.updates = sending.as_ref().map(|(_, s)| s.clone());
        match poll_once(&a, &req).await {
            Ok((resp, peer)) => {
                if let (Some(p), Some(peer), Some(named)) = (&a.pins, &peer, &resp.server_pins) {
                    a.reconnect.store(p.learn(peer, named), Ordering::Relaxed);
                }
                if let Some((n, _)) = sending {
                    a.updates_sent.store(n, Ordering::Relaxed);
                }
                a.server_takes_updates.store(
                    resp.features
                        .iter()
                        .any(|f| f == super::proto::FEATURE_UPDATES),
                    Ordering::Relaxed,
                );
                a.server_takes_signatures.store(
                    resp.features
                        .iter()
                        .any(|f| f == super::proto::FEATURE_SIGNATURES),
                    Ordering::Relaxed,
                );
                if let Some(s) = &a.sigs {
                    s.want(resp.signatures.clone());
                }
                if let Some(l) = &a.relay {
                    l.set_grant(resp.relay.clone());
                }
                if a.signing.is_some()
                    && !resp.features.iter().any(|f| f == super::approval::FEATURE)
                    && !a.warned_unsigned_server.swap(true, Ordering::Relaxed)
                {
                    tracing::warn!(
                        event = "agent.signing_unsupported",
                        "the server is too old to hold jobs for approvals: jobs that need one are refused here; update the server"
                    );
                }
                a.blocks.take(resp.blocks);
                for id in &resp.cancel {
                    stop_job(&a, id);
                }
                let jobs = resp.jobs;
                if let Some(mut list) = resp
                    .canaries
                    .filter(|_| a.policy.allows(super::policy::Perm::Canaries))
                {
                    // The server checks these too; a decoy is never written to a path this host would not accept.
                    list.retain(|s| crate::canary::valid_path(&s.path).is_ok());
                    for sp in list.iter_mut() {
                        if sp
                            .body
                            .as_ref()
                            .is_some_and(|b| b.len() > crate::bait::MAX_BODY)
                        {
                            sp.body = None;
                            sp.create = false;
                        }
                    }
                    // Decoys are written only inside this host's CANARY_DIRS; elsewhere the file is just watched.
                    for sp in list.iter_mut().filter(|sp| sp.create) {
                        if !super::path_in_roots(&dirs_text(&a.cfg.canary_dirs), &sp.path) {
                            tracing::warn!(event = "canary.create_refused", path = %sp.path, "decoy not written: outside CANARY_DIRS on this host; watching it only if it exists");
                            sp.create = false;
                        }
                    }
                    a.canaries.send_if_modified(|cur| {
                        let changed = *cur != list;
                        if changed {
                            *cur = list
                                .into_iter()
                                .take(crate::db::canaries::MAX_PER_HOST)
                                .collect();
                        }
                        changed
                    });
                }
                if !connected {
                    tracing::info!(event = "agent.connected", server = %a.base, queued = a.outbox.len(), "connected to server");
                    connected = true;
                    warned = None;
                    a.outbox.ready.notify_one();
                }
                backoff = Duration::from_secs(1);
                a.last_ok.store(now_ms(), Ordering::Relaxed);
                for j in jobs {
                    start_job(&a, j).await;
                }
                if free == 0 {
                    // Busy: heartbeat every 20 s, or sooner when a slot frees.
                    let _ = tokio::time::timeout(Duration::from_secs(20), a.freed.notified()).await;
                }
            }
            Err(PollError::Refused(status)) => {
                connected = false;
                warned = None;
                tracing::error!(
                    event = "agent.rejected",
                    status = status.as_u16(),
                    "server refused this agent: {}; retrying in 60 s",
                    refused_hint(status)
                );
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            Err(PollError::Other { hint, detail }) => {
                if connected {
                    tracing::warn!(event = "agent.disconnected", server = %a.base, error = %detail, "lost the server: {hint}; retrying");
                    connected = false;
                    warned = Some(hint);
                } else if warned.as_deref() != Some(hint.as_str()) {
                    // Say it once per cause: a wrong AGENT_SERVER_URL must not fail in silence.
                    tracing::warn!(event = "agent.unreachable", server = %a.base, error = %detail, "cannot reach the server: {hint}; retrying");
                    warned = Some(hint);
                } else {
                    tracing::debug!(error = %detail, "server still unreachable");
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        }
    }
}

enum PollError {
    Refused(reqwest::StatusCode),
    /// What to do about it, and the error as the HTTP stack reported it.
    Other {
        hint: String,
        detail: String,
    },
}

impl PollError {
    fn other(hint: String, detail: impl Into<String>) -> Self {
        Self::Other {
            hint,
            detail: detail.into(),
        }
    }
}

/// The server's answer, and the certificate (DER) it came over when that was HTTPS.
async fn poll_once(
    a: &Agent,
    req: &PollRequest,
) -> Result<(PollResponse, Option<Vec<u8>>), PollError> {
    let url = a
        .base
        .join("agent/v1/poll")
        .map_err(|e| PollError::other("AGENT_SERVER_URL is not usable".into(), e.to_string()))?;
    let mut post = a.http.post(url).bearer_auth(&a.token).json(req);
    if a.reconnect.swap(false, Ordering::Relaxed) {
        post = post.header(axum::http::header::CONNECTION, "close");
    }
    let r = post.send().await.map_err(|e| {
        let detail = error_chain(&e);
        PollError::other(explain(&detail, e.is_timeout(), &a.base), detail)
    })?;
    let s = r.status();
    if matches!(s.as_u16(), 401 | 403 | 426) {
        return Err(PollError::Refused(s));
    }
    if !s.is_success() {
        return Err(PollError::other(
            status_hint(s, &a.base),
            format!("HTTP {s}"),
        ));
    }
    let peer = r
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|t| t.peer_certificate())
        .map(<[u8]>::to_vec);
    let resp = r.json::<PollResponse>().await.map_err(|e| {
        PollError::other(
            "the answer was not from a Palisade server: check that AGENT_SERVER_URL points at Palisade".into(),
            error_chain(&e),
        )
    })?;
    Ok((resp, peer))
}

fn without_url(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), "<server>");
    }
    s
}

/// The error and every cause under it, e.g. the TLS reason behind "error sending request".
fn error_chain(e: &reqwest::Error) -> String {
    let mut s = without_url(e);
    let mut src = std::error::Error::source(e);
    while let Some(c) = src {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        src = c.source();
    }
    s
}

/// What the operator should do about a failed connection, from the error text.
fn explain(detail: &str, timeout: bool, base: &Url) -> String {
    let low = detail.to_ascii_lowercase();
    let host = base.host_str().unwrap_or("?");
    let at = match base.port_or_known_default() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let has = |words: &[&str]| words.iter().any(|w| low.contains(w));
    if has(&[super::pins::RETIRED]) {
        format!(
            "the server is back on a certificate whose key it had replaced. If you restored an older backup, delete {} in this agent's DATA_DIR and restart it; if not, something else answers at {at}",
            super::pins::FILE
        )
    } else if has(&["agent_server_fingerprint"]) {
        "server certificate changed or wrong AGENT_SERVER_FINGERPRINT; copy it from Hosts > Agents"
            .into()
    } else if has(&["notvalidforname"]) {
        format!(
            "the server's certificate is not for {host}: use the name on the certificate in AGENT_SERVER_URL, or pin it with AGENT_SERVER_FINGERPRINT"
        )
    } else if has(&["certificate", "unknownissuer"]) {
        "the server's certificate is not trusted: set AGENT_SERVER_FINGERPRINT from Hosts > Agents (self-signed), or AGENT_CA_FILE (private CA)".into()
    } else if has(&[
        "invalidcontenttype",
        "corrupt message",
        "wrong version number",
    ]) {
        format!(
            "{at} does not answer HTTPS: set TLS_SELF_SIGNED=true on the server, or fix the port in AGENT_SERVER_URL"
        )
    } else if has(&[
        "dns error",
        "failed to lookup",
        "name or service not known",
        "no address associated",
        "nodename nor servname",
    ]) {
        format!(
            "cannot resolve {host} from this host: fix the name in AGENT_SERVER_URL ({base}) or use the server's IP address"
        )
    } else if has(&["connection refused"]) {
        format!(
            "{at} refused the connection: is the server running and its port published? Check AGENT_SERVER_URL ({base})"
        )
    } else if has(&[
        "no route to host",
        "network is unreachable",
        "host is unreachable",
    ]) {
        format!("no route to {at}: check this host's network or VPN, and AGENT_SERVER_URL ({base})")
    } else if timeout || has(&["timed out", "deadline has elapsed"]) {
        format!(
            "no answer from {at}: a firewall may drop the connection, or AGENT_SERVER_URL ({base}) has the wrong address"
        )
    } else if base.scheme() == "http"
        && has(&[
            "connection closed",
            "connection reset",
            "incomplete message",
        ])
    {
        format!(
            "{at} closed the connection: if the server uses HTTPS, write https:// in AGENT_SERVER_URL"
        )
    } else {
        format!("cannot reach {at}; check AGENT_SERVER_URL ({base}) from this host")
    }
}

/// What a refusal (401, 403, 426) means for this agent.
fn refused_hint(s: reqwest::StatusCode) -> &'static str {
    match s.as_u16() {
        401 => {
            "token revoked or wrong file: the server does not know this token (it was replaced with New token, or the agent was removed). Check AGENT_TOKEN_FILE, or copy a new token from Hosts > Agents"
        }
        403 => "this agent is disabled in Hosts > Agents; enable it there",
        426 => {
            "agent and server speak different protocol versions; update the older one (Hosts > Agents says which)"
        }
        _ => "refused",
    }
}

/// What any other HTTP error means.
fn status_hint(s: reqwest::StatusCode, base: &Url) -> String {
    match s.as_u16() {
        404 | 405 => format!(
            "no Palisade agent API at {base}: check AGENT_SERVER_URL; a reverse proxy must pass /agent/ through"
        ),
        421 => "the server refused the host name; use the address from Hosts > Agents".into(),
        502..=504 => format!(
            "a proxy in front of the server answered HTTP {}: the server may be down",
            s.as_u16()
        ),
        500..=599 => format!("the server had a problem (HTTP {}); retrying", s.as_u16()),
        _ => format!("unexpected answer HTTP {} from {base}", s.as_u16()),
    }
}

/// One poll that only checks the link: settings, TLS, token. Ok, or what to fix.
pub async fn check(cfg: Config) -> Result<(), String> {
    let a = build(cfg).map_err(|e| e.to_string())?;
    let req = PollRequest {
        protocol: PROTOCOL,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        clamd_version: None,
        roots: roots_text(&a.cfg),
        slots: 1,
        free: 0,
        running: Vec::new(),
        wait: false,
        canaries: Vec::new(),
        bait: true,
        host_checks: None,
        kinds: super::proto::KINDS
            .iter()
            .map(|k| (*k).to_owned())
            .collect(),
        relay: a.relay.is_some(),
        updates: None,
        signing: signing_info(&a),
        signatures: None,
        next_pin: a.pins.as_ref().and_then(|p| p.kept_next()),
        autoblock: a.blocks.report(),
    };
    match poll_once(&a, &req).await {
        Ok(_) => Ok(()),
        Err(PollError::Refused(s)) => Err(refused_hint(s).to_owned()),
        Err(PollError::Other { hint, .. }) => Err(hint),
    }
}

// ---- enrollment: trade a code for this agent's token ----

/// The pin from AGENT_SERVER_FINGERPRINT_FILE (wins) or AGENT_SERVER_FINGERPRINT.
/// A file that does not exist counts as unset; one that exists but cannot be read stops the agent.
fn configured_pin(cfg: &Config) -> anyhow::Result<Option<String>> {
    if let Some(f) = &cfg.agent_server_fingerprint_file {
        match std::fs::read_to_string(f) {
            Ok(s) if !s.trim().is_empty() => return Ok(Some(s.trim().to_owned())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => anyhow::bail!(
                "cannot read AGENT_SERVER_FINGERPRINT_FILE {}: {e}",
                f.display()
            ),
        }
    }
    Ok(cfg.agent_server_fingerprint.clone())
}

/// What `enroll` needs; everything comes from flags, the environment or the code file.
pub struct EnrollPlan {
    pub server: Url,
    /// The whole code as the admin got it: `pal_enroll_<secret>[.<fingerprint>]`.
    pub code: String,
    pub name: Option<String>,
    pub host_id: String,
    /// The secret kept next to the host id (`host_secret`); proves a forced re-enrollment.
    pub host_secret: Option<String>,
    pub force: bool,
    /// A pin set on this host; it must agree with the code's.
    pub pin: Option<String>,
    pub ca_file: Option<std::path::PathBuf>,
    pub allow_plaintext: bool,
}

/// A finished enrollment. The token goes to a file at once and is never printed.
pub struct Enrolled {
    pub agent_id: i64,
    pub name: String,
    pub token: String,
    /// The certificate the code pinned, as 64 hex digits.
    pub fingerprint: Option<String>,
    /// AGENT_ALLOW the admin suggested.
    pub allow: Option<String>,
}

#[derive(Debug)]
pub enum EnrollError {
    /// Trying again will not help: what to do instead.
    Refused(String),
    /// The server may answer later.
    Transient(String),
}

impl std::fmt::Display for EnrollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(m) | Self::Transient(m) => f.write_str(m),
        }
    }
}

/// Split a code into its secret part and the fingerprint it carries.
pub fn parse_code(raw: &str) -> Result<(String, Option<String>), EnrollError> {
    use crate::db::enrollments::{CODE_PREFIX, normalise_fingerprint};
    let raw = raw.trim();
    let bad = || {
        EnrollError::Refused(format!(
            "that is not a whole enrollment code: it starts with {CODE_PREFIX}; copy it again from Hosts > Agents"
        ))
    };
    let (secret, fp) = match raw.split_once('.') {
        Some((s, f)) => (s, Some(normalise_fingerprint(f).ok_or_else(bad)?)),
        None => (raw, None),
    };
    let body = secret.strip_prefix(CODE_PREFIX).ok_or_else(bad)?;
    if body.len() < 32
        || body.len() > 100
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(bad());
    }
    Ok((secret.to_owned(), fp))
}

/// Read a code from a file, or from stdin for `-`, so it never sits in shell history.
pub fn read_code(path: &std::path::Path) -> anyhow::Result<String> {
    use std::io::Read;
    let mut s = String::new();
    if path.as_os_str() == "-" {
        std::io::stdin()
            .take(4096)
            .read_to_string(&mut s)
            .map_err(|e| anyhow::anyhow!("cannot read the enrollment code from stdin: {e}"))?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| f.take(4096).read_to_string(&mut s))
            .map_err(|e| {
                anyhow::anyhow!(
                    "cannot read the enrollment code file {}: {e}",
                    path.display()
                )
            })?;
    }
    Ok(s.trim().to_owned())
}

/// Ask the server for this host's token. With a fingerprint in the code the server's
/// certificate is checked against it before the code is sent: nothing is trusted on first use.
pub async fn enroll(plan: &EnrollPlan) -> Result<Enrolled, EnrollError> {
    use crate::db::enrollments::normalise_fingerprint;
    let (secret, code_fp) = parse_code(&plan.code)?;
    let base = &plan.server;
    if !matches!(base.scheme(), "http" | "https")
        || base.host().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
    {
        return Err(EnrollError::Refused(
            "the server address must be an http(s) URL without a user name".into(),
        ));
    }
    let host_pin = match &plan.pin {
        Some(p) => Some(normalise_fingerprint(p).ok_or_else(|| {
            EnrollError::Refused("AGENT_SERVER_FINGERPRINT must be a SHA-256 in hex".into())
        })?),
        None => None,
    };
    let pin = match (code_fp.clone(), host_pin) {
        (Some(c), Some(h)) if c != h => {
            return Err(EnrollError::Refused(
                "the fingerprint in the enrollment code differs from AGENT_SERVER_FINGERPRINT on this host; remove the old setting or make a new code".into(),
            ));
        }
        (c, h) => c.or(h),
    };
    if base.scheme() == "http" {
        if pin.is_some() {
            return Err(EnrollError::Refused(
                "this server uses HTTPS (the code carries its certificate): write https:// in the server address".into(),
            ));
        }
        if !plan.allow_plaintext {
            return Err(EnrollError::Refused(
                "the server address is plain http://, which would send the code and token unencrypted. Turn on HTTPS on the server (TLS_SELF_SIGNED=true) and make a new code; only on a private VPN or mesh set AGENT_ALLOW_PLAINTEXT=true".into(),
            ));
        }
    }
    let tls = match &pin {
        Some(fp) => pinned_tls(fp),
        None => crate::webhook::client_tls(plan.ca_file.as_deref()),
    }
    .map_err(|e| EnrollError::Refused(e.to_string()))?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("palisade-agent/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(tls)
        .build()
        .map_err(|e| EnrollError::Refused(e.to_string()))?;
    let url = base
        .join("agent/v1/enroll")
        .map_err(|_| EnrollError::Refused("the server address is not usable".into()))?;
    let req = super::proto::EnrollRequest {
        code: secret,
        name: plan.name.clone(),
        host_id: plan.host_id.clone(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol: Some(PROTOCOL),
        force: plan.force,
        host_secret: plan.host_secret.clone(),
    };
    let r = http.post(url).json(&req).send().await.map_err(|e| {
        let detail = error_chain(&e);
        if detail.contains("AGENT_SERVER_FINGERPRINT") {
            EnrollError::Refused(
                "the server's certificate does not match the fingerprint in the enrollment code, so the code was not sent. Check the address (a proxy in front of the server has its own certificate) or make a new code".into(),
            )
        } else {
            EnrollError::Transient(explain(&detail, e.is_timeout(), base))
        }
    })?;
    let status = r.status();
    let message = |body: &serde_json::Value, fallback: &str| {
        body.get("message")
            .and_then(|m| m.as_str())
            .map_or_else(|| fallback.to_owned(), |m| clean_text(m, 300))
    };
    match status.as_u16() {
        201 => {
            let got: super::proto::EnrollResponse = r.json().await.map_err(|_| {
                EnrollError::Transient(
                    "the answer was not from a Palisade server: check the server address".into(),
                )
            })?;
            if !got.token.starts_with(crate::db::agents::SECRET_PREFIX) {
                return Err(EnrollError::Refused(
                    "the server sent no usable token".into(),
                ));
            }
            Ok(Enrolled {
                agent_id: got.agent_id,
                name: clean_text(&got.name, 64),
                token: got.token,
                fingerprint: code_fp,
                allow: got.allow.map(|a| clean_text(&a, 255)),
            })
        }
        401 => Err(EnrollError::Refused(
            "the server refused the enrollment code: it is wrong, expired, used up or revoked. Make a new one in Hosts > Agents".into(),
        )),
        409 => {
            let body: serde_json::Value = r.json().await.unwrap_or_default();
            Err(EnrollError::Refused(message(
                &body,
                "this host is already enrolled; keep its token, or enroll again with --force",
            )))
        }
        403 => {
            let body: serde_json::Value = r.json().await.unwrap_or_default();
            Err(EnrollError::Refused(message(
                &body,
                "the server refused to enroll this host again; ask an admin for a Re-enroll code from the agent's row",
            )))
        }
        426 => Err(EnrollError::Refused(
            "this agent and the server speak different protocol versions; update the older one".into(),
        )),
        429 => Err(EnrollError::Transient(
            "too many enrollment attempts; waiting before the next".into(),
        )),
        400 => Err(EnrollError::Refused(
            "the server did not accept the request; update this agent".into(),
        )),
        s if s >= 500 => Err(EnrollError::Transient(status_hint(status, base))),
        _ => Err(EnrollError::Refused(status_hint(status, base))),
    }
}

fn clean_text(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

/// Write a file through a temporary file in the same folder, so it is never half-written,
/// with `mode` from the start (0600 for the token).
pub fn write_atomic(path: &std::path::Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp = dir.join(format!(".{name}.{}.tmp", crate::db::new_id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let written = (|| {
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written?;
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// A stable id for this host: kept in `dir/host_id`; first made from /etc/machine-id
/// (hashed, so the machine id itself never leaves the host) or at random in a container.
pub fn host_id(dir: &std::path::Path, machine_id: &std::path::Path) -> anyhow::Result<String> {
    let file = dir.join("host_id");
    if let Ok(s) = std::fs::read_to_string(&file) {
        let s = s.trim();
        if super::enroll::valid_host_id(s) {
            return Ok(s.to_owned());
        }
    }
    let id = match std::fs::read_to_string(machine_id) {
        Ok(m) if m.trim().len() >= 16 => {
            let d = Sha256::digest(format!("palisade-agent:{}", m.trim()).as_bytes());
            d.iter().take(16).map(|b| format!("{b:02x}")).collect()
        }
        _ => {
            let r = crate::auth::token::random_secret();
            let d = Sha256::digest(r.as_bytes());
            d.iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        }
    };
    write_atomic(&file, format!("{id}\n").as_bytes(), 0o600)
        .map_err(|e| anyhow::anyhow!("cannot save the host id in {}: {e}", file.display()))?;
    Ok(id)
}

/// This host's enrollment secret: kept in `dir/host_secret` (0600, next to `host_id` and
/// the token), made at random the first time. The server keeps only its hash and asks for
/// it before it replaces this host's agent. A file that exists but cannot be read is an
/// error, never replaced: a new secret would lock this host out of its own agent.
pub fn host_secret(dir: &std::path::Path) -> anyhow::Result<String> {
    let file = dir.join("host_secret");
    match std::fs::read_to_string(&file) {
        Ok(s) if super::enroll::valid_host_secret(s.trim()) => return Ok(s.trim().to_owned()),
        Ok(_) => anyhow::bail!(
            "{} does not hold a host secret; remove it to make a new one (the server then needs a Re-enroll code from the agent's row)",
            file.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => anyhow::bail!("cannot read the host secret in {}: {e}", file.display()),
    }
    let secret = crate::auth::token::random_secret();
    write_atomic(&file, format!("{secret}\n").as_bytes(), 0o600)
        .map_err(|e| anyhow::anyhow!("cannot save the host secret in {}: {e}", file.display()))?;
    Ok(secret)
}

/// This host's name, cut to what an agent name allows.
pub fn host_name() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()?;
    let n: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
        .take(64)
        .collect();
    (!n.is_empty()).then_some(n)
}

/// Where enrollment writes things.
pub struct EnrollFiles {
    pub token: std::path::PathBuf,
    pub fingerprint: std::path::PathBuf,
    /// 0644 where another user runs the agent (systemd, OpenRC); 0600 in a container.
    pub fingerprint_mode: u32,
}

/// Enroll and write the token (0600) and the fingerprint the code pinned. Retries while the
/// server cannot be reached when `retry` is set; a refused code stops at once.
pub async fn enroll_to_files(
    plan: &EnrollPlan,
    files: &EnrollFiles,
    retry: bool,
) -> anyhow::Result<Enrolled> {
    let mut wait = Duration::from_secs(2);
    let got = loop {
        match enroll(plan).await {
            Ok(e) => break e,
            Err(EnrollError::Transient(m)) if retry => {
                tracing::warn!(event = "agent.enroll_retry", server = %plan.server, "cannot enroll yet: {m}; retrying in {} s", wait.as_secs());
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(60));
            }
            Err(e) => anyhow::bail!("enrollment failed: {e}"),
        }
    };
    write_atomic(&files.token, format!("{}\n", got.token).as_bytes(), 0o600).map_err(|e| {
        anyhow::anyhow!(
            "enrolled as {} but cannot write the token to {}: {e}; fix the folder and enroll again with --force",
            got.name,
            files.token.display()
        )
    })?;
    if let Some(fp) = &got.fingerprint {
        write_atomic(
            &files.fingerprint,
            format!("{fp}\n").as_bytes(),
            files.fingerprint_mode,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "cannot write the server fingerprint to {}: {e}",
                files.fingerprint.display()
            )
        })?;
    }
    Ok(got)
}

/// First start of a container with AGENT_ENROLL_CODE_FILE and no token yet: enroll, keep the
/// token and pin in the data volume, then carry on as a normal agent.
async fn self_enroll(cfg: &mut Config) -> anyhow::Result<()> {
    let Some(code_file) = cfg.agent_enroll_code_file.clone() else {
        return Ok(());
    };
    let Some(token) = cfg.agent_token_file.clone() else {
        anyhow::bail!(
            "AGENT_ENROLL_CODE_FILE is set, so also set AGENT_TOKEN_FILE to a writable file in the data volume (e.g. /app/data/agent_token) for the token"
        );
    };
    let Some(server) = cfg.agent_server_url.clone() else {
        anyhow::bail!("set AGENT_SERVER_URL to the server's address");
    };
    // A token file that exists but cannot be read is a permissions problem, not a new host:
    // enrolling again would spend a use and replace a token that may still be good.
    if let Err(e) = std::fs::read(&token)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        anyhow::bail!(
            "cannot read AGENT_TOKEN_FILE {}: {e}; fix its owner (chown 10001:10001) instead of enrolling again",
            token.display()
        );
    }
    let code = read_code(&code_file)?;
    let (_, code_fp) = parse_code(&code).map_err(|e| anyhow::anyhow!("{e}"))?;
    let fingerprint = match (&cfg.agent_server_fingerprint_file, code_fp) {
        (Some(f), _) => f.clone(),
        (None, None) => token.with_file_name("server_fingerprint"),
        (None, Some(fp)) => {
            // Without a file to keep it in, the pin would be gone after a restart.
            if cfg
                .agent_server_fingerprint
                .as_deref()
                .and_then(crate::db::enrollments::normalise_fingerprint)
                .as_deref()
                != Some(fp.as_str())
            {
                anyhow::bail!(
                    "the enrollment code pins the server certificate: set AGENT_SERVER_FINGERPRINT_FILE to a file in the data volume (e.g. /app/data/server_fingerprint) so the pin is kept"
                );
            }
            token.with_file_name("server_fingerprint")
        }
    };
    let dir = token.parent().map_or_else(
        || std::path::PathBuf::from("."),
        std::path::Path::to_path_buf,
    );
    let plan = EnrollPlan {
        server,
        code,
        name: cfg.agent_name.clone().or_else(host_name),
        host_id: host_id(&dir, std::path::Path::new("/etc/machine-id"))?,
        host_secret: Some(host_secret(&dir)?),
        force: false,
        pin: configured_pin(cfg)?,
        ca_file: cfg.agent_ca_file.clone(),
        allow_plaintext: cfg.agent_allow_plaintext,
    };
    tracing::info!(event = "agent.enrolling", server = %plan.server, "no agent token yet: enrolling with AGENT_ENROLL_CODE_FILE");
    let got = enroll_to_files(
        &plan,
        &EnrollFiles {
            token: token.clone(),
            fingerprint: fingerprint.clone(),
            fingerprint_mode: 0o600,
        },
        true,
    )
    .await?;
    tracing::info!(event = "agent.enrolled", agent = %got.name, agent_id = got.agent_id, token_file = %token.display(), "enrolled");
    forget_code(&code_file);
    super::pins::forget(&cfg.data_dir);
    if got.fingerprint.is_some() {
        cfg.agent_server_fingerprint_file = Some(fingerprint);
    }
    if let Some(a) = &got.allow {
        tracing::info!(event = "agent.allow_hint", suggested = %a, "the server suggests this AGENT_ALLOW; this host keeps its own setting");
    }
    Ok(())
}

/// After enrolling the code is never read again while a token exists, so a code with uses
/// left should not stay on disk: delete it, or say once that it can go (a read-only mount).
fn forget_code(path: &std::path::Path) -> bool {
    if path.as_os_str() == "-" {
        return true;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {
            tracing::info!(event = "agent.enroll_code_deleted", file = %path.display(), "deleted the enrollment code file; it is not needed again");
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            tracing::warn!(event = "agent.enroll_code_kept", file = %path.display(), "cannot delete the enrollment code file ({e}); delete it on the host (it may have uses left). The agent does not read it again while it has a token");
            false
        }
    }
}

/// clamd's version string, refreshed at most once a minute.
async fn clamd_version(a: &Agent) -> Option<String> {
    // Relayed to the server's clamd, or host checks only.
    if a.relay.is_some() || a.cfg.scan_roots.is_empty() {
        return None;
    }
    let mut g = a.clamd_version.lock().await;
    if now_ms() - g.0 > 60_000 {
        g.1 = a.clamd.version().await.ok();
        g.0 = now_ms();
        if g.1.is_none() {
            tracing::warn!(event = "clamd.unreachable", endpoint = %a.cfg.clamd_endpoint, "agent cannot reach its clamd");
        }
    }
    g.1.clone()
}

async fn start_job(a: &Arc<Agent>, j: Assignment) {
    let Ok(permit) = a.slots.clone().try_acquire_owned() else {
        // The server sent more than we asked for; it will be reconciled as lost.
        tracing::warn!(job_id = %j.id, "no free slot for assigned job");
        return;
    };
    a.running.lock().await.insert(j.id.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    if j.kind == scan::KIND_PATH
        && let Ok(mut g) = a.stops.lock()
    {
        g.insert(j.id.clone(), tx);
    }
    let a = a.clone();
    tokio::spawn(async move {
        let id = j.id.clone();
        tokio::select! {
            () = execute(a.clone(), j, permit) => {}
            Ok(()) = rx => {
                tracing::warn!(event = "agent.job_cancelled", job_id = %id, "job cancelled on the server; scan stopped");
                a.running.lock().await.remove(&id);
                a.freed.notify_one();
            }
        }
        if let Ok(mut g) = a.stops.lock() {
            g.remove(&id);
        }
    });
}

/// Stop a running scan the server cancelled; other kinds run to the end.
fn stop_job(a: &Agent, id: &str) {
    if let Some(tx) = a.stops.lock().ok().and_then(|mut g| g.remove(id)) {
        let _ = tx.send(());
    }
}

async fn execute(a: Arc<Agent>, j: Assignment, _permit: OwnedSemaphorePermit) {
    let action = crate::agent::proto::clean(&j.target, 200);
    let perm = super::policy::classify(&j.kind, &j.target);
    // Checked before AGENT_ALLOW's rate limits, so unsigned jobs cannot use them up.
    if let Err(code) = check_approval(&a, &j, perm) {
        deliver(&a, &j.id, fail(code));
        a.running.lock().await.remove(&j.id);
        a.freed.notify_one();
        return;
    }
    let admitted = match perm {
        Some(p) => a.policy.admit(p),
        None => Ok(()),
    };
    let body = match admitted {
        Err(code) => {
            // Logged here, on this host, so it reaches the log shipper even if the server is not to be trusted.
            tracing::warn!(event = "agent.action_refused", job_id = %j.id, kind = %j.kind, action = %action, perm = perm.map_or("-", |p| p.name()), code, "action refused by this host's AGENT_ALLOW or rate limit");
            fail(code)
        }
        Ok(()) => run_job(&a, &j).await,
    };
    if admitted.is_ok() {
        let code = body.failure.as_ref().map_or("", |f| f.code.as_str());
        tracing::info!(event = "agent.action", job_id = %j.id, kind = %j.kind, action = %action, perm = perm.map_or("-", |p| p.name()), ok = body.failure.is_none(), code, "action run for the server");
    }
    deliver(&a, &j.id, body);
    a.running.lock().await.remove(&j.id);
    a.freed.notify_one();
}

/// What this host needs approvals for, as the server hears it: only actions AGENT_ALLOW lets
/// through, so jobs it refuses anyway fail at once instead of waiting for an approval.
fn signing_info(a: &Agent) -> Option<super::proto::SigningInfo> {
    let mut info = a.signing.as_ref()?.info();
    info.kinds.retain(|k| {
        super::policy::ALL
            .iter()
            .any(|p| p.name() == k && a.policy.allows(*p))
    });
    Some(info)
}

/// A job this host runs only with a signed approval must carry a valid one, used once.
/// One AGENT_ALLOW refuses anyway is left to it (its refusal names what to add).
fn check_approval(
    a: &Agent,
    j: &Assignment,
    perm: Option<super::policy::Perm>,
) -> Result<(), &'static str> {
    let (Some(s), Some(p)) = (&a.signing, perm) else {
        return Ok(());
    };
    if !s.requires(p) || !a.policy.allows(p) {
        return Ok(());
    }
    let job = super::approval::JobRef {
        id: j.id.clone(),
        kind: j.kind.clone(),
        target: j.target.clone(),
    };
    let action = crate::agent::proto::clean(&j.target, 200);
    match s.check(j.approval.as_ref(), &job, super::approval::now_secs()) {
        Ok(p) => {
            tracing::info!(event = "agent.approval_accepted", job_id = %j.id, kind = %j.kind, action = %action, nonce = %p.nonce, by = approval_kind(j), "signed approval checked");
            Ok(())
        }
        Err((code, why)) => {
            // Logged here, on this host, so it reaches the log shipper even if the server is not to be trusted.
            tracing::warn!(event = "agent.approval_refused", job_id = %j.id, kind = %j.kind, action = %action, perm = p.name(), code, reason = %why, "job refused: it needs an approval signed by a key in AGENT_TRUSTED_KEYS_FILE");
            Err(code)
        }
    }
}

fn approval_kind(j: &Assignment) -> &'static str {
    match j.approval.as_ref().map(|a| &a.proof) {
        Some(super::approval::Proof::Passkey { .. }) => "passkey",
        Some(super::approval::Proof::Ed25519 { .. }) => "offline key",
        None => "-",
    }
}

async fn run_job(a: &Arc<Agent>, j: &Assignment) -> ResultRequest {
    if let Some(l) = &a.relay
        && j.kind == crate::schedule::KIND_CONTROL
    {
        return super::relay_client::control(l).await;
    }
    match j.kind.as_str() {
        scan::KIND_PATH => scan_path(a, j).await,
        crate::schedule::KIND_CONTROL => {
            let r = tokio::time::timeout(
                Duration::from_secs(30),
                a.clamd.instream(&crate::schedule::eicar()[..]),
            )
            .await;
            match r {
                Ok(Ok(rep)) => ok(Report::from_clamd(rep)),
                _ => fail(scan::SCAN_FAILED),
            }
        }
        crate::hostchecks::KIND => host_check(a, j).await,
        crate::firewall::KIND => firewall_job(a, j).await,
        crate::quarantine::KIND => quarantine_job(a, j).await,
        other => {
            tracing::error!(job_id = %j.id, kind = other, "job type not supported by this agent; update it");
            fail(super::proto::UNSUPPORTED)
        }
    }
}

/// Start one allow-listed unit; anything else the server sends is refused here too.
async fn host_check(a: &Agent, j: &Assignment) -> ResultRequest {
    if let Some((tool, time)) = crate::hostchecks::parse_timer_target(&j.target) {
        let r = crate::hostchecks::set_time(tool, &time).await;
        let states = crate::hostchecks::probe().await;
        if let Ok(mut g) = a.host_units.lock() {
            *g = Some(states);
        }
        return match r {
            Ok(()) => {
                tracing::info!(event = "hostcheck.timer_set", tool, time = %time, "daily timer time set");
                ok(Report::default())
            }
            Err(e) => {
                tracing::warn!(event = "hostcheck.failed", action = "timers.set", code = e.code, error = %e.message, "timer time could not be set");
                fail(e.code)
            }
        };
    }
    if let Some(id) = crate::hostchecks::parse_updates_target(&j.target) {
        return match crate::hostchecks::accept_updates(id).await {
            Ok(()) => {
                tracing::info!(
                    event = "hostcheck.started",
                    action = crate::hostchecks::ACCEPT_UPDATES,
                    "host check started"
                );
                ok(Report::default())
            }
            Err(e) => {
                tracing::warn!(event = "hostcheck.failed", action = crate::hostchecks::ACCEPT_UPDATES, code = e.code, error = %e.message, "host check could not start");
                fail(e.code)
            }
        };
    }
    let Some(act) = crate::hostchecks::check_action(&j.target) else {
        tracing::error!(event = "hostcheck.refused", job_id = %j.id, action = %crate::agent::proto::clean(&j.target, 64), "unknown host check");
        return fail(crate::hostchecks::FAILED);
    };
    let r = crate::hostchecks::run(act).await;
    if let Ok(mut g) = a.host_units.lock() {
        *g = None;
    }
    let states = crate::hostchecks::probe().await;
    if let Ok(mut g) = a.host_units.lock() {
        *g = Some(states);
    }
    match r {
        Ok(()) => {
            tracing::info!(
                event = "hostcheck.started",
                action = act.name,
                unit = act.unit,
                "host check started"
            );
            ok(Report::default())
        }
        Err(e) => {
            tracing::warn!(event = "hostcheck.failed", action = act.name, unit = act.unit, code = e.code, error = %e.message, "host check could not start");
            fail(e.code)
        }
    }
}

/// Confirm a plan the host has loaded and waits on, once a new connection reaches the server.
async fn confirm_firewall(a: &Agent) {
    let Some((h, since)) = a.firewall_pending.lock().ok().and_then(|g| g.clone()) else {
        return;
    };
    if since.elapsed() > Duration::from_secs(120) {
        if let Ok(mut g) = a.firewall_pending.lock() {
            *g = None;
        }
        return;
    }
    if !crate::firewall::waiting(crate::firewall::dir(), &h) {
        return;
    }
    let Ok(url) = a.base.join("healthz") else {
        return;
    };
    // A pooled connection predates the new rules and would pass anyway.
    let reached = a
        .fresh
        .get(url)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    if reached {
        crate::firewall::confirm(crate::firewall::dir(), &h);
        tracing::info!(event = "firewall.confirmed", hash = %h, "firewall plan confirmed: a new connection still reaches the server");
        if let Ok(mut g) = a.firewall_pending.lock() {
            *g = None;
        }
    }
}

/// Snapshot, apply or remove, through the host's fixed firewall units only.
async fn firewall_job(a: &Arc<Agent>, j: &Assignment) -> ResultRequest {
    let Ok(op) = serde_json::from_str::<crate::firewall::Op>(&j.target) else {
        return fail(crate::hostchecks::FAILED);
    };
    let dir = crate::firewall::dir().to_path_buf();
    let r = match op {
        crate::firewall::Op::Snapshot => match crate::firewall::snapshot(&dir).await {
            Ok(snapshot) => {
                send_event(a, AgentEvent::Firewall { snapshot });
                return ok(Report::default());
            }
            Err(e) => Err(e),
        },
        crate::firewall::Op::Apply { rules } => {
            // The server's checks are not enough: refuse here what would cut this host off.
            let protect = &a.cfg.agent_firewall_protect.0;
            let ssh = match crate::firewall::guard_ports(std::path::Path::new("/etc/ssh"), protect)
            {
                Ok(p) => p,
                Err(why) => {
                    tracing::warn!(event = "firewall.refused", reason = %why, "firewall plan refused on this host");
                    return fail(crate::firewall::NO_SSHD);
                }
            };
            if let Err(why) = crate::firewall::agent_guard(&rules, &ssh, protect) {
                tracing::warn!(event = "firewall.refused", reason = %why, "firewall plan refused on this host");
                return fail(crate::firewall::PROTECTED);
            }
            apply_firewall(a, &dir, rules).await
        }
        crate::firewall::Op::Remove => crate::firewall::remove().await,
    };
    if let Err(e) = r {
        tracing::warn!(event = "firewall.failed", code = e.code, error = %e.message, "firewall action failed");
        return fail(e.code);
    }
    let a2 = a.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        firewall_snapshot(&a2).await;
    });
    ok(Report::default())
}

/// Load a checked plan and confirm it once a new connection reaches the server.
async fn apply_firewall(
    a: &Arc<Agent>,
    dir: &std::path::Path,
    rules: Vec<crate::firewall::Rule>,
) -> Result<(), crate::hostchecks::RunError> {
    match crate::firewall::apply(dir, rules).await {
        Ok(h) => {
            tracing::warn!(event = "firewall.applying", hash = %h, "firewall plan loading; confirming once a new connection reaches the server");
            if let Ok(mut g) = a.firewall_pending.lock() {
                *g = Some((h, std::time::Instant::now()));
            }
            let a2 = a.clone();
            tokio::spawn(async move {
                for _ in 0..28 {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    confirm_firewall(&a2).await;
                    if a2.firewall_pending.lock().map_or(true, |g| g.is_none()) {
                        break;
                    }
                }
            });
            Ok(())
        }
        Err(e) => Err(e),
    }
}

async fn firewall_snapshot(a: &Agent) {
    match crate::firewall::snapshot(crate::firewall::dir()).await {
        Ok(snapshot) => send_event(a, AgentEvent::Firewall { snapshot }),
        Err(e) => tracing::debug!(error = %e.message, "firewall snapshot failed"),
    }
}

fn spawn_firewall(a: Arc<Agent>) {
    if !crate::firewall::dir().is_dir() {
        return;
    }
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(900));
        loop {
            t.tick().await;
            firewall_snapshot(&a).await;
        }
    });
}

fn spawn_host_units(a: Arc<Agent>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(300));
        loop {
            t.tick().await;
            let s = crate::hostchecks::probe().await;
            if let Ok(mut g) = a.host_units.lock() {
                *g = Some(s);
            }
        }
    });
}

/// Check this host's pending OS updates every UPDATES_CHECK_MINUTES (read-only; 0 turns it off).
fn spawn_updates(a: Arc<Agent>) {
    let Some(every) = crate::updates::interval(&a.cfg) else {
        return;
    };
    tokio::spawn(async move {
        let mut n = 0u64;
        loop {
            let s = crate::updates::check().await;
            crate::updates::log(&s, None);
            n += 1;
            if let Ok(mut g) = a.updates.lock() {
                *g = Some((n, s));
            }
            tokio::time::sleep(every).await;
        }
    });
}

/// The latest updates check, when the server takes them and does not have this one yet.
fn updates_to_send(a: &Agent) -> Option<(u64, crate::updates::Snapshot)> {
    should_send_updates(
        a.server_takes_updates.load(Ordering::Relaxed),
        a.updates_sent.load(Ordering::Relaxed),
        a.updates.lock().ok()?.clone()?,
    )
}

/// Protocol rule: only to a server that listed the feature, and each check once.
fn should_send_updates(
    server_takes: bool,
    sent: u64,
    latest: (u64, crate::updates::Snapshot),
) -> Option<(u64, crate::updates::Snapshot)> {
    (server_takes && latest.0 != sent).then_some(latest)
}

fn ok(r: Report) -> ResultRequest {
    ResultRequest {
        report: Some(r),
        failure: None,
        quarantine: None,
        at: None,
    }
}

fn fail(code: &str) -> ResultRequest {
    ResultRequest {
        report: None,
        failure: Some(Failure {
            code: code.to_owned(),
        }),
        quarantine: None,
        at: None,
    }
}

/// Move, restore or delete one file in this host's quarantine folder.
async fn quarantine_job(a: &Agent, j: &Assignment) -> ResultRequest {
    use crate::quarantine as q;
    let Ok(op) = serde_json::from_str::<q::Op>(&j.target) else {
        return fail(q::REJECTED);
    };
    let dir = a.cfg.quarantine_dir.as_deref();
    let r = match op {
        q::Op::Move { id, path } => {
            let moved = match &a.relay {
                Some(l) => {
                    q::move_in_checked(
                        |real| async move {
                            super::relay_client::still_infected(l, &real)
                                .await
                                .ok_or(())
                        },
                        &a.cfg.scan_roots,
                        &q::Guard::from_config(&a.cfg),
                        dir,
                        &id,
                        &path,
                    )
                    .await
                }
                None => {
                    q::move_in(
                        &a.clamd,
                        &a.cfg.scan_roots,
                        &q::Guard::from_config(&a.cfg),
                        dir,
                        &id,
                        &path,
                    )
                    .await
                }
            };
            match moved {
                Ok(held) => {
                    tracing::warn!(event = "quarantine.moved", path = %path, sha256 = %held.sha256, size = held.size, "infected file moved into quarantine");
                    return ResultRequest {
                        quarantine: Some(held),
                        ..ok(Report::default())
                    };
                }
                Err(c) => Err(c),
            }
        }
        q::Op::Restore { id, path } => {
            let r = q::restore(&a.cfg.scan_roots, dir, &id, &path).await;
            if r.is_ok() {
                tracing::warn!(event = "quarantine.restored", path = %path, "quarantined file restored");
            }
            r
        }
        q::Op::Delete { id } => {
            let r = q::delete(dir, &id).await;
            if r.is_ok() {
                tracing::warn!(event = "quarantine.deleted", id = %id, "quarantined copy deleted");
            }
            r
        }
    };
    match r {
        Ok(()) => ok(Report::default()),
        Err(c) => {
            tracing::warn!(
                event = "quarantine.failed",
                code = c,
                "quarantine step failed"
            );
            fail(c)
        }
    }
}

/// The failure code an agent reports for a scan that got no report.
fn failed_code(f: &crate::outage::Failed) -> &'static str {
    f.code()
}

async fn scan_path(a: &Agent, j: &Assignment) -> ResultRequest {
    // The agent is the authority on its own roots.
    let path = match scan::resolve_path(&a.cfg.scan_roots, &j.target).await {
        Ok(p) => p,
        Err(m) => {
            tracing::warn!(event = "scan.rejected", job_id = %j.id, scan_target = %j.target, "path outside this agent's SCAN_ROOTS or missing");
            return fail(if m == scan::PATH_MISSING_TEXT {
                scan::PATH_MISSING
            } else {
                scan::POLICY_REJECTED
            });
        }
    };
    tracing::info!(event = "agent.scan_started", job_id = %j.id, scan_target = %j.target, "scan started");
    if let Some(l) = &a.relay {
        let conf = a.conf.load(a.cfg.clamd_conf_file.as_deref()).ok().flatten();
        let excluded = move |p: &str| conf.as_ref().is_some_and(|c| c.excluded(p));
        return super::relay_client::scan_path(
            l,
            &a.health,
            a.cfg.clamd_retry_max(),
            &path,
            &j.id,
            &excluded,
        )
        .await;
    }
    if let Some(plan) = &j.skip {
        return scan_changes(a, j, plan, &path).await;
    }
    // A clamd that is down or still loading is waited for, up to CLAMD_RETRY_MAX_MINUTES.
    let r = crate::outage::with_retry(&a.health, 0, a.cfg.clamd_retry_max(), || {
        a.clamd.multiscan(&path)
    })
    .await;
    match r {
        Ok(rep)
            if path.to_str().is_some_and(|base| {
                scan::path_outcome(rep.clone(), base).error_code == Some(scan::CLAMD_PATH_HIDDEN)
            }) =>
        {
            tracing::warn!(event = "scan.failed", job_id = %j.id, scan_target = %j.target, "clamd cannot see this path: it does not share this host's mount");
            fail(scan::CLAMD_PATH_HIDDEN)
        }
        Ok(rep) => {
            for d in &rep.detections {
                if !d.is_limit_exceeded() {
                    tracing::warn!(event = "scan.detected", job_id = %j.id, path = %d.path, signature = %d.signature, "malware detected");
                }
            }
            tracing::info!(event = "agent.scan_finished", job_id = %j.id, scan_target = %j.target, files = rep.ok, detections = rep.detections.len(), errors = rep.errors.len(), "scan finished");
            ok(Report::from_clamd(rep))
        }
        Err(f) => {
            let code = failed_code(&f);
            tracing::warn!(event = "scan.failed", job_id = %j.id, reason = code, error = ?f, "clamd path scan failed");
            fail(code)
        }
    }
}

/// A scheduled scan that leaves out files this full scan already found clean.
async fn scan_changes(
    a: &Agent,
    j: &Assignment,
    plan: &crate::skip::Plan,
    path: &std::path::Path,
) -> ResultRequest {
    let local = crate::skip::Local {
        clamd: &a.clamd,
        health: &a.health,
        endpoint_id: 0,
        max_wait: a.cfg.clamd_retry_max(),
        dir: a
            .cfg
            .agent_queue_dir
            .as_ref()
            .map(|d| d.join("scan-memory")),
        conf: a.conf.load(a.cfg.clamd_conf_file.as_deref()).ok().flatten(),
        max_file: a.cfg.clamd_max_file(),
    };
    let done = match crate::skip::scan(&local, plan, path).await {
        Ok(d) => d,
        Err(code) => {
            tracing::warn!(event = "scan.failed", job_id = %j.id, reason = code, "clamd path scan failed");
            return fail(code);
        }
    };
    let rep = &done.report;
    for d in &rep.detections {
        if !d.is_limit_exceeded() {
            tracing::warn!(event = "scan.detected", job_id = %j.id, path = %d.path, signature = %d.signature, "malware detected");
        }
    }
    tracing::info!(event = "agent.scan_finished", job_id = %j.id, scan_target = %j.target, files = rep.ok, skipped = done.skipped, detections = rep.detections.len(), errors = rep.errors.len(), stopped = done.stopped, "scan finished");
    let mut report = Report::from_clamd(done.report);
    report.skipped = done.skipped;
    report.note = Some(done.note);
    ResultRequest {
        failure: done
            .stopped
            .map(|c| super::proto::Failure { code: c.to_owned() }),
        ..ok(report)
    }
}

/// Queue a result; the sender delivers it whenever the server is reachable.
fn deliver(a: &Agent, id: &str, mut body: ResultRequest) {
    if let Some(r) = body.report.as_mut() {
        r.fit(super::proto::MAX_BODY);
    }
    body.at = Some(crate::db::now_ms());
    a.outbox.push(&Item::Result {
        job: id.to_owned(),
        body,
    });
}

/// Send queued items in order, waiting out server outages; nothing is dropped
/// unless the server refuses it for good or the queue overflows.
fn spawn_sender(a: Arc<Agent>) {
    tokio::spawn(async move {
        let mut wait = Duration::from_secs(2);
        loop {
            let Some((seq, item)) = a.outbox.peek() else {
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), a.outbox.ready.notified()).await;
                continue;
            };
            match send_item(&a, &item).await {
                Sent::Done => {
                    a.outbox.done(seq);
                    wait = Duration::from_secs(2);
                }
                Sent::Refused(status) => {
                    match &item {
                        Item::Result { job, .. } if status == 409 => {
                            tracing::warn!(event = "agent.result_dropped", job_id = %job, "server no longer expects this result (cancelled or finished)")
                        }
                        Item::Result { job, .. } => {
                            tracing::error!(event = "agent.result_lost", job_id = %job, status, "server refused a result")
                        }
                        Item::Event { .. } => {
                            tracing::warn!(
                                event = "agent.event_refused",
                                status,
                                "server refused an event"
                            )
                        }
                    }
                    a.outbox.done(seq);
                }
                Sent::Retry(why) => {
                    tracing::debug!(item = item.label(), queued = a.outbox.len(), error = %why, "could not send; will retry");
                    let _ = tokio::time::timeout(wait, a.outbox.ready.notified()).await;
                    wait = (wait * 2).min(Duration::from_secs(60));
                }
            }
        }
    });
}

enum Sent {
    Done,
    Refused(u16),
    Retry(String),
}

async fn send_item(a: &Agent, item: &Item) -> Sent {
    let (path, req) = match item {
        Item::Result { job, body } => (
            format!("agent/v1/jobs/{job}/result"),
            serde_json::to_vec(body),
        ),
        Item::Event { body } => ("agent/v1/events".to_owned(), serde_json::to_vec(body)),
    };
    let (Ok(url), Ok(req)) = (a.base.join(&path), req) else {
        return Sent::Refused(0);
    };
    match a
        .http
        .post(url)
        .bearer_auth(&a.token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(req)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => Sent::Done,
        // 408 and 429 pass; 401/403 mean this agent is refused right now, so keep the item.
        Ok(r)
            if r.status().is_client_error()
                && !matches!(r.status().as_u16(), 401 | 403 | 408 | 426 | 429) =>
        {
            Sent::Refused(r.status().as_u16())
        }
        Ok(r) => Sent::Retry(format!("HTTP {}", r.status())),
        Err(e) => Sent::Retry(without_url(&e)),
    }
}

fn roots_text(cfg: &Config) -> Vec<String> {
    dirs_text(&cfg.scan_roots)
}

fn dirs_text(dirs: &[std::path::PathBuf]) -> Vec<String> {
    dirs.iter().map(|r| r.display().to_string()).collect()
}

/// Scan files under REALTIME_PATHS as soon as they are written, one at a time.
async fn spawn_realtime(a: Arc<Agent>) {
    if !a.cfg.watch_realtime || a.cfg.realtime_paths.is_empty() {
        return;
    }
    let mut dirs = Vec::new();
    for p in &a.cfg.realtime_paths {
        match scan::resolve_path(&a.cfg.scan_roots, &p.to_string_lossy()).await {
            Ok(d) => dirs.push(d),
            Err(_) => {
                tracing::warn!(event = "realtime.path_rejected", path = %p.display(), "real-time folder is missing or outside SCAN_ROOTS")
            }
        }
    }
    if dirs.is_empty() {
        return;
    }
    let mut rx = match crate::fsevents::files(dirs.clone()) {
        Ok(rx) => rx,
        Err(e) => {
            tracing::warn!(event = "realtime.unavailable", error = %e, "real-time scanning off");
            return;
        }
    };
    tracing::info!(
        event = "realtime.started",
        folders = dirs.len(),
        "real-time scanning on"
    );
    tokio::spawn(async move {
        let mut seen: std::collections::HashMap<std::path::PathBuf, (i64, i64)> =
            std::collections::HashMap::new();
        while let Some(p) = rx.recv().await {
            let Ok(m) = tokio::fs::symlink_metadata(&p).await else {
                continue;
            };
            if !m.is_file() || !dirs.iter().any(|d| p.starts_with(d)) {
                continue;
            }
            let stamp = crate::watch::stamp(&m);
            if seen.get(&p) == Some(&stamp) {
                continue;
            }
            let conf = a.conf.load(a.cfg.clamd_conf_file.as_deref()).ok().flatten();
            if conf.is_some_and(|c| c.excluded(&p.to_string_lossy())) {
                continue;
            }
            if seen.len() > 100_000 {
                seen.clear();
            }
            seen.insert(p.clone(), stamp);
            let body = realtime_scan(&a, &p).await;
            send_event(&a, body);
        }
    });
}

async fn realtime_scan(a: &Agent, p: &std::path::Path) -> AgentEvent {
    let max = a.cfg.clamd_retry_max();
    if let Some(l) = &a.relay {
        let key = match p.to_str() {
            Some(s) => s.to_owned(),
            None => crate::watch::raw_key(p),
        };
        let (report, failure) = super::relay_client::realtime(l, &a.health, max, p, &key).await;
        return AgentEvent::Scan {
            path: key,
            report,
            failure,
            at: Some(crate::db::now_ms()),
        };
    }
    let (key, result) = match p.to_str() {
        Some(s) => (
            s.to_owned(),
            crate::outage::with_retry(&a.health, 0, max, || a.clamd.multiscan(p)).await,
        ),
        None => {
            // clamd names files as text; stream it so the name never matters.
            let key = crate::watch::raw_key(p);
            let r = crate::outage::with_retry(&a.health, 0, max, || async {
                let f = tokio::fs::File::open(p)
                    .await
                    .map_err(clamd::Error::Input)?;
                a.clamd.instream(tokio::io::BufReader::new(f)).await
            })
            .await
            .map(|mut r| {
                for d in &mut r.detections {
                    d.path.clone_from(&key);
                }
                for e in &mut r.errors {
                    e.path.clone_from(&key);
                }
                r
            });
            (key, r)
        }
    };
    let (report, failure) = match result {
        Ok(rep) => {
            for d in &rep.detections {
                if !d.is_limit_exceeded() {
                    tracing::warn!(event = "scan.detected", kind = scan::KIND_WATCH, path = %d.path, signature = %d.signature, "malware detected");
                }
            }
            (Some(Report::from_clamd(rep)), None)
        }
        Err(crate::outage::Failed::Final(clamd::Error::StreamTooLarge(_))) => (
            None,
            Some(Failure {
                code: scan::LIMIT_EXCEEDED.to_owned(),
            }),
        ),
        Err(f) => {
            let code = failed_code(&f);
            tracing::warn!(event = "scan.failed", path = %key, reason = code, error = ?f, "clamd real-time scan failed");
            (
                None,
                Some(Failure {
                    code: code.to_owned(),
                }),
            )
        }
    };
    AgentEvent::Scan {
        path: key,
        report,
        failure,
        at: Some(crate::db::now_ms()),
    }
}

/// Forward Falco alerts from this host to the server.
fn spawn_falco(a: Arc<Agent>) {
    let path = a.cfg.falco_events.clone();
    let min = crate::falco::rank(&a.cfg.falco_min_priority);
    let place = a.cfg.agent_queue_dir.as_ref();
    let place = place.map(|d| d.join(crate::falco::PLACE));
    crate::falco::follow(
        path,
        place,
        move || min,
        move |alerts| {
            let a = a.clone();
            async move { send_event(&a, AgentEvent::Falco { alerts }) }
        },
    );
}

/// Send each new drift report and mirror facts file to the server, which keeps the baseline and compares.
fn spawn_drift(a: Arc<Agent>) {
    let path = a.cfg.drift_report.clone();
    let a2 = a.clone();
    crate::drift::watch(path, crate::drift::DONE, move |snapshot, ran_at| {
        let a = a2.clone();
        async move { send_event(&a, AgentEvent::Drift { snapshot, ran_at }) }
    });
    // The server fetches the packages and compares; the agent only passes these on.
    let a2 = a.clone();
    crate::drift::watch(
        a.cfg.aide_updates.clone(),
        crate::update_notes::DONE,
        move |notes, ran_at| {
            let a = a2.clone();
            async move { send_event(&a, AgentEvent::Updates { notes, ran_at }) }
        },
    );
    crate::drift::watch(
        a.cfg.mirror_facts.clone(),
        crate::mirror::DONE,
        move |snapshot, ran_at| {
            let a = a.clone();
            async move { send_event(&a, AgentEvent::Mirror { snapshot, ran_at }) }
        },
    );
}

/// Send each new AIDE or rkhunter run to the server.
fn spawn_integrity(a: Arc<Agent>) {
    let sources = crate::integrity::sources(&a.cfg);
    // The server ignores runs it already has, so a restart may resend the latest.
    crate::integrity::watch(sources, Vec::new(), move |report| {
        let a = a.clone();
        async move {
            if !report.ok {
                tracing::warn!(event = "integrity.findings", tool = %report.tool, summary = %report.summary, "integrity check found changes");
            }
            send_event(&a, AgentEvent::Integrity { report });
        }
    });
}

/// What the agent reports about its managed canaries on each poll.
fn canary_states(a: &Agent) -> Vec<crate::agent::proto::CanaryState> {
    let Ok(g) = a.canary_states.lock() else {
        return Vec::new();
    };
    let Some(s) = g.as_ref().and_then(|s| s.lock().ok().map(|m| m.clone())) else {
        return Vec::new();
    };
    s.into_iter()
        .map(|(path, armed)| crate::agent::proto::CanaryState { path, armed })
        .collect()
}

/// Watch CANARY_FILES and the canaries the server sends, and report any access.
fn spawn_canaries(a: Arc<Agent>) {
    let files = a.cfg.canary_files.clone();
    let conf = a.conf.load(a.cfg.clamd_conf_file.as_deref()).ok().flatten();
    crate::canary::check_placement(&files, &a.cfg.scan_roots, conf.as_deref());
    let mut r = crate::canary::run(files, a.canaries.subscribe(), a.cfg.canary_dirs.clone());
    if let Ok(mut g) = a.canary_states.lock() {
        *g = Some(r.states.clone());
    }
    tokio::spawn(async move {
        while let Some((p, what)) = r.hits.recv().await {
            // Logged here too, so the alert survives a server outage.
            tracing::error!(event = "canary.tripped", path = %p, what = %what, "canary file touched");
            let ev = AgentEvent::Canary {
                path: p,
                what,
                at: Some(crate::db::now_ms()),
            };
            send_event(&a, ev);
        }
    });
}

/// Queue an event; the sender delivers it whenever the server is reachable.
fn send_event(a: &Agent, mut ev: AgentEvent) {
    if let AgentEvent::Scan {
        report: Some(r), ..
    } = &mut ev
    {
        r.fit(super::proto::MAX_BODY);
    }
    a.outbox.push(&Item::Event { body: ev });
}

/// Trust exactly the server certificate with this SHA-256, as the server logs at start.
pub fn pinned_tls(fp: &str) -> anyhow::Result<rustls::ClientConfig> {
    pinned_tls_by(Arc::new(super::pins::Pins::fixed(fp)?))
}

/// Trust exactly the server certificates these pins accept.
fn pinned_tls_by(pins: Arc<super::pins::Pins>) -> anyhow::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned { pins, provider }))
            .with_no_client_auth(),
    )
}

#[derive(Debug)]
struct Pinned {
    pins: Arc<super::pins::Pins>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.pins
            .check(end_entity.as_ref())
            .map(|()| rustls::client::danger::ServerCertVerified::assertion())
            .map_err(|why| rustls::Error::General(why.into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn updates_go_only_to_a_server_that_takes_them_and_once_per_check() {
        let snap = || (3, crate::updates::Snapshot::default());
        assert!(
            should_send_updates(false, 0, snap()).is_none(),
            "an older server never gets the field"
        );
        assert_eq!(should_send_updates(true, 2, snap()).map(|x| x.0), Some(3));
        assert!(
            should_send_updates(true, 3, snap()).is_none(),
            "already delivered"
        );
    }

    fn cfg(extra: &[&str]) -> Config {
        let mut a = vec!["x", "agent"];
        a.extend_from_slice(extra);
        crate::config::Cli::parse_from(a).config
    }

    #[test]
    fn settings_are_checked() {
        let tok = format!("{}abc", crate::db::agents::SECRET_PREFIX);
        let good = [
            "--agent-server-url",
            "https://s.example:8080",
            "--agent-token",
            tok.as_str(),
            "--scan-roots",
            "/data",
        ];
        assert!(build(cfg(&good)).is_ok());
        assert!(build(cfg(&good[2..])).is_err(), "server URL required");
        assert!(build(cfg(&good[..4])).is_err(), "roots required");
        let mut bad = good;
        bad[3] = "not-an-agent-token";
        assert!(build(cfg(&bad)).is_err());
        let mut creds = good;
        creds[1] = "https://u:p@s.example";
        assert!(build(cfg(&creds)).is_err());
        let mut pin = good.to_vec();
        pin.extend(["--agent-server-fingerprint", "zz"]);
        assert!(build(cfg(&pin)).is_err());
        let fp = ["AB"; 32].join(":");
        let mut pin = good.to_vec();
        pin.extend(["--agent-server-fingerprint", fp.as_str()]);
        assert!(build(cfg(&pin)).is_ok());
        let mut plain = good.to_vec();
        plain[1] = "http://s.example:8080";
        assert!(build(cfg(&plain)).is_err(), "plain HTTP refused by default");
        plain.extend(["--agent-allow-plaintext", "true"]);
        assert!(build(cfg(&plain)).is_ok(), "allowed on this host");
        let mut file = good.to_vec();
        file.splice(2..4, ["--agent-token-file", "/nonexistent/agent_token"]);
        let e = build(cfg(&file)).err().expect("missing file").to_string();
        assert!(
            e.contains("AGENT_TOKEN_FILE /nonexistent/agent_token"),
            "{e}"
        );
    }

    #[test]
    fn connection_errors_say_what_to_do() {
        let base: Url = "https://nas.lan:8080".parse().expect("url");
        let e = |d: &str| explain(d, false, &base);
        assert!(
            e("error sending request: client error (Connect): unexpected error: server certificate does not match AGENT_SERVER_FINGERPRINT")
                .contains("copy it from Hosts > Agents")
        );
        assert!(
            e("client error (Connect): unexpected error: server certificate uses a replaced key")
                .contains("delete server_pins.json")
        );
        assert!(e("invalid peer certificate: UnknownIssuer").contains("AGENT_CA_FILE"));
        assert!(
            e("received corrupt message of type InvalidContentType").contains("TLS_SELF_SIGNED")
        );
        assert!(
            e("dns error: failed to lookup address information").contains("cannot resolve nas.lan")
        );
        assert!(
            e("tcp connect error: Connection refused (os error 111)")
                .contains("nas.lan:8080 refused")
        );
        assert!(explain("operation timed out", true, &base).contains("firewall"));
        let plain: Url = "http://nas.lan:8080".parse().expect("url");
        assert!(
            explain("connection closed before message completed", false, &plain)
                .contains("https://")
        );
        assert!(
            refused_hint(reqwest::StatusCode::UNAUTHORIZED).contains("token revoked or wrong file")
        );
        assert!(refused_hint(reqwest::StatusCode::FORBIDDEN).contains("disabled"));
        assert!(status_hint(reqwest::StatusCode::NOT_FOUND, &base).contains("/agent/"));
    }

    #[test]
    fn a_used_code_file_is_deleted_or_reported() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let dir = std::env::temp_dir().join(format!("palisade-forget-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("enroll-code");
        std::fs::write(&f, "pal_enroll_x\n").expect("w");
        assert!(forget_code(&f));
        assert!(!f.exists());
        assert!(forget_code(&f), "already gone is fine");
        assert!(forget_code(std::path::Path::new("-")), "stdin");
        // Something that cannot be removed (here a folder; in a container a read-only mount).
        let stuck = dir.join("stuck");
        std::fs::create_dir_all(stuck.join("x")).expect("dir");
        assert!(!forget_code(&stuck));
        assert!(stuck.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_refused_connection_names_the_url() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        drop(l);
        let tok = format!("{}abc", crate::db::agents::SECRET_PREFIX);
        let url = format!("http://127.0.0.1:{port}");
        let c = cfg(&[
            "--agent-server-url",
            &url,
            "--agent-token",
            &tok,
            "--scan-roots",
            "/data",
            "--agent-allow-plaintext",
            "true",
        ]);
        let e = check(c).await.expect_err("nothing listens");
        assert!(e.contains(&format!("127.0.0.1:{port} refused")), "{e}");
    }
}
