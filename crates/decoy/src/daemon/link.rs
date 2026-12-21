//! The only outbound traffic decoyd ever makes: to Palisade, pinned.
//!
//! It fetches its config (which carries the seed), posts the host preflight
//! file whenever it changes, and posts events in small batches. With central
//! away it keeps its last config and spools events; with no config yet it
//! answers nobody.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine;

use super::{Live, Options, Settings, Shared, log};
use crate::persona::Seed;
use crate::proto::{self, Batch, Config, Status};

fn digest(b: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, b)
        .as_ref()
        .to_vec()
}

/// Largest preflight file read.
const MAX_PREFLIGHT: u64 = 64 * 1024;

/// Why no config came back.
#[derive(Debug, PartialEq, Eq)]
enum NoConfig {
    /// Palisade no longer accepts this decoy's token: stop serving.
    Revoked,
    /// Anything else may pass: keep the last config.
    Other(String),
}

/// What an answer other than 200 to the config call means.
fn refused(status: reqwest::StatusCode) -> NoConfig {
    if status == reqwest::StatusCode::UNAUTHORIZED {
        NoConfig::Revoked
    } else {
        NoConfig::Other(format!("Palisade answered {status}"))
    }
}

pub struct Link {
    http: reqwest::Client,
    base: reqwest::Url,
    token: String,
}

impl Link {
    pub fn new(s: &Settings) -> Result<Self, String> {
        let tls = match &s.fingerprint {
            Some(fp) => pinned_tls(fp)?,
            None => roots_tls(s.ca_file.as_deref())?,
        };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("palisade-decoy/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|e| format!("cannot build the HTTPS client: {e}"))?;
        Ok(Self {
            http,
            base: s.server.clone(),
            token: s.token.clone(),
        })
    }

    fn url(&self, path: &str) -> Result<reqwest::Url, String> {
        self.base.join(path).map_err(|e| e.to_string())
    }

    async fn config(&self, shared: &Shared) -> Result<Config, NoConfig> {
        let (kernel, runtime) = super::runtime();
        let status = Status {
            version: env!("CARGO_PKG_VERSION").into(),
            kernel,
            runtime: runtime.into(),
            served: shared.served.load(Ordering::Relaxed),
            dropped: shared.spool.dropped(),
            hidden: shared.hidden.load(Ordering::Relaxed),
            no_gateway: shared
                .live()
                .is_some_and(|l| !l.internet && shared.gateways.is_empty()),
        };
        let r = self
            .http
            .post(self.url(proto::CONFIG_PATH).map_err(NoConfig::Other)?)
            .bearer_auth(&self.token)
            .json(&status)
            .send()
            .await
            .map_err(|e| NoConfig::Other(format!("cannot reach Palisade: {}", e.without_url())))?;
        if !r.status().is_success() {
            return Err(refused(r.status()));
        }
        r.json::<Config>()
            .await
            .map_err(|e| NoConfig::Other(format!("bad config: {}", e.without_url())))
    }

    async fn post(&self, path: &str, body: &impl serde::Serialize) -> Result<(), String> {
        let r = self
            .http
            .post(self.url(path)?)
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .map_err(|e| format!("cannot reach Palisade: {}", e.without_url()))?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(format!("Palisade answered {}", r.status()))
        }
    }

    pub async fn run(self, shared: Arc<Shared>, preflight: PathBuf) {
        let link = Arc::new(self);
        // Events go out on their own beat, so a slow config call never holds them.
        {
            let (link, shared) = (link.clone(), shared.clone());
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    link.flush(&shared).await;
                }
            });
        }
        let mut sent_preflight: Option<Vec<u8>> = None;
        let mut wait = Duration::from_secs(5);
        let mut last_why = String::new();
        let mut current: Option<(Vec<u8>, Options)> = None;
        loop {
            if let Some(bytes) = read_preflight(&preflight)
                && sent_preflight.as_deref() != Some(&digest(&bytes)[..])
            {
                match serde_json::from_slice::<proto::Preflight>(&bytes) {
                    Ok(p) => match link.post(proto::PREFLIGHT_PATH, &p).await {
                        Ok(()) => {
                            sent_preflight = Some(digest(&bytes));
                            log(
                                "info",
                                "decoy.preflight_sent",
                                "sent the host preflight result to Palisade",
                            );
                        }
                        Err(e) => log("warn", "decoy.preflight_failed", &e),
                    },
                    Err(e) => {
                        sent_preflight = Some(digest(&bytes));
                        log(
                            "warn",
                            "decoy.preflight_bad",
                            &format!(
                                "the preflight file is not valid JSON: {e}; run decoy-preflight.sh again"
                            ),
                        );
                    }
                }
            }
            match link.config(&shared).await {
                Ok(c) => {
                    wait = Duration::from_secs(c.refresh.clamp(15, 600));
                    apply(&shared, &c, &mut current, &mut last_why);
                }
                Err(NoConfig::Revoked) => {
                    // Nothing it saw could be reported any more.
                    let stop = Config {
                        why: "Palisade no longer accepts this decoy's token".into(),
                        ..Default::default()
                    };
                    apply(&shared, &stop, &mut current, &mut last_why);
                    wait = (wait * 2).min(Duration::from_secs(120));
                }
                Err(NoConfig::Other(e)) => {
                    log(
                        "warn",
                        "decoy.link",
                        &format!("{e}; keeping the last config"),
                    );
                    wait = (wait * 2).min(Duration::from_secs(120));
                }
            }
            tokio::time::sleep(wait).await;
        }
    }

    async fn flush(&self, shared: &Shared) {
        shared.trail.sweep_at(std::time::Instant::now(), false);
        shared
            .panel_trail
            .sweep_at(std::time::Instant::now(), false);
        let mut maze = shared.trail.take(proto::MAX_BURNS / 2);
        maze.extend(shared.panel_trail.take(proto::MAX_BURNS / 2));
        loop {
            let (events, dropped) = shared.spool.peek(proto::MAX_BATCH);
            if events.is_empty() && dropped == 0 && maze.is_empty() {
                return;
            }
            let n = events.len();
            let batch = Batch {
                events,
                dropped,
                maze: std::mem::take(&mut maze),
            };
            match self.post(proto::EVENTS_PATH, &batch).await {
                Ok(()) => shared.spool.sent(n, dropped),
                Err(e) => {
                    shared.trail.put_back(batch.maze);
                    log("warn", "decoy.events", &format!("{e}; events stay queued"));
                    return;
                }
            }
            if n < proto::MAX_BATCH {
                return;
            }
        }
    }
}

fn read_preflight(p: &std::path::Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() > MAX_PREFLIGHT {
        return None;
    }
    std::fs::read(p).ok()
}

fn apply(
    shared: &Shared,
    c: &Config,
    current: &mut Option<(Vec<u8>, Options)>,
    last_why: &mut String,
) {
    let seed = base64::engine::general_purpose::STANDARD
        .decode(c.seed.trim())
        .ok()
        .and_then(|b| Seed::from_slice(&b));
    let options = Options {
        internet: c.exposure == "internet",
        puzzle: c.puzzle,
        bomb: crate::content::clean_bomb(&c.bomb),
    };
    match (c.run, seed) {
        (true, Some(seed)) => {
            let internet = options.internet;
            let key = (seed.as_bytes().to_vec(), options.clone());
            if current.as_ref() != Some(&key) {
                let live = Live::new(seed, options);
                shared.check_gateway(internet);
                log(
                    "info",
                    "decoy.serving",
                    &format!(
                        "serving the persona; exposure {}, puzzle {}, context bomb {}",
                        if internet { "internet" } else { "LAN only" },
                        if key.1.puzzle { "on" } else { "off" },
                        if key.1.bomb.is_empty() { "off" } else { "on" },
                    ),
                );
                *shared.live.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(live));
                *current = Some(key);
                last_why.clear();
            }
        }
        _ => {
            if current.is_some() || *last_why != c.why {
                let why = if c.why.is_empty() {
                    "Palisade said stop"
                } else {
                    c.why.as_str()
                };
                log(
                    "warn",
                    "decoy.stopped",
                    &format!("not answering anyone: {why}"),
                );
                *last_why = c.why.clone();
            }
            *shared.live.write().unwrap_or_else(|p| p.into_inner()) = None;
            *current = None;
        }
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots_tls(ca: Option<&std::path::Path>) -> Result<rustls::ClientConfig, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(p) = ca {
        let mut n = 0;
        for c in CertificateDer::pem_file_iter(p)
            .map_err(|e| format!("cannot read DECOY_CA_FILE {}: {e}", p.display()))?
        {
            let c = c.map_err(|e| format!("bad certificate in {}: {e}", p.display()))?;
            roots
                .add(c)
                .map_err(|e| format!("bad certificate in {}: {e}", p.display()))?;
            n += 1;
        }
        if n == 0 {
            return Err(format!("no certificates in {}", p.display()));
        }
    }
    Ok(rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Trust exactly the server certificate with this SHA-256, as Palisade shows it.
pub fn pinned_tls(fp: &str) -> Result<rustls::ClientConfig, String> {
    let hex: String = fp.trim().chars().filter(|c| *c != ':').collect();
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>();
    let Some(sha) = bytes.and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return Err("DECOY_SERVER_FINGERPRINT must be a SHA-256 in hex".into());
    };
    let provider = provider();
    Ok(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned { sha, provider }))
            .with_no_client_auth(),
    )
}

#[derive(Debug)]
struct Pinned {
    sha: [u8; 32],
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
        if digest(end_entity.as_ref())[..] == self.sha[..] {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match DECOY_SERVER_FINGERPRINT".into(),
            ))
        }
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

    #[test]
    fn fingerprint_must_be_sha256() {
        assert!(pinned_tls("AB:CD").is_err());
        assert!(pinned_tls(&"ab".repeat(32)).is_ok());
        assert!(pinned_tls(&format!("{}:", "AB:".repeat(31) + "AB")).is_ok());
    }

    #[test]
    fn stop_clears_and_run_builds_once() {
        let shared = Shared::default();
        let mut cur = None;
        let mut why = String::new();
        let seed = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let c = Config {
            run: true,
            seed,
            exposure: "lan".into(),
            ..Default::default()
        };
        apply(&shared, &c, &mut cur, &mut why);
        let a = shared.live().expect("live");
        assert!(!a.internet);
        // No gateways read in a test: LAN mode warns once and reports it.
        assert!(shared.warned_no_gateway.load(Ordering::Relaxed));
        assert!(shared.check_gateway(false) && !shared.check_gateway(true));
        apply(&shared, &c, &mut cur, &mut why);
        assert!(Arc::ptr_eq(&a, &shared.live().expect("live")));
        assert!(
            a.panel.is_none() && a.bomb.is_empty(),
            "both off unless sent"
        );
        let more = Config {
            puzzle: true,
            bomb: "stop\u{1b}".into(),
            ..c.clone()
        };
        apply(&shared, &more, &mut cur, &mut why);
        let b = shared.live().expect("live");
        assert!(b.panel.is_some() && b.bomb == "stop");
        apply(
            &shared,
            &Config {
                run: false,
                why: "disabled".into(),
                ..Default::default()
            },
            &mut cur,
            &mut why,
        );
        assert!(shared.live().is_none());
    }

    #[test]
    fn only_a_refused_token_stops_the_decoy() {
        use reqwest::StatusCode as S;
        assert_eq!(refused(S::UNAUTHORIZED), NoConfig::Revoked);
        for s in [S::SERVICE_UNAVAILABLE, S::BAD_GATEWAY, S::FORBIDDEN] {
            assert!(matches!(refused(s), NoConfig::Other(_)), "{s}");
        }
    }
}
