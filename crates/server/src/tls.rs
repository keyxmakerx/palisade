//! Optional HTTPS: operator-supplied PEM files or a self-signed certificate.

use std::path::{Path, PathBuf};

use axum_server::tls_rustls::RustlsConfig;
use sha2::{Digest, Sha256};

use crate::agent::proto::ServerPins;
use crate::config::Config;

/// The key the self-signed certificate changes to next, in DATA_DIR/tls.
pub const NEXT_KEY: &str = "next-key.pem";

/// Only one caller at a time changes the files in DATA_DIR/tls.
static FILES: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Paths to the certificate and key the server should use.
pub fn files(cfg: &Config) -> anyhow::Result<(PathBuf, PathBuf)> {
    if let (Some(c), Some(k)) = (&cfg.tls_cert_file, &cfg.tls_key_file) {
        return Ok((c.clone(), k.clone()));
    }
    let dir = cfg.data_dir.join("tls");
    self_signed(&dir, &cfg.tls_self_signed_names).map_err(|e| {
        anyhow::anyhow!(
            "cannot create the self-signed certificate in {} ({e}); DATA_DIR must be writable",
            dir.display()
        )
    })
}

/// How long a new self-signed certificate is valid.
const VALID_YEARS: i32 = 10;
/// Warn at start when the certificate ends within this many days.
const WARN_DAYS: i64 = 60;
/// The Agents page mentions a replaced certificate for this long.
const REPLACED_NOTICE_MS: i64 = 30 * 24 * 3_600_000;

/// A self-signed certificate replaced recently, for the Agents page.
pub struct Replaced {
    pub when: String,
    pub fingerprint: String,
}

/// The current certificate's fingerprint if the self-signed one was replaced in the last 30 days.
pub fn recently_replaced(cfg: &Config) -> Option<Replaced> {
    if cfg.tls_cert_file.is_some() {
        return None;
    }
    let dir = cfg.data_dir.join("tls");
    let at: i64 = std::fs::read_to_string(dir.join("replaced"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if crate::db::now_ms() - at > REPLACED_NOTICE_MS {
        return None;
    }
    Some(Replaced {
        when: crate::timefmt::display(at),
        fingerprint: fingerprint(&dir.join("cert.pem"))?,
    })
}

/// The stamp file: the names on line 1, the end date (Unix ms) on line 2.
/// Certificates from before line 2 existed end on 1 Jan 2035.
fn read_stamp(stamp: &Path) -> Option<(String, i64)> {
    let s = std::fs::read_to_string(stamp).ok()?;
    let mut lines = s.lines();
    let names = lines.next()?.to_owned();
    let end = lines
        .next()
        .and_then(|l| l.trim().parse().ok())
        .unwrap_or(2_051_222_400_000);
    Some((names, end))
}

/// `names` plus localhost, sorted: what the certificate is for.
fn wanted(names: &[String]) -> Vec<String> {
    let mut w: Vec<String> = names
        .iter()
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .collect();
    w.push("localhost".into());
    w.sort();
    w.dedup();
    w
}

fn read_key(path: &Path) -> Option<rcgen::KeyPair> {
    rcgen::KeyPair::from_pem(&std::fs::read_to_string(path).ok()?).ok()
}

fn key_pin(kp: &rcgen::KeyPair) -> String {
    use rcgen::PublicKeyData;
    hex(&Sha256::digest(kp.subject_public_key_info()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Create (or reuse) a self-signed certificate for `names`. Made again when the names change,
/// it has expired, or it is not for `key.pem` (a key change that stopped halfway). The key
/// stays, so agents that learned it keep working.
fn self_signed(dir: &Path, names: &[String]) -> anyhow::Result<(PathBuf, PathBuf)> {
    let _one = FILES.lock().unwrap_or_else(|e| e.into_inner());
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let now = crate::db::now_ms();
    let old = if cert.exists() && key.exists() {
        read_stamp(&dir.join("names"))
    } else {
        None
    };
    let kept = read_key(&key);
    let halfway = kept
        .as_ref()
        .is_some_and(|k| file_spki(&cert).is_some_and(|c| c != key_pin(k)));
    if let Some((names_then, end)) = &old
        && *names_then == wanted(names).join(",")
        && *end > now
        && !halfway
    {
        let days = (end - now) / 86_400_000;
        if days < WARN_DAYS {
            tracing::warn!(
                event = "tls.expiring",
                days,
                "self-signed certificate ends soon; it is replaced when it ends, with the same key, so only clients that pin the certificate itself then need the new fingerprint"
            );
        }
        return Ok((cert, key));
    }
    std::fs::create_dir_all(dir)?;
    let kp = match kept {
        Some(k) => k,
        None => {
            let k = rcgen::KeyPair::generate()?;
            write_file(&key, k.serialize_pem().as_bytes(), 0o600)?;
            k
        }
    };
    issue(dir, names, &kp)?;
    Ok((cert, key))
}

/// Write a new self-signed certificate for `kp`, which is already in `key.pem`.
fn issue(dir: &Path, names: &[String], kp: &rcgen::KeyPair) -> anyhow::Result<()> {
    let cert = dir.join("cert.pem");
    let stamp = dir.join("names");
    let wanted = wanted(names);
    let listed = wanted.join(",");
    let now = crate::db::now_ms();
    let old_fp = fingerprint(&cert).filter(|_| stamp.exists());
    let mut params = rcgen::CertificateParams::new(wanted)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "palisade");
    // Ten years from today: a private-network certificate that clamctl and agents pin.
    let year: i32 = crate::timefmt::rfc3339(now)
        .get(..4)
        .and_then(|y| y.parse().ok())
        .unwrap_or(2026);
    params.not_before = rcgen::date_time_ymd(year - 1, 1, 1);
    params.not_after = rcgen::date_time_ymd(year + VALID_YEARS, 1, 1);
    let end_ms = crate::timefmt::parse_rfc3339(&format!("{}-01-01T00:00:00Z", year + VALID_YEARS))
        .unwrap_or(now + i64::from(VALID_YEARS) * 365 * 86_400_000);
    let c = params.self_signed(kp)?;
    write_file(&cert, c.pem().as_bytes(), 0o644)?;
    write_file(&stamp, format!("{listed}\n{end_ms}\n").as_bytes(), 0o644)?;
    tracing::info!(event = "tls.generated", names = %listed, cert = %cert.display(), "self-signed certificate created");
    if let Some(old_fp) = old_fp {
        let _ = std::fs::write(dir.join("replaced"), now.to_string());
        tracing::warn!(
            event = "tls.cert_replaced",
            old_fingerprint = %old_fp,
            new_fingerprint = %fingerprint(&cert).unwrap_or_default(),
            "self-signed certificate replaced: agents that learned its key keep working; anything else that pins the old certificate needs the new fingerprint"
        );
    }
    Ok(())
}

/// The key after this one, made when there is none.
fn next_key(dir: &Path) -> anyhow::Result<rcgen::KeyPair> {
    let path = dir.join(NEXT_KEY);
    if let Some(k) = read_key(&path) {
        return Ok(k);
    }
    let k = rcgen::KeyPair::generate()?;
    write_file(&path, k.serialize_pem().as_bytes(), 0o600)?;
    Ok(k)
}

/// Make the next key the current one, with a certificate for it. The rename decides: a stop
/// before it changes nothing, and after it the next start (or another call) finishes.
fn use_next_key(dir: &Path, names: &[String]) -> anyhow::Result<()> {
    let _one = FILES.lock().unwrap_or_else(|e| e.into_inner());
    let key = dir.join("key.pem");
    let current = read_key(&key);
    let halfway = current
        .as_ref()
        .is_some_and(|k| file_spki(&dir.join("cert.pem")).is_some_and(|c| c != key_pin(k)));
    let kp = match current {
        Some(k) if halfway => k,
        _ => {
            let k = read_key(&dir.join(NEXT_KEY)).ok_or_else(|| {
                anyhow::anyhow!("there is no usable {NEXT_KEY} in {}", dir.display())
            })?;
            std::fs::rename(dir.join(NEXT_KEY), &key)?;
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
            k
        }
    };
    issue(dir, names, &kp)
}

/// The TLS keys in use while the server runs. Empty when it serves plain HTTP.
#[derive(Default)]
pub struct Live {
    on: std::sync::RwLock<Option<(RustlsConfig, ServerPins)>>,
    changing: tokio::sync::Mutex<()>,
}

/// The key of the certificate in use, and for a self-signed one the key after it.
fn server_pins(cfg: &Config, cert: &Path) -> Option<ServerPins> {
    let current = file_spki(cert)?;
    let next = if cfg.tls_cert_file.is_some() {
        None
    } else {
        let _one = FILES.lock().unwrap_or_else(|e| e.into_inner());
        next_key(&cfg.data_dir.join("tls"))
            .inspect_err(|e| {
                tracing::warn!(event = "tls.no_next_key", error = %e, "cannot make the next server key; DATA_DIR/tls must be writable");
            })
            .ok()
            .map(|k| key_pin(&k))
    };
    Some(ServerPins { current, next })
}

impl Live {
    /// Tell agents about the keys behind `tls`, which was loaded from `cert`.
    pub fn start(&self, cfg: &Config, tls: RustlsConfig, cert: &Path) {
        let Some(pins) = server_pins(cfg, cert) else {
            tracing::warn!(event = "tls.no_pins", cert = %cert.display(), "cannot read the public key of the server certificate, so agents only pin the certificate itself");
            return;
        };
        if let Ok(mut g) = self.on.write() {
            *g = Some((tls, pins));
        }
    }

    pub fn pins(&self) -> Option<ServerPins> {
        self.on.read().ok()?.as_ref().map(|(_, p)| p.clone())
    }

    /// Serve the next key from now on, without a restart, and make another one after it.
    /// `expected` is the next key the caller checked its agents against.
    pub async fn change_key(&self, cfg: &Config, expected: &str) -> anyhow::Result<()> {
        let _one = self.changing.lock().await;
        let tls = {
            let g = self.on.read().map_err(|_| anyhow::anyhow!("TLS state"))?;
            match g.as_ref() {
                Some((tls, p)) if p.next.as_deref() == Some(expected) => tls.clone(),
                _ => anyhow::bail!("the server key changed in the meantime"),
            }
        };
        if cfg.tls_cert_file.is_some() {
            anyhow::bail!("the certificate comes from TLS_CERT_FILE");
        }
        let dir = cfg.data_dir.join("tls");
        use_next_key(&dir, &cfg.tls_self_signed_names)?;
        let cert = dir.join("cert.pem");
        tls.reload_from_pem_file(&cert, dir.join("key.pem")).await?;
        self.start(cfg, tls, &cert);
        Ok(())
    }
}

/// Replace a file in one step, so a stop never leaves half a key or certificate.
fn write_file(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    crate::agent::client::write_atomic(path, data, mode)
}

/// DER of the first certificate in a PEM file.
fn first_der(cert_pem: &Path) -> Option<Vec<u8>> {
    let pem = std::fs::read_to_string(cert_pem).ok()?;
    let b64: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// curl's `--pinnedpubkey` value for the first certificate in a PEM file: `sha256//` and the
/// base64 SHA-256 of its public key.
pub fn spki_pin(cert_pem: &Path) -> Option<String> {
    let der = rustls::pki_types::CertificateDer::from(first_der(cert_pem)?);
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    let spki = cert.subject_public_key_info();
    use base64::Engine;
    Some(format!(
        "sha256//{}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki.as_ref()))
    ))
}

/// SHA-256 of a DER certificate's public key (SubjectPublicKeyInfo), as 64 lowercase hex digits.
pub fn spki_sha256(der: &[u8]) -> Option<String> {
    let der = rustls::pki_types::CertificateDer::from(der);
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    Some(hex(&Sha256::digest(cert.subject_public_key_info())))
}

fn file_spki(cert_pem: &Path) -> Option<String> {
    spki_sha256(&first_der(cert_pem)?)
}

/// SHA-256 of the first certificate in a PEM file, as colon-separated hex.
pub fn fingerprint(cert_pem: &Path) -> Option<String> {
    let d = Sha256::digest(first_der(cert_pem)?);
    Some(
        d.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub async fn config(cfg: &Config) -> anyhow::Result<(RustlsConfig, PathBuf)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (cert, key) = files(cfg)?;
    let rc = RustlsConfig::from_pem_file(&cert, &key).await.map_err(|e| {
        let fix = if cfg.tls_cert_file.is_some() {
            "TLS_CERT_FILE and TLS_KEY_FILE must be PEM files this container can read"
        } else {
            "the files in DATA_DIR/tls are damaged; remove that folder to make a new certificate (agents then need the new fingerprint)"
        };
        anyhow::anyhow!(
            "TLS certificate {} or key {}: {e}; {fix}",
            cert.display(),
            key.display()
        )
    })?;
    Ok((rc, cert))
}

/// The TLS acceptor, noting handshakes the client refused (an agent with a stale
/// pin sends an alert) so Hosts > Agents can say why that host never connects.
#[derive(Clone)]
pub struct WatchedAcceptor {
    inner: axum_server::tls_rustls::RustlsAcceptor,
    hub: std::sync::Arc<crate::app::AppState>,
}

impl WatchedAcceptor {
    pub fn new(tls: RustlsConfig, hub: std::sync::Arc<crate::app::AppState>) -> Self {
        Self {
            inner: axum_server::tls_rustls::RustlsAcceptor::new(tls),
            hub,
        }
    }
}

/// What a TLS alert from the client means for the operator, if it is about our certificate.
pub fn refused_certificate(e: &std::io::Error) -> Option<&'static str> {
    use rustls::AlertDescription as A;
    let rustls::Error::AlertReceived(alert) = e.get_ref()?.downcast_ref::<rustls::Error>()? else {
        return None;
    };
    match alert {
        A::HandshakeFailure => Some(
            "Refused this server's certificate: most likely an agent whose AGENT_SERVER_FINGERPRINT (or enrollment code) is for another certificate. Give it the fingerprint shown on this page.",
        ),
        A::UnknownCA | A::BadCertificate | A::CertificateUnknown => Some(
            "Did not trust this server's certificate: an agent without AGENT_SERVER_FINGERPRINT or AGENT_CA_FILE, or a browser that has not accepted it yet.",
        ),
        _ => None,
    }
}

impl<S> axum_server::accept::Accept<tokio::net::TcpStream, S> for WatchedAcceptor
where
    S: Send + 'static,
{
    type Stream = <axum_server::tls_rustls::RustlsAcceptor as axum_server::accept::Accept<
        tokio::net::TcpStream,
        S,
    >>::Stream;
    type Service = <axum_server::tls_rustls::RustlsAcceptor as axum_server::accept::Accept<
        tokio::net::TcpStream,
        S,
    >>::Service;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send,
        >,
    >;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        let peer = stream.peer_addr().ok().map(|a| a.ip());
        let fut = self.inner.accept(stream, service);
        let hub = self.hub.clone();
        Box::pin(async move {
            let r = fut.await;
            if let (Err(e), Some(ip)) = (&r, peer)
                && let Some(what) = refused_certificate(e)
            {
                tracing::debug!(event = "tls.client_refused", ip = %ip, "client refused the server certificate");
                hub.agents.note_rejection(ip.to_string(), what);
            }
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_is_reused_until_names_change() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let dir = std::env::temp_dir().join(format!("palisade-tls-{}", crate::db::new_id()));
        let (c, k) = self_signed(&dir, &["nas".into()]).expect("gen");
        let fp = fingerprint(&c).expect("fp");
        assert_eq!(fp.len(), 95);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&k).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        self_signed(&dir, &["nas".into()]).expect("again");
        assert_eq!(fingerprint(&c), Some(fp.clone()), "reused");
        self_signed(&dir, &["nas".into(), "100.82.0.5".into()]).expect("new names");
        assert_ne!(fingerprint(&c), Some(fp), "regenerated");
        assert!(
            dir.join("replaced").exists(),
            "replacement noted for the Agents page"
        );
        assert_eq!(file_spki(&c), read_key(&k).map(|k| key_pin(&k)));
        // A stamp from before end dates were stored keeps its certificate.
        let fp2 = fingerprint(&c);
        std::fs::write(dir.join("names"), "100.82.0.5,localhost,nas").expect("old stamp");
        self_signed(&dir, &["nas".into(), "100.82.0.5".into()]).expect("old format");
        assert_eq!(fingerprint(&c), fp2, "old-format stamp reused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_name_keeps_the_key_and_a_half_done_key_change_is_finished() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let dir = std::env::temp_dir().join(format!("palisade-next-{}", crate::db::new_id()));
        let names = ["nas".to_owned()];
        let (c, k) = self_signed(&dir, &names).expect("gen");
        let first = file_spki(&c).expect("spki");
        self_signed(&dir, &["nas2".into()]).expect("renamed");
        assert_eq!(file_spki(&c).as_deref(), Some(first.as_str()), "same key");

        assert!(use_next_key(&dir, &names).is_err(), "no next key yet");
        assert_eq!(file_spki(&c).as_deref(), Some(first.as_str()));
        let next = key_pin(&next_key(&dir).expect("next"));
        assert_eq!(key_pin(&next_key(&dir).expect("kept")), next);
        assert_ne!(next, first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(NEXT_KEY)).expect("meta");
            assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        }
        use_next_key(&dir, &names).expect("change");
        assert_eq!(file_spki(&c).as_deref(), Some(next.as_str()));
        assert!(!dir.join(NEXT_KEY).exists());

        // Stopped right after the rename: the certificate is still for the old key.
        let after = key_pin(&next_key(&dir).expect("next"));
        std::fs::rename(dir.join(NEXT_KEY), &k).expect("rename");
        self_signed(&dir, &names).expect("start");
        assert_eq!(file_spki(&c), Some(after));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spki_pin_is_the_key_curl_sees() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let dir = std::env::temp_dir().join(format!("palisade-pin-{}", crate::db::new_id()));
        let (c, k) = self_signed(&dir, &["nas".into()]).expect("gen");
        let kp = rcgen::KeyPair::from_pem(&std::fs::read_to_string(&k).expect("key")).expect("kp");
        let b64: String = kp
            .public_key_pem()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD;
        let spki = b.decode(b64).expect("spki");
        let want = format!("sha256//{}", b.encode(Sha256::digest(spki)));
        assert_eq!(spki_pin(&c), Some(want));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cfg(args: &[&str]) -> Config {
        use clap::Parser;
        let mut all = vec!["palisade"];
        all.extend_from_slice(args);
        crate::config::Cli::try_parse_from(all)
            .expect("parse")
            .config
    }

    #[tokio::test]
    async fn startup_errors_name_the_fix() {
        let e = config(&cfg(&[
            "--tls-cert-file",
            "/nonexistent/cert.pem",
            "--tls-key-file",
            "/nonexistent/key.pem",
        ]))
        .await
        .expect_err("missing files")
        .to_string();
        assert!(e.contains("TLS_CERT_FILE and TLS_KEY_FILE"), "{e}");
        // DATA_DIR is a file, so the certificate folder cannot be made.
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let file = std::env::temp_dir().join(format!("palisade-tls-file-{}", crate::db::new_id()));
        std::fs::write(&file, b"").expect("write");
        let e = config(&cfg(&[
            "--tls-self-signed",
            "--data-dir",
            file.to_str().expect("utf8"),
        ]))
        .await
        .expect_err("not a folder")
        .to_string();
        assert!(e.contains("DATA_DIR must be writable"), "{e}");
        let _ = std::fs::remove_file(&file);
    }
}
