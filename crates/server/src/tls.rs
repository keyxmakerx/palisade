//! Optional HTTPS: operator-supplied PEM files or a self-signed certificate.

use std::path::{Path, PathBuf};

use axum_server::tls_rustls::RustlsConfig;
use sha2::{Digest, Sha256};

use crate::config::Config;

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

/// Create (or reuse) a self-signed certificate for `names`. Regenerated when the names change or it has expired.
fn self_signed(dir: &Path, names: &[String]) -> anyhow::Result<(PathBuf, PathBuf)> {
    let names: Vec<String> = names
        .iter()
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .collect();
    let mut wanted = names.clone();
    wanted.push("localhost".into());
    wanted.sort();
    wanted.dedup();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let stamp = dir.join("names");
    let listed = wanted.join(",");
    let now = crate::db::now_ms();
    let old = if cert.exists() && key.exists() {
        read_stamp(&stamp)
    } else {
        None
    };
    if let Some((names, end)) = &old
        && *names == listed
        && *end > now
    {
        let days = (end - now) / 86_400_000;
        if days < WARN_DAYS {
            tracing::warn!(
                event = "tls.expiring",
                days,
                "self-signed certificate ends soon; it is replaced when it ends, and agents will then need the new AGENT_SERVER_FINGERPRINT"
            );
        }
        return Ok((cert, key));
    }
    let old_fp = old.as_ref().and_then(|_| fingerprint(&cert));
    std::fs::create_dir_all(dir)?;
    let mut params = rcgen::CertificateParams::new(wanted.clone())?;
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
    let kp = rcgen::KeyPair::generate()?;
    let c = params.self_signed(&kp)?;
    write_private(&key, kp.serialize_pem().as_bytes())?;
    std::fs::write(&cert, c.pem())?;
    std::fs::write(&stamp, format!("{listed}\n{end_ms}\n"))?;
    tracing::info!(event = "tls.generated", names = %listed, cert = %cert.display(), "self-signed certificate created");
    if let Some(old_fp) = old_fp {
        let _ = std::fs::write(dir.join("replaced"), now.to_string());
        tracing::warn!(
            event = "tls.cert_replaced",
            old_fingerprint = %old_fp,
            new_fingerprint = %fingerprint(&cert).unwrap_or_default(),
            "self-signed certificate replaced (TLS_SELF_SIGNED_NAMES changed or it ended): every agent needs the new AGENT_SERVER_FINGERPRINT"
        );
    }
    Ok((cert, key))
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)
    }
    #[cfg(not(unix))]
    std::fs::write(path, data)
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
        // A stamp from before end dates were stored keeps its certificate.
        let fp2 = fingerprint(&c);
        std::fs::write(dir.join("names"), "100.82.0.5,localhost,nas").expect("old stamp");
        self_signed(&dir, &["nas".into(), "100.82.0.5".into()]).expect("old format");
        assert_eq!(fingerprint(&c), fp2, "old-format stamp reused");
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
