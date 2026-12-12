//! Downloading a signature set: HTTPS only, public addresses only (the same address
//! policy as alerts, without WEBHOOK_ALLOWED_CIDRS), every hop of a redirect checked
//! again, a size cap while reading, and an optional pinned SHA-256.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use reqwest::Url;

use super::format::sha256_hex;

/// Redirects followed, each checked like the first URL.
const MAX_REDIRECTS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// One download, start to end.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(300);

/// A URL a set may come from: `https://`, a host, no user name or password.
/// Errors never quote the URL.
pub fn check_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|_| "Not a valid URL.".to_owned())?;
    if url.scheme() != "https" {
        return Err("Only https:// URLs are accepted.".into());
    }
    if url.host().is_none() {
        return Err("The URL has no host.".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("The URL must not hold a user name or password.".into());
    }
    if raw.len() > 2048 {
        return Err("The URL is too long.".into());
    }
    Ok(url)
}

/// Resolve `url`'s host and refuse it unless every address is public.
async fn addrs(url: &Url) -> Result<Vec<SocketAddr>, String> {
    let policy = crate::webhook::Policy::strict();
    let port = url.port_or_known_default().unwrap_or(443);
    let list: Vec<SocketAddr> = match url.host() {
        Some(url::Host::Ipv4(a)) => vec![SocketAddr::new(IpAddr::V4(a), port)],
        Some(url::Host::Ipv6(a)) => vec![SocketAddr::new(IpAddr::V6(a), port)],
        Some(url::Host::Domain(d)) => {
            tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((d, port)))
                .await
                .map_err(|_| "DNS lookup timed out.".to_owned())?
                .map_err(|e| format!("DNS lookup failed: {e}."))?
                .collect()
        }
        None => Vec::new(),
    };
    if list.is_empty() {
        return Err("The host has no addresses.".into());
    }
    if let Some(bad) = list.iter().find(|a| !policy.permits(a.ip())) {
        return Err(format!(
            "The address {} is private or special; sets are only downloaded from public addresses (upload the file instead).",
            bad.ip()
        ));
    }
    Ok(list)
}

/// Add one received chunk, refusing more than `max` bytes as soon as it is passed.
pub fn push_capped(out: &mut Vec<u8>, chunk: &[u8], max: u64) -> Result<(), String> {
    if out.len() as u64 + chunk.len() as u64 > max {
        return Err(format!(
            "The file is larger than {} MiB.",
            max / (1024 * 1024)
        ));
    }
    out.extend_from_slice(chunk);
    Ok(())
}

/// Compare the body with a pinned SHA-256.
pub fn check_pin(body: &[u8], pin: Option<&str>) -> Result<(), String> {
    match pin {
        Some(p) if sha256_hex(body) != p.to_ascii_lowercase() => {
            Err("The file's SHA-256 does not match the pinned value; nothing was changed.".into())
        }
        _ => Ok(()),
    }
}

/// Download `raw`: at most `max` bytes, matching `pin` when set.
pub async fn fetch(raw: &str, pin: Option<&str>, max: u64) -> Result<Vec<u8>, String> {
    let mut url = check_url(raw)?;
    let tls = crate::webhook::client_tls(None).map_err(|e| format!("TLS: {e}"))?;
    let started = tokio::time::Instant::now();
    for _ in 0..=MAX_REDIRECTS {
        let list = addrs(&url).await?;
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT.saturating_sub(started.elapsed()))
            .user_agent(concat!("palisade/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(tls.clone());
        if let Some(d) = url.domain() {
            b = b.resolve_to_addrs(d, &list);
        }
        let client = b.build().map_err(|e| format!("client: {e}"))?;
        let mut r = client
            .get(url.clone())
            .send()
            .await
            .map_err(|e| format!("The download failed: {}.", e.without_url()))?;
        let s = r.status();
        if s.is_redirection() {
            let loc = r
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("HTTP {} without a Location.", s.as_u16()))?;
            let next = url
                .join(loc)
                .map_err(|_| "The redirect is not a valid URL.".to_owned())?;
            url = check_url(next.as_str())
                .map_err(|e| format!("The server redirected elsewhere: {e}"))?;
            continue;
        }
        if !s.is_success() {
            return Err(format!("The server answered HTTP {}.", s.as_u16()));
        }
        if r.content_length().is_some_and(|n| n > max) {
            return Err(format!(
                "The file is larger than {} MiB.",
                max / (1024 * 1024)
            ));
        }
        let mut body = Vec::new();
        while let Some(c) = r
            .chunk()
            .await
            .map_err(|e| format!("The download broke off: {}.", e.without_url()))?
        {
            push_capped(&mut body, &c, max)?;
        }
        check_pin(&body, pin)?;
        return Ok(body);
    }
    Err(format!("More than {MAX_REDIRECTS} redirects."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_urls_without_credentials() {
        assert!(check_url("https://mirror.example.org/sanesecurity/phish.ndb").is_ok());
        for (bad, why) in [
            ("http://mirror.example.org/x.ndb", "https"),
            ("ftp://mirror.example.org/x.ndb", "https"),
            ("file:///etc/passwd", "https"),
            ("https://user:pw@mirror.example.org/x.ndb", "password"),
            ("not a url", "valid"),
        ] {
            let e = check_url(bad).expect_err("refused");
            assert!(e.contains(why), "{bad}: {e}");
            assert!(
                !e.contains("example") && !e.contains("passwd"),
                "errors never quote the URL"
            );
        }
    }

    #[tokio::test]
    async fn private_and_special_addresses_are_refused_before_connecting() {
        for u in [
            "https://127.0.0.1/x.ndb",
            "https://10.1.2.3/x.ndb",
            "https://192.168.1.10:8443/x.ndb",
            "https://169.254.169.254/latest",
            "https://[::1]/x.ndb",
            "https://[fd00::1]/x.ndb",
            "https://localhost/x.ndb",
        ] {
            let e = fetch(u, None, 1 << 20).await.expect_err("refused");
            assert!(e.contains("private or special"), "{u}: {e}");
        }
    }

    #[test]
    fn reading_stops_at_the_cap() {
        let mut out = Vec::new();
        for _ in 0..4 {
            push_capped(&mut out, &[b'a'; 1024], 4096).expect("fits");
        }
        assert_eq!(out.len(), 4096);
        assert!(
            push_capped(&mut out, b"a", 4096)
                .expect_err("refused")
                .contains("larger than")
        );
        assert_eq!(out.len(), 4096, "nothing past the cap is kept");
    }

    #[test]
    fn a_pinned_hash_must_match() {
        let h = sha256_hex(b"Local.A:0:*:4142\n");
        assert!(check_pin(b"Local.A:0:*:4142\n", Some(&h)).is_ok());
        assert!(check_pin(b"Local.A:0:*:4142\n", Some(&h.to_ascii_uppercase())).is_ok());
        assert!(
            check_pin(b"Local.B:0:*:4142\n", Some(&h))
                .expect_err("refused")
                .contains("does not match")
        );
        assert!(check_pin(b"anything", None).is_ok());
    }
}
