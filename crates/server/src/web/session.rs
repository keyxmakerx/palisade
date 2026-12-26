//! Cookie session lookup and role checks for UI routes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::app::AppState;
use crate::auth::Role;
use crate::db::sessions::Session;
use crate::db::users::User;

pub const COOKIE: &str = "palisade_session";

/// The signed-in user for this request, if any.
pub struct Auth(pub Option<(Session, User)>);

impl FromRequestParts<Arc<AppState>> for Auth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        let Some(raw) = cookie(&parts.headers, COOKIE) else {
            return Ok(Auth(None));
        };
        match state
            .db
            .session_user(
                &raw,
                state.live().session_idle_ms(),
                !super::ux::is_refresh(&parts.headers),
            )
            .await
        {
            Ok(found) => {
                let lang = crate::i18n::pick(
                    cookie(&parts.headers, crate::i18n::COOKIE).as_deref(),
                    parts
                        .headers
                        .get(header::ACCEPT_LANGUAGE)
                        .and_then(|v| v.to_str().ok()),
                );
                if let Some((_, u)) = &found
                    && must_enrol(state, u, parts.uri.path()).await
                {
                    return Err(Redirect::to("/account/security?enrol=1").into_response());
                }
                // Page views count toward "since your last visit"; background refreshes do not.
                if let Some((_, u)) = &found
                    && !super::ux::is_refresh(&parts.headers)
                {
                    super::since::touch(state, u).await;
                }
                let new = match &found {
                    Some((_, u)) if parts.method == Method::GET => {
                        new_detections(state, u, parts.uri.path()).await
                    }
                    _ => 0,
                };
                Ok(Auth(found.map(|(mut s, u)| {
                    s.lang = lang;
                    s.new_detections = new;
                    (s, u)
                })))
            }
            Err(e) => {
                tracing::error!(error = %e, "session lookup failed");
                Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
            }
        }
    }
}

/// Detections this user has not seen, for the menu. Opening the Detections
/// page marks them all seen. Only for roles that may open that page.
async fn new_detections(st: &AppState, u: &User, path: &str) -> i64 {
    if !u.role.allows(Role::Operator) || u.must_change_password {
        return 0;
    }
    if path == "/detections" {
        if let Err(e) = st.db.mark_detections_seen(&u.id).await {
            tracing::debug!(error = %e, "detections not marked as seen");
        }
        return 0;
    }
    st.db
        .new_detections(&u.id, super::menu::MAX_NEW + 1)
        .await
        .unwrap_or(0)
}

/// Pages an admin without a second factor can still reach while REQUIRE_ADMIN_2FA is on.
fn enrol_allowed(path: &str) -> bool {
    path == "/account/security"
        || path == "/account/password"
        || path == "/account/language"
        || path.starts_with("/account/sessions/")
        || path == "/logout"
        || path.starts_with("/login")
        || path.starts_with("/account/2fa/")
        || path.starts_with("/account/passkeys")
        || path.starts_with("/account/confirm")
}

/// REQUIRE_ADMIN_2FA: a local admin with no authenticator app or passkey goes to enrolment.
async fn must_enrol(st: &AppState, u: &User, path: &str) -> bool {
    if !st.live().require_admin_2fa
        || u.role != Role::Admin
        || u.is_external()
        || u.must_change_password
        || enrol_allowed(path)
    {
        return false;
    }
    matches!(st.db.mfa_methods(&u.id).await, Ok((false, 0)))
}

impl Auth {
    /// The user if they hold at least `role`. Anonymous users go to the login
    /// page; signed-in users without the role get 403. A user who must change
    /// their password can only reach the password page.
    pub fn require(self, role: Role) -> Result<(Session, User), Response> {
        match self.0 {
            None => Err(Redirect::to("/login").into_response()),
            Some((_, u)) if u.must_change_password => {
                Err(Redirect::to("/account/password").into_response())
            }
            Some((s, u)) if u.role.allows(role) => Ok((s, u)),
            Some(_) => Err(super::error_page(
                StatusCode::FORBIDDEN,
                "You do not have access to this page.",
            )),
        }
    }
}

/// The client as resolved by `resolve_client`: forwarded headers count only
/// when the socket peer is in TRUSTED_PROXIES (audit S1).
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

/// Set when a trusted proxy says the browser used HTTPS.
#[derive(Clone, Copy, Debug)]
pub struct ForwardedHttps;

pub fn client_ip(parts_ext: &axum::http::Extensions) -> IpAddr {
    if let Some(c) = parts_ext.get::<ClientIp>() {
        return c.0;
    }
    peer_ip(parts_ext)
}

/// Who opened the connection: the proxy, when there is one.
pub(super) fn peer_ip(parts_ext: &axum::http::Extensions) -> IpAddr {
    parts_ext
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip())
}

/// Whether a trusted proxy reported HTTPS for this request (headers only; see `resolve_client`).
pub fn forwarded_https(st: &AppState, h: &HeaderMap) -> bool {
    !st.trusted_proxies.is_empty() && h.get("x-palisade-forwarded-https").is_some()
}

fn trusted(list: &[crate::webhook::Cidr], ip: IpAddr) -> bool {
    list.iter().any(|c| c.contains(ip))
}

/// The client address: walk X-Forwarded-For from the right, skipping trusted
/// proxies; the first untrusted hop is the client.
pub fn forwarded_client(list: &[crate::webhook::Cidr], peer: IpAddr, xff: Option<&str>) -> IpAddr {
    if !trusted(list, peer) {
        return peer;
    }
    let Some(xff) = xff else { return peer };
    let mut client = peer;
    for hop in xff.rsplit(',').map(str::trim) {
        let Ok(ip) = hop.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() else {
            // A malformed entry: stop at the last good address.
            break;
        };
        client = ip;
        if !trusted(list, ip) {
            break;
        }
    }
    client
}

/// Resolve the client address and scheme once per request. With HTTPS from a
/// trusted proxy, every cookie set in the response is marked Secure.
pub async fn resolve_client(
    axum::extract::State(st): axum::extract::State<Arc<AppState>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // Never accept this marker from outside.
    req.headers_mut().remove("x-palisade-forwarded-https");
    let peer = peer_ip(req.extensions());
    let mut https = false;
    if trusted(&st.trusted_proxies, peer) {
        let xff = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        let ip = forwarded_client(
            &st.trusted_proxies,
            peer,
            (!xff.is_empty()).then_some(xff.as_str()),
        );
        req.extensions_mut().insert(ClientIp(ip));
        https = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
        if https {
            req.extensions_mut().insert(ForwardedHttps);
            req.headers_mut().insert(
                "x-palisade-forwarded-https",
                axum::http::HeaderValue::from_static("1"),
            );
        }
    } else {
        req.extensions_mut().insert(ClientIp(peer));
    }
    let mut res = next.run(req).await;
    if https {
        let cookies: Vec<_> = res
            .headers_mut()
            .get_all(header::SET_COOKIE)
            .iter()
            .cloned()
            .collect();
        if !cookies.is_empty() {
            res.headers_mut().remove(header::SET_COOKIE);
            for c in cookies {
                let s = c.to_str().unwrap_or_default();
                let v = if s.contains("; Secure") {
                    s.to_owned()
                } else {
                    format!("{s}; Secure")
                };
                if let Ok(hv) = v.parse() {
                    res.headers_mut().append(header::SET_COOKIE, hv);
                }
            }
        }
    }
    res
}

/// With PUBLIC_URL set, refuse requests for any other host name, which shuts
/// out DNS rebinding (sa4). Health, metrics, agent and decoy service routes are exempt, as are
/// loopback names and ALLOWED_HOSTS.
pub async fn check_host(
    axum::extract::State(st): axum::extract::State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(public) = st.cfg.public_url.as_ref().and_then(|u| u.host_str()) else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    if matches!(
        path,
        "/healthz" | "/readyz" | "/metrics" | "/actuator/prometheus"
    ) || path.starts_with("/agent/")
        || path.starts_with("/decoy/v1/")
        || path.starts_with("/install/")
    {
        return next.run(req).await;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()));
    if host
        .as_deref()
        .is_some_and(|h| host_allowed(public, &st.cfg.allowed_hosts, h))
    {
        return next.run(req).await;
    }
    tracing::warn!(event = "http.host_refused", host = %host.as_deref().unwrap_or("").chars().take(100).collect::<String>(), "request for an unknown host name refused");
    (
        StatusCode::MISDIRECTED_REQUEST,
        "Palisade does not answer to this host name. Open it at the address set in PUBLIC_URL, \
         or add the host name you used to ALLOWED_HOSTS and restart.",
    )
        .into_response()
}

/// Host header (with or without port) against PUBLIC_URL's host, the extra names and loopback.
fn host_allowed(public: &str, extra: &[String], host: &str) -> bool {
    let name = if host.starts_with('[') {
        host.split(']')
            .next()
            .map_or(host, |s| s.trim_start_matches('['))
    } else {
        host.rsplit_once(':').map_or(host, |(n, _)| n)
    };
    let name = name.trim_end_matches('.');
    let public = public.trim_start_matches('[').trim_end_matches(']');
    name.eq_ignore_ascii_case(public)
        || matches!(name, "localhost" | "127.0.0.1" | "::1")
        || extra
            .iter()
            .any(|e| !e.trim().is_empty() && name.eq_ignore_ascii_case(e.trim()))
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty() && v.len() <= 128)
}

pub fn set_cookie(value: &str, max_age_secs: i64, secure: bool) -> String {
    format!(
        "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie(secure: bool) -> String {
    set_cookie("", 0, secure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_for_is_only_believed_from_trusted_proxies() {
        let list = vec![crate::webhook::Cidr::parse("10.0.0.0/8").expect("cidr")];
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        // Untrusted peer: headers ignored.
        assert_eq!(
            forwarded_client(&list, ip("203.0.113.9"), Some("1.2.3.4")),
            ip("203.0.113.9")
        );
        // Trusted proxy: the client it reports.
        assert_eq!(
            forwarded_client(&list, ip("10.0.0.2"), Some("198.51.100.7")),
            ip("198.51.100.7")
        );
        // A forged left-most entry does not win over the real hop.
        assert_eq!(
            forwarded_client(
                &list,
                ip("10.0.0.2"),
                Some("6.6.6.6, 198.51.100.7, 10.0.0.3")
            ),
            ip("198.51.100.7")
        );
        assert_eq!(
            forwarded_client(&list, ip("10.0.0.2"), Some("junk")),
            ip("10.0.0.2")
        );
        assert_eq!(
            forwarded_client(&list, ip("10.0.0.2"), None),
            ip("10.0.0.2")
        );
    }

    #[test]
    fn host_names_are_checked() {
        let extra = vec!["clamav.lan".to_owned()];
        assert!(host_allowed(
            "clamav.example.com",
            &extra,
            "clamav.example.com"
        ));
        assert!(host_allowed(
            "clamav.example.com",
            &extra,
            "CLAMAV.example.com:8443"
        ));
        assert!(host_allowed(
            "clamav.example.com",
            &extra,
            "clamav.lan:8080"
        ));
        assert!(host_allowed("clamav.example.com", &extra, "localhost:8080"));
        assert!(host_allowed("clamav.example.com", &extra, "[::1]:8080"));
        assert!(!host_allowed("clamav.example.com", &extra, "evil.example"));
        assert!(!host_allowed(
            "clamav.example.com",
            &extra,
            "clamav.example.com.evil"
        ));
        assert!(!host_allowed("clamav.example.com", &[], ""));
        assert!(host_allowed("[2001:db8::1]", &[], "[2001:db8::1]:443"));
    }

    #[test]
    fn enrolment_pages_stay_reachable() {
        assert!(enrol_allowed("/account/security"));
        assert!(enrol_allowed("/account/2fa/setup"));
        assert!(enrol_allowed("/account/passkeys/options"));
        assert!(enrol_allowed("/account/confirm/sso"));
        assert!(!enrol_allowed("/admin/users"));
        assert!(!enrol_allowed("/dashboard"));
        assert!(!enrol_allowed("/account/securityx"));
    }

    #[test]
    fn parses_cookie_header() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            "a=1; palisade_session=abc; b=2".parse().expect("hv"),
        );
        assert_eq!(cookie(&h, COOKIE).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "zzz"), None);
        assert!(set_cookie("x", 60, false).contains("SameSite=Strict"));
        assert!(set_cookie("x", 60, true).ends_with("; Secure"));
    }
}
