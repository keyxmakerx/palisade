//! Setup > Reverse proxy: what this request looked like when it arrived, next to what the
//! browser says it asked for, and the exact lines that fix a difference. It only reads the
//! request that opens the page.

use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::get;

use super::session::{Auth, client_ip, forwarded_https, peer_ip};
use super::setup::Health;
use super::{Nav, passkeys, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::webhook::Cidr;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/admin/setup/proxy", get(page))
}

/// The request as it arrived.
#[derive(Debug, Clone)]
pub struct Seen {
    /// Who opened the connection to Palisade.
    pub peer: IpAddr,
    /// Who Palisade takes the visitor for.
    pub client: IpAddr,
    /// X-Forwarded-For as sent, cleaned for display.
    pub xff: Option<String>,
    /// X-Forwarded-Proto as sent, cleaned for display.
    pub xfp: Option<String>,
    pub host: String,
    /// `scheme://host[:port]` the browser shows, from its Referer. None when the page was
    /// opened by typing its address.
    pub origin: Option<String>,
    /// TLS here, or a trusted proxy said HTTPS.
    pub https: bool,
    /// Palisade serves TLS itself.
    pub tls: bool,
    /// Where passkeys would be bound: (origin, name).
    pub passkeys: Option<(String, String)>,
    pub public_url: Option<String>,
    /// Default gateways of this container (Docker's bridge address); empty outside one.
    pub gateways: Vec<IpAddr>,
}

/// One line of the result.
#[derive(Debug, Clone)]
pub struct Finding {
    pub title: &'static str,
    pub health: Health,
    pub text: String,
    /// What to put into Palisade's environment.
    pub env: Vec<String>,
    /// What the proxy has to send, as nginx lines.
    pub proxy: Vec<&'static str>,
}

fn finding(title: &'static str, health: Health, text: impl Into<String>) -> Finding {
    Finding {
        title,
        health,
        text: text.into(),
        env: Vec::new(),
        proxy: Vec::new(),
    }
}

impl Finding {
    fn env(mut self, line: String) -> Self {
        self.env.push(line);
        self
    }

    fn proxy(mut self, line: &'static str) -> Self {
        self.proxy.push(line);
        self
    }
}

const FOR: &str = "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;";
const PROTO: &str = "proxy_set_header X-Forwarded-Proto $scheme;";
const HOST: &str = "proxy_set_header Host $host;";
/// `$host` has no port, so it is not enough when the address has one.
const HOST_PORT: &str = "proxy_set_header Host $http_host;";

/// `TRUSTED_PROXIES` with this one address added.
fn trust(peer: IpAddr, now: &[Cidr]) -> String {
    let bits = if peer.is_ipv4() { 32 } else { 128 };
    let mut v: Vec<String> = now.iter().map(ToString::to_string).collect();
    v.push(format!("{peer}/{bits}"));
    format!(
        "TRUSTED_PROXIES: {}  # your reverse proxy; its X-Forwarded headers are believed",
        v.join(",")
    )
}

/// A page that is safe enough for passkeys: HTTPS, or this very machine.
fn secure(origin: &str) -> bool {
    let Ok(u) = url::Url::parse(origin) else {
        return false;
    };
    u.scheme() == "https" || matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// `Host` as the browser would send it for `origin`.
fn host_of(origin: &str) -> &str {
    origin.split_once("://").map_or(origin, |(_, h)| h)
}

/// What trusting Docker's gateway lets in, and the way out. Empty for any other proxy.
fn gateway_risk(s: &Seen) -> String {
    if !s.gateways.contains(&s.peer) {
        return String::new();
    }
    format!(
        " {} is Docker's own gateway, so your proxy probably runs on this machine, outside Docker. Docker can hide people who open Palisade's published port directly behind that same address, and once it is trusted they can claim any address. So publish the port on this machine only (\"127.0.0.1:8080:8080\" under ports:), or run the proxy in Docker on a network it shares with Palisade and trust its address there instead.",
        s.peer
    )
}

fn visitor(s: &Seen, proxies: &[Cidr]) -> Finding {
    let mut f = visitor_address(s, proxies);
    let trusted = proxies.iter().any(|c| c.contains(s.peer));
    if trusted || f.env.iter().any(|l| l.starts_with("TRUSTED_PROXIES")) {
        f.text.push_str(&gateway_risk(s));
    }
    f
}

fn visitor_address(s: &Seen, proxies: &[Cidr]) -> Finding {
    let t = "Visitor address";
    let trusted = |ip: IpAddr| proxies.iter().any(|c| c.contains(ip));
    let proxied_https = !s.tls
        && s.origin
            .as_deref()
            .is_some_and(|o| o.starts_with("https://"));
    match (&s.xff, trusted(s.peer)) {
        (Some(x), false) => finding(
            t,
            Health::Broken,
            format!(
                "A proxy at {} passes on a visitor address ({x}), but Palisade does not trust it. So every visitor looks like {}, and one person's failed sign-ins can lock everyone out.",
                s.peer, s.peer
            ),
        )
        .env(trust(s.peer, proxies)),
        (Some(_), true) if trusted(s.client) => finding(
            t,
            Health::Attention,
            format!(
                "The proxy is trusted, but so is {}, the last address in the chain. If that is your own device, TRUSTED_PROXIES covers too much and visitors there can claim any address. List only the proxy: {}.",
                s.client, s.peer
            ),
        )
        .env(trust(s.peer, &[])),
        (Some(_), true) => finding(
            t,
            Health::Ok,
            format!(
                "You arrive as {}, passed on by your proxy at {}. If {} is not your device or your router, another proxy in between hides it.",
                s.client, s.peer, s.client
            ),
        ),
        (None, true) => finding(
            t,
            Health::Broken,
            format!(
                "Your proxy at {} is trusted but sends no X-Forwarded-For, so every visitor looks like {}.",
                s.peer, s.peer
            ),
        )
        .proxy(FOR),
        (None, false) if proxied_https => finding(
            t,
            Health::Broken,
            format!(
                "A proxy at {} does the HTTPS but passes no visitor address, so every visitor looks like {}. It has to send the header, and Palisade has to trust it.",
                s.peer, s.peer
            ),
        )
        .env(trust(s.peer, proxies))
        .proxy(FOR),
        (None, false) if !proxies.is_empty() => finding(
            t,
            Health::Note,
            format!(
                "You came straight from {}, past the proxy in TRUSTED_PROXIES. Open this page through the proxy's address to check it, and keep Palisade's own port reachable only from the proxy.",
                s.peer
            ),
        ),
        (None, false) if s.gateways.contains(&s.peer) => finding(
            t,
            Health::Note,
            format!(
                "You arrive as {}, Docker's own gateway. That is normal from the machine Palisade runs on. If you are on another device, Docker hides visitor addresses here (Docker Desktop, rootless Docker and some IPv6 setups do); a reverse proxy in front that sends X-Forwarded-For fixes that.",
                s.peer
            ),
        ),
        (None, false) => finding(
            t,
            Health::Ok,
            format!("You arrive as {}, with no proxy in between.", s.peer),
        ),
    }
}

fn https(s: &Seen, proxies: &[Cidr]) -> Finding {
    let t = "HTTPS";
    let Some(origin) = &s.origin else {
        return finding(t, Health::Pending, "Press Check again to compare.");
    };
    if origin.starts_with("https://") {
        if s.https {
            let who = if s.tls {
                "Palisade itself"
            } else {
                "your proxy"
            };
            return finding(
                t,
                Health::Ok,
                format!("Your browser uses HTTPS, served by {who}, and Palisade knows it."),
            );
        }
        let f = finding(
            t,
            Health::Broken,
            "Your browser uses HTTPS, but Palisade thinks it is plain HTTP. Sign-in cookies are not marked Secure, and passkeys fail.",
        );
        let trusted = proxies.iter().any(|c| c.contains(s.peer));
        let f = if trusted {
            f
        } else {
            f.env(trust(s.peer, proxies))
        };
        // A header that says https is only waiting to be trusted.
        return if s.xfp.as_deref().is_some_and(|p| {
            p.split(',')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        }) {
            f
        } else {
            f.proxy(PROTO)
        };
    }
    if s.https && !s.tls {
        return finding(
            t,
            Health::Broken,
            "Your browser uses plain HTTP, but your proxy tells Palisade it is HTTPS. The browser then drops the sign-in cookies.",
        )
        .proxy(PROTO);
    }
    if secure(origin) {
        return finding(
            t,
            Health::Ok,
            "Plain HTTP on this very machine, which browsers treat as safe. Other devices need HTTPS.",
        );
    }
    let plain = "Your browser uses plain HTTP: passwords cross the network unencrypted, and passkeys and agents do not work.";
    if s.tls {
        let text = format!("{plain} Let your proxy do HTTPS too; Palisade does already.");
        return finding(t, Health::Attention, text);
    }
    finding(
        t,
        Health::Attention,
        format!("{plain} Let your proxy do HTTPS, or let Palisade do it itself."),
    )
    .env("TLS_SELF_SIGNED: \"true\"  # HTTPS with a certificate kept in the data folder".into())
}

fn host(s: &Seen) -> Finding {
    let t = "Host name";
    let Some(origin) = &s.origin else {
        return finding(t, Health::Pending, "Press Check again to compare.");
    };
    let want = host_of(origin);
    let has_port = url::Url::parse(origin).is_ok_and(|u| u.port().is_some());
    if want.eq_ignore_ascii_case(&s.host) {
        return finding(
            t,
            Health::Ok,
            format!("Your browser and Palisade agree on {want}."),
        );
    }
    finding(
        t,
        Health::Broken,
        format!(
            "Your browser asks for {want}, but the proxy tells Palisade {}. Forms can then be refused as coming from another site.",
            s.host
        ),
    )
    .proxy(if has_port { HOST_PORT } else { HOST })
}

fn passkey(s: &Seen) -> Finding {
    let t = "Passkeys";
    let Some(origin) = &s.origin else {
        return finding(t, Health::Pending, "Press Check again to compare.");
    };
    let name = url::Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    if !secure(origin) {
        return finding(
            t,
            Health::Attention,
            "Passkeys need HTTPS, and this page came over plain HTTP. Fix HTTPS first.",
        );
    }
    if name.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return finding(
            t,
            Health::Attention,
            format!(
                "Browsers allow passkeys only for a name, not for an address such as {name}. Give this server a name in your DNS or router and open it by that."
            ),
        );
    }
    let Some((bound, to)) = &s.passkeys else {
        return finding(
            t,
            Health::Broken,
            "Palisade can't tell which name passkeys belong to. Fix the host name first.",
        );
    };
    if bound.eq_ignore_ascii_case(origin) {
        let fixed = if s.public_url.is_some() {
            ""
        } else {
            " Set PUBLIC_URL so that this never changes; a passkey works only at the name it was made for."
        };
        let f = finding(
            t,
            Health::Ok,
            format!("Passkeys work here and belong to {to}.{fixed}"),
        );
        return if s.public_url.is_some() {
            f
        } else {
            f.env(public_url(origin))
        };
    }
    match &s.public_url {
        Some(u) => finding(
            t,
            Health::Attention,
            format!(
                "You opened {origin}, but PUBLIC_URL is {u}, and passkeys work only there. Open Palisade by that address, or change it. Passkeys made for another name stop working then."
            ),
        )
        .env(public_url(origin)),
        None => finding(
            t,
            Health::Broken,
            format!(
                "Your browser is at {origin}, but Palisade would check passkeys against {bound}. Fix the lines above first."
            ),
        ),
    }
}

fn public_url(origin: &str) -> String {
    format!("PUBLIC_URL: {origin}  # the address you open; passkeys are tied to its name")
}

/// Compare what arrived with what the browser asked for.
pub fn check(s: &Seen, proxies: &[Cidr]) -> Vec<Finding> {
    vec![visitor(s, proxies), https(s, proxies), host(s), passkey(s)]
}

/// A header's value, short and plain enough to show.
fn shown(h: &HeaderMap, name: &str) -> Option<String> {
    let v: Vec<&str> = h
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    (!v.is_empty()).then(|| v.join(", ").chars().take(200).collect())
}

/// The origin in a Referer; browsers send it for links inside one site (Referrer-Policy same-origin).
fn origin(h: &HeaderMap) -> Option<String> {
    let u = url::Url::parse(h.get(header::REFERER)?.to_str().ok()?).ok()?;
    let host = u.host_str()?;
    if !matches!(u.scheme(), "http" | "https")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    {
        return None;
    }
    Some(u.origin().ascii_serialization())
}

#[derive(Template)]
#[template(path = "setup_proxy.html")]
struct ProxyPage {
    nav: Nav,
    seen: Seen,
    list: Vec<Finding>,
    /// Every line to add to Palisade's environment, each once.
    env: Vec<String>,
    proxy: Vec<&'static str>,
    trusted: String,
}

impl ProxyPage {
    /// Whether a line asks to trust an address.
    fn trusts(&self) -> bool {
        self.env.iter().any(|l| l.starts_with("TRUSTED_PROXIES"))
    }
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, req: Request) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let h = req.headers();
    let seen = Seen {
        peer: peer_ip(req.extensions()).to_canonical(),
        client: client_ip(req.extensions()).to_canonical(),
        xff: shown(h, "x-forwarded-for"),
        xfp: shown(h, "x-forwarded-proto"),
        host: h
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()))
            .unwrap_or_default()
            .chars()
            .take(255)
            .collect(),
        origin: origin(h),
        https: st.cfg.tls_enabled() || forwarded_https(&st, h),
        tls: st.cfg.tls_enabled(),
        passkeys: passkeys::relying_party(&st, h),
        public_url: st
            .cfg
            .public_url
            .as_ref()
            .map(|u| u.as_str().trim_end_matches('/').to_owned()),
        gateways: if crate::updates::in_container() {
            crate::response::own_gateways()
        } else {
            Vec::new()
        },
    };
    let list = check(&seen, &st.trusted_proxies);
    let (mut env, mut proxy): (Vec<String>, Vec<&str>) = (Vec::new(), Vec::new());
    for f in &list {
        for l in &f.env {
            let name = l.split(':').next().unwrap_or_default();
            if !env.iter().any(|e| e.split(':').next() == Some(name)) {
                env.push(l.clone());
            }
        }
        for l in &f.proxy {
            if !proxy.contains(l) {
                proxy.push(l);
            }
        }
    }
    render(
        StatusCode::OK,
        &ProxyPage {
            nav: Nav::new("setup", &s, &u),
            seen,
            list,
            env,
            proxy,
            trusted: st
                .trusted_proxies
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn cidrs(v: &[&str]) -> Vec<Cidr> {
        v.iter().map(|c| Cidr::parse(c).expect("cidr")).collect()
    }

    /// A visitor through a proxy that is set up right.
    fn good() -> Seen {
        Seen {
            peer: ip("172.18.0.5"),
            client: ip("198.51.100.7"),
            xff: Some("198.51.100.7".into()),
            xfp: Some("https".into()),
            host: "av.example.com".into(),
            origin: Some("https://av.example.com".into()),
            https: true,
            tls: false,
            passkeys: Some(("https://av.example.com".into(), "av.example.com".into())),
            public_url: Some("https://av.example.com".into()),
            gateways: vec![ip("172.18.0.1")],
        }
    }

    fn healths(s: &Seen, p: &[&str]) -> Vec<Health> {
        check(s, &cidrs(p)).iter().map(|f| f.health).collect()
    }

    use Health::{Attention, Broken, Note, Ok, Pending};

    #[test]
    fn a_right_proxy_needs_nothing() {
        let r = check(&good(), &cidrs(&["172.18.0.5/32"]));
        assert!(
            r.iter()
                .all(|f| f.health == Ok && f.env.is_empty() && f.proxy.is_empty()),
            "{r:?}"
        );
        let typed = Seen {
            origin: None,
            ..good()
        };
        assert_eq!(
            healths(&typed, &["172.18.0.5/32"]),
            [Ok, Pending, Pending, Pending]
        );
    }

    #[test]
    fn an_untrusted_proxy_gets_the_line_to_add() {
        let s = Seen {
            client: ip("172.18.0.5"),
            https: false,
            passkeys: Some(("http://av.example.com".into(), "av.example.com".into())),
            public_url: None,
            ..good()
        };
        let r = check(&s, &cidrs(&["10.0.0.0/8"]));
        assert_eq!(healths(&s, &["10.0.0.0/8"]), [Broken, Broken, Ok, Broken]);
        assert!(r[0].env[0].starts_with("TRUSTED_PROXIES: 10.0.0.0/8,172.18.0.5/32  #"));
        assert!(r[1].proxy.is_empty(), "the header is there already");
    }

    #[test]
    fn trusting_dockers_gateway_comes_with_a_warning() {
        let warns = |s: &Seen, p: &[&str]| {
            let f = visitor(s, &cidrs(p));
            assert_eq!(
                f.text.contains("claim any address"),
                f.text.contains("\"127.0.0.1:8080:8080\"")
                    && f.text.contains("run the proxy in Docker"),
                "never without the way out: {}",
                f.text
            );
            f.text.contains("claim any address")
        };
        let gw = Seen {
            peer: ip("172.18.0.1"),
            client: ip("172.18.0.1"),
            https: false,
            ..good()
        };
        // An untrusted proxy on the host, with the header and without.
        assert!(warns(&gw, &[]));
        assert!(visitor(&gw, &[]).env[0].contains("172.18.0.1/32"));
        let silent = Seen {
            xff: None,
            xfp: None,
            ..gw.clone()
        };
        assert!(warns(&silent, &[]));
        // Trusted already: the port may still be open to everyone.
        assert!(warns(&silent, &["172.18.0.1/32"]));
        let through = Seen {
            client: ip("198.51.100.7"),
            https: true,
            ..gw
        };
        assert!(warns(&through, &["172.18.0.1/32"]));
        assert_eq!(healths(&through, &["172.18.0.1/32"])[0], Ok);
        // A proxy with an address of its own, and the gateway with no proxy at all.
        assert!(!warns(&good(), &["172.18.0.5/32"]) && !warns(&good(), &[]));
        let direct = Seen {
            origin: Some("http://192.168.1.10:8080".into()),
            ..silent
        };
        assert!(!warns(&direct, &[]));
    }

    #[test]
    fn missing_headers_are_named() {
        let s = Seen {
            client: ip("172.18.0.5"),
            xff: None,
            xfp: None,
            host: "palisade:8080".into(),
            https: false,
            passkeys: Some(("http://palisade:8080".into(), "palisade".into())),
            public_url: None,
            ..good()
        };
        let r = check(&s, &cidrs(&["172.18.0.5/32"]));
        assert_eq!(r[0].proxy, [FOR]);
        assert_eq!(r[1].proxy, [PROTO]);
        assert_eq!(r[2].proxy, [HOST]);
        let port = Seen {
            host: "av.example.com".into(),
            origin: Some("https://av.example.com:8443".into()),
            ..s.clone()
        };
        assert_eq!(host(&port).proxy, [HOST_PORT], "$host drops the port");
        assert!(r[..2].iter().all(|f| f.env.is_empty()), "trusted already");
        // The same proxy, neither trusted nor sending anything.
        let r = check(&s, &[]);
        assert!(r[0].env[0].contains("172.18.0.5/32") && r[0].proxy == [FOR]);
    }

    #[test]
    fn too_wide_a_trust_shows() {
        let s = Seen {
            client: ip("192.168.1.20"),
            xff: Some("192.168.1.20".into()),
            ..good()
        };
        let r = check(&s, &cidrs(&["172.16.0.0/12", "192.168.0.0/16"]));
        assert_eq!(r[0].health, Attention);
        assert!(r[0].env[0].starts_with("TRUSTED_PROXIES: 172.18.0.5/32  #"));
    }

    #[test]
    fn without_a_proxy() {
        let s = Seen {
            peer: ip("192.168.1.20"),
            client: ip("192.168.1.20"),
            xff: None,
            xfp: None,
            host: "192.168.1.10:8080".into(),
            origin: Some("http://192.168.1.10:8080".into()),
            https: false,
            passkeys: Some(("http://192.168.1.10:8080".into(), "192.168.1.10".into())),
            public_url: None,
            ..good()
        };
        assert_eq!(healths(&s, &[]), [Ok, Attention, Ok, Attention]);
        assert_eq!(healths(&s, &["172.18.0.5/32"])[0], Note, "past the proxy");
        let gw = Seen {
            peer: ip("172.18.0.1"),
            ..s.clone()
        };
        assert_eq!(healths(&gw, &[])[0], Note, "Docker's gateway");
        // Palisade's own HTTPS, by address and by name.
        let own = Seen {
            origin: Some("https://192.168.1.10:8080".into()),
            https: true,
            tls: true,
            passkeys: Some(("https://192.168.1.10:8080".into(), "192.168.1.10".into())),
            ..s.clone()
        };
        assert_eq!(healths(&own, &[]), [Ok, Ok, Ok, Attention]);
        let local = Seen {
            host: "localhost:8080".into(),
            origin: Some("http://localhost:8080".into()),
            passkeys: Some(("http://localhost:8080".into(), "localhost".into())),
            ..s
        };
        assert_eq!(healths(&local, &[]), [Ok, Ok, Ok, Ok]);
    }

    #[test]
    fn another_name_than_public_url() {
        let s = Seen {
            host: "nas.lan".into(),
            origin: Some("https://nas.lan".into()),
            ..good()
        };
        let r = check(&s, &cidrs(&["172.18.0.5/32"]));
        assert_eq!(r[3].health, Attention);
        assert!(r[3].env[0].starts_with("PUBLIC_URL: https://nas.lan  #"));
    }

    #[test]
    fn the_origin_comes_from_a_plain_referer_only() {
        let h = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::REFERER, v.parse().expect("value"));
            origin(&h)
        };
        assert_eq!(
            h("https://av.example.com:8443/admin/setup").as_deref(),
            Some("https://av.example.com:8443")
        );
        assert_eq!(h("ftp://x/"), None);
        assert_eq!(h("nonsense"), None);
        assert_eq!(origin(&HeaderMap::new()), None);
    }
}
