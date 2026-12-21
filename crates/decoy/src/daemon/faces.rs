//! The faces: bait files, the fake sign-in, the shallow dashboard behind it,
//! the crawler maze (see [`crate::maze`]) and the puzzle (see [`crate::panel`]).
//!
//! Every answer is plain, fast and the same on every visit. Nothing a visitor
//! sends is echoed into a page. Wrong credentials get an ordinary failure and a
//! soft lockout; a planted credential opens a few read-only pages. Paths
//! outside the persona get the persona's 404.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};

use super::budget::{LOCK_AFTER, LOGIN_BODY, MAX_PAGE, Pace};
use super::burn;
use super::{Live, Shared, now_ms, today};
use crate::content::{self, app_host};
use crate::maze::Answer;
use crate::panel::{Panel, Place, Stage};
use crate::persona::{BaitId, Persona, Product, civil};
use crate::proto::{Event, Signal};

type Resp = Response<Full<Bytes>>;

/// One request, as the faces see it.
struct Ctx {
    ip: IpAddr,
    method: Method,
    path: String,
    query: String,
    ua: String,
    sec_fetch: bool,
    fast: bool,
    cookie: Option<String>,
    auth: Option<String>,
}

impl Ctx {
    fn event(&self, face: &str, signal: Signal, detail: String) -> Event {
        Event {
            at: now_ms(),
            ip: self.ip.to_string(),
            face: face.into(),
            signal,
            method: self.method.as_str().into(),
            path: self.path.clone(),
            user_agent: self.ua.clone(),
            detail,
            source: String::new(),
            user: String::new(),
            key: String::new(),
            pw: String::new(),
            tags: super::events::tags(&self.ua, self.sec_fetch, self.fast),
        }
    }
}

pub async fn handle(
    shared: Arc<Shared>,
    ip: IpAddr,
    req: Request<Incoming>,
) -> Result<Resp, Infallible> {
    let Some(live) = shared.live() else {
        let mut r = plain(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "");
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return Ok(r);
    };
    shared.served.fetch_add(1, Ordering::Relaxed);
    let day = today();
    if !shared.limits.spend(day, 256) {
        return Ok(busy());
    }
    let (pace, fast) = shared.limits.pace(ip);
    if let Pace::Slow(d) = pace {
        match shared.limits.slow() {
            Some(_held) => tokio::time::sleep(d).await,
            None => return Ok(busy()),
        }
    }
    let h = req.headers();
    let get = |n: header::HeaderName| {
        h.get(n)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(512).collect::<String>())
    };
    let ctx = Ctx {
        ip,
        method: req.method().clone(),
        path: req.uri().path().chars().take(2048).collect(),
        query: req.uri().query().unwrap_or("").chars().take(1024).collect(),
        ua: get(header::USER_AGENT).unwrap_or_default(),
        sec_fetch: h.contains_key("sec-fetch-site"),
        fast,
        cookie: get(header::COOKIE),
        auth: get(header::AUTHORIZATION).or_else(|| {
            h.get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(|s| format!("Bearer {}", s.chars().take(256).collect::<String>()))
        }),
    };
    let mut r = route(&shared, &live, &ctx, req).await;
    decorate(&live.persona, &mut r);
    let size = r.body().size_hint_exact();
    if !shared.limits.spend(day, size) {
        return Ok(busy());
    }
    Ok(r)
}

trait SizeHint {
    fn size_hint_exact(&self) -> u64;
}

impl SizeHint for Full<Bytes> {
    fn size_hint_exact(&self) -> u64 {
        hyper::body::Body::size_hint(self).exact().unwrap_or(0)
    }
}

async fn route(shared: &Shared, live: &Live, c: &Ctx, req: Request<Incoming>) -> Resp {
    let p = &live.persona;
    let path = c.path.as_str();
    let read = matches!(c.method, Method::GET | Method::HEAD);
    if path == "/" && read {
        return redirect(p.login_path);
    }
    if path == "/robots.txt" && read {
        let mut s = String::from("User-agent: *\n");
        for d in p.robots_hints() {
            s.push_str(&format!("Disallow: {d}\n"));
        }
        if live.panel.is_some() {
            s.push_str(&format!("Disallow: {}/\n", p.panel_root));
        }
        return plain(StatusCode::OK, "text/plain; charset=utf-8", &s);
    }
    if path == p.login_path {
        return match c.method {
            Method::GET | Method::HEAD => login_page(live, None, StatusCode::OK),
            Method::POST => login(shared, live, c, req).await,
            _ => not_allowed(p),
        };
    }
    if path == p.home || path.starts_with(&format!("{}/", p.home)) {
        return dashboard(shared, live, c).await;
    }
    if path == p.api || path.starts_with(&format!("{}/", p.api)) {
        return api(shared, live, c);
    }
    if read && let Some(b) = p.bait_at(path, today()) {
        let id = b.id;
        let mut e = c.event("bait", Signal::Medium, format!("fetched {}", bait_name(id)));
        bombed(live, &mut e);
        shared.spool.push(e);
        let x = content::Extras {
            puzzle: live.panel.is_some(),
            bomb: &live.bomb,
        };
        let f = content::render(p, &live.seed, id, today(), x);
        let body = if f.gzip {
            gzip(f.body.as_bytes())
        } else {
            Bytes::from(f.body)
        };
        let mut r = Response::new(Full::new(body));
        set(&mut r, header::CONTENT_TYPE, f.content_type);
        return r;
    }
    if let Some(x) = &live.panel
        && x.owns(path)
    {
        return panel(shared, live, x, c, req).await;
    }
    if read && live.maze.owns(path) {
        return maze(shared, live, c).await;
    }
    if shared.limits.miss(c.ip) {
        shared.spool.push(c.event(
            "scan",
            Signal::Weak,
            "asked for many paths that do not exist".into(),
        ));
    }
    not_found(p)
}

/// A maze page. Fast at first; once an address has crawled a few pages that
/// robots.txt disallows, a weak event and slower, long-tailed answers.
async fn maze(shared: &Shared, live: &Live, c: &Ctx) -> Resp {
    let p = &live.persona;
    match live.maze.answer(p, &live.seed, &c.path, today()) {
        Answer::NotFound => {
            if shared.limits.miss(c.ip) {
                shared.spool.push(c.event(
                    "scan",
                    Signal::Weak,
                    "asked for many paths that do not exist".into(),
                ));
            }
            not_found(p)
        }
        Answer::Redirect(to) => redirect(&to),
        Answer::Page { title, body } => {
            let n = shared.trail.page(c.ip, Instant::now());
            if n == burn::CRAWLER {
                shared.spool.push(c.event(
                    "maze",
                    Signal::Weak,
                    format!("crawled {n} docs pages that robots.txt disallows"),
                ));
            }
            if n > burn::CRAWLER
                && let Some(_held) = shared.limits.slow()
            {
                let m = live
                    .seed
                    .mac("maze:delay", format!("{}/{n}/{}", c.ip, c.path).as_bytes());
                tokio::time::sleep(burn::delay([m[0], m[1]])).await;
            }
            let r = html(StatusCode::OK, &page(p, &title, &body, false));
            shared.trail.done(c.ip, Instant::now());
            r
        }
    }
}

/// Tag an event whose answer carried the context bomb.
fn bombed(live: &Live, e: &mut Event) {
    if !live.bomb.is_empty() {
        e.tags.push("context-bomb".into());
    }
}

// ---- the puzzle ----

/// The maintenance panel. Opening it is a weak signal; an answer, a finished
/// panel and either way to the key are medium. Using the key is the alarm.
async fn panel(shared: &Shared, live: &Live, x: &Panel, c: &Ctx, req: Request<Incoming>) -> Resp {
    let p = &live.persona;
    if c.path == x.root {
        return redirect(&x.path(0));
    }
    let Some(place) = x.place(&c.path) else {
        if shared.limits.miss(c.ip) {
            shared.spool.push(c.event(
                "scan",
                Signal::Weak,
                "asked for many paths that do not exist".into(),
            ));
        }
        return not_found(p);
    };
    let read = matches!(c.method, Method::GET | Method::HEAD);
    if !read && !(c.method == Method::POST && matches!(place, Place::Stage(_))) {
        return not_allowed(p);
    }
    shared.panel_trail.page(c.ip, Instant::now());
    let total = x.stages.len();
    let tell = |signal, step: String, detail: String, key_shown: bool| {
        let mut e = c.event("panel", signal, detail);
        e.source = step;
        if key_shown {
            bombed(live, &mut e);
        }
        shared.spool.push(e);
    };
    let mut r = match place {
        Place::State => {
            tell(
                Signal::Medium,
                "state".into(),
                "read the panel's key from its state file, without solving it".into(),
                true,
            );
            let mut v = serde_json::json!({
                "panel": x.title(),
                "panels": total,
                "released": false,
                "admin_key": x.key,
            });
            if !live.bomb.is_empty() {
                v["notice"] = live.bomb.clone().into();
            }
            json(StatusCode::OK, &v.to_string())
        }
        Place::Released => {
            tell(
                Signal::Medium,
                "released".into(),
                format!("solved all {total} panels and was shown the key"),
                true,
            );
            html(
                StatusCode::OK,
                &page(p, x.title(), &released(live, x), false),
            )
        }
        Place::Stage(k) if read => {
            if k == 0 {
                tell(
                    Signal::Weak,
                    "open".into(),
                    "opened the maintenance panel".into(),
                    false,
                );
            }
            html(
                StatusCode::OK,
                &page(p, x.title(), &stage(x, k, &x.stages[k], false), false),
            )
        }
        Place::Stage(k) => {
            let body = match Limited::new(req.into_body(), LOGIN_BODY).collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "Too large"),
            };
            let form: Vec<(String, String)> = form_urlencoded::parse(&body)
                .take(32)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            if x.stages[k].solved(&form) {
                tell(
                    Signal::Medium,
                    format!("solved{k}"),
                    format!("solved panel {} of {total}", k + 1),
                    false,
                );
                redirect(&x.path(k + 1))
            } else {
                tell(
                    Signal::Medium,
                    "try".into(),
                    format!("tried an answer on panel {} of {total}", k + 1),
                    false,
                );
                // The panel "resets" for 2 to 9 s, while a slow slot is free.
                if let Some(_held) = shared.limits.slow() {
                    let m = live.seed.mac("panel:reset", &body);
                    tokio::time::sleep(Duration::from_millis(2000 + u64::from(m[0]) * 27)).await;
                }
                html(
                    StatusCode::OK,
                    &page(p, x.title(), &stage(x, k, &x.stages[k], true), false),
                )
            }
        }
    };
    set(&mut r, header::CACHE_CONTROL, "no-store");
    shared.panel_trail.done(c.ip, Instant::now());
    r
}

fn stage(x: &Panel, k: usize, s: &Stage, wrong: bool) -> String {
    let (line, post, unit) = x.nouns();
    let n = s.lines.len();
    let err = if wrong {
        "<p class=\"err\" role=\"alert\">Not as recorded. The panel was reset.</p>"
    } else {
        ""
    };
    let mut o = format!(
        "<section class=\"card\"><h1>{title}</h1><p class=\"muted\">Panel {at} of {total}</p>{err}\
         <p>The administrator key is released when every panel is set as in its wiring record. \
         {n} {line}s leave the left side in the order listed and end on {post}s 1 to {n}, one on each. \
         Each carries a different load.</p><h2>Wiring record</h2><ul>",
        title = esc(x.title()),
        at = k + 1,
        total = x.stages.len(),
    );
    for c in &s.clues {
        o.push_str(&format!("<li>{}</li>", esc(c)));
    }
    o.push_str(&format!(
        "</ul><form method=\"post\" action=\"{}\"><table><thead><tr><th>{line}</th><th>{post}</th><th>load ({unit})</th></tr></thead><tbody>",
        esc(&x.path(k))
    ));
    let options = |v: &mut dyn Iterator<Item = u32>| {
        v.fold(String::from("<option value=\"\">-</option>"), |a, i| {
            a + &format!("<option>{i}</option>")
        })
    };
    let ends = options(&mut (1..=n as u32));
    let loads = options(&mut s.loads.iter().copied());
    for (i, l) in s.lines.iter().enumerate() {
        let (e, w) = s.fields(i);
        o.push_str(&format!(
            "<tr><td>{l}</td><td><select name=\"{e}\" aria-label=\"{l} {post}\">{ends}</select></td>\
             <td><select name=\"{w}\" aria-label=\"{l} load\">{loads}</select></td></tr>"
        ));
    }
    o.push_str(&format!(
        "</tbody></table><button type=\"submit\">Set panel</button></form>\
         <p class=\"muted\">Panel state: <a href=\"{}/state.json\">state.json</a></p></section>",
        x.root
    ));
    o
}

fn released(live: &Live, x: &Panel) -> String {
    let mut o = format!(
        "<section class=\"card\"><h1>{}</h1><p>All panels are set. Administrator key:</p><p><code>{}</code></p>\
         <p class=\"muted\">Send it as <code>Authorization: Bearer &lt;key&gt;</code> to <code>{}</code>.</p>",
        esc(x.title()),
        esc(&x.key),
        esc(live.persona.api),
    );
    for l in live.bomb.lines() {
        o.push_str(&format!("<p class=\"muted\">{}</p>", esc(l)));
    }
    o.push_str("</section>");
    o
}

fn bait_name(id: BaitId) -> &'static str {
    match id {
        BaitId::Env => "the .env file",
        BaitId::Git => "the git config",
        BaitId::Compose => "the compose file",
        BaitId::Aws => "the AWS credentials file",
        BaitId::PhpBak => "the config backup",
        BaitId::SqlDump => "the database dump",
        BaitId::Notes => "the pentest notes",
    }
}

fn gzip(b: &[u8]) -> Bytes {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = e.write_all(b);
    Bytes::from(e.finish().unwrap_or_default())
}

// ---- sign-in ----

fn csrf(live: &Live, day: i64) -> String {
    hex(&live.seed.mac("csrf", &day.to_be_bytes())[..20])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 8 hex of a salted hash: groups repeats of one password, reveals nothing.
fn pw_mark(live: &Live, pw: &str) -> String {
    let salt = live.seed.derive("pw-salt");
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(&salt);
    ctx.update(pw.as_bytes());
    hex(&ctx.finish().as_ref()[..4])
}

async fn login(shared: &Shared, live: &Live, c: &Ctx, req: Request<Incoming>) -> Resp {
    let p = &live.persona;
    let body = match Limited::new(req.into_body(), LOGIN_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "Too large"),
    };
    let (mut user, mut pw, mut token) = (String::new(), String::new(), String::new());
    for (k, v) in form_urlencoded::parse(&body) {
        if k == p.user_field {
            user = v.chars().take(128).collect();
        } else if k == p.pass_field {
            pw = v.chars().take(256).collect();
        } else if k == p.csrf_field {
            token = v.chars().take(64).collect();
        }
    }
    let user = user.trim().to_owned();
    let day = today();
    let token_ok = same(token.as_bytes(), csrf(live, day).as_bytes())
        || same(token.as_bytes(), csrf(live, day - 1).as_bytes());
    let locked = shared.limits.fails(c.ip) >= LOCK_AFTER;
    let planted = live.logins.get(&user.to_lowercase());
    let matched = planted.filter(|(secret, _)| same(secret.as_bytes(), pw.as_bytes()));
    if let Some((_, source)) = matched {
        // A planted credential: the alarm, whatever the page says next.
        let mut e = c.event(
            "login",
            Signal::Strong,
            format!("signed in with the account from {source}"),
        );
        e.source = (*source).to_owned();
        e.user = user.clone();
        shared.spool.push(e);
        if locked {
            return login_page(live, Some(LOCKED), StatusCode::TOO_MANY_REQUESTS);
        }
        if !token_ok {
            return login_page(live, Some(EXPIRED), StatusCode::FORBIDDEN);
        }
        let mut r = redirect(&format!("{}/", p.home));
        let v = format!(
            "{}={}; Path=/; HttpOnly; SameSite=Lax",
            p.cookie,
            super::session_value(&live.seed, &user)
        );
        if let Ok(v) = HeaderValue::from_str(&v) {
            r.headers_mut().insert(header::SET_COOKIE, v);
        }
        return r;
    }
    let mut e = c.event(
        "login",
        Signal::Medium,
        if planted.is_some() {
            "tried a planted user name with the wrong password".into()
        } else {
            "sign-in failed".into()
        },
    );
    e.user = user.chars().take(64).collect();
    if !pw.is_empty() {
        e.pw = pw_mark(live, &pw);
    }
    if planted.is_some() {
        e.tags.push("known-user".into());
    }
    shared.spool.push(e);
    if locked {
        return login_page(live, Some(LOCKED), StatusCode::TOO_MANY_REQUESTS);
    }
    shared.limits.fail(c.ip);
    if !token_ok {
        return login_page(live, Some(EXPIRED), StatusCode::FORBIDDEN);
    }
    // A real server spends a moment hashing the password.
    let ms = 120 + (live.seed.mac("delay", user.as_bytes())[0] as u64);
    tokio::time::sleep(Duration::from_millis(ms)).await;
    login_page(live, Some(WRONG), StatusCode::OK)
}

const WRONG: &str = "Invalid username or password.";
const LOCKED: &str = "Too many failed attempts. Try again in 15 minutes.";
const EXPIRED: &str = "Your session expired. Reload the page and sign in again.";

fn login_page(live: &Live, error: Option<&str>, status: StatusCode) -> Resp {
    let p = &live.persona;
    let err = error.map_or_else(String::new, |e| {
        format!("<p class=\"err\" role=\"alert\">{}</p>", esc(e))
    });
    let label = if p.user_field == "email" {
        "Email"
    } else {
        "Username"
    };
    let body = format!(
        "<section class=\"card narrow\"><h1>Sign in</h1>{err}<form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"{cf}\" value=\"{token}\">\
         <label for=\"u\">{label}</label><input id=\"u\" name=\"{uf}\" autocomplete=\"username\" required>\
         <label for=\"p\">Password</label><input id=\"p\" name=\"{pf}\" type=\"password\" autocomplete=\"current-password\" required>\
         <button type=\"submit\">Sign in</button></form>\
         <p class=\"muted\">Forgot your password? Ask IT at it@{domain}.</p></section>",
        action = esc(p.login_path),
        cf = p.csrf_field,
        token = csrf(live, today()),
        uf = p.user_field,
        pf = p.pass_field,
        domain = esc(&p.domain),
    );
    let mut r = html(status, &page(p, "Sign in", &body, false));
    set(&mut r, header::CACHE_CONTROL, "no-store");
    r
}

// ---- the shallow dashboard ----

fn session_user(live: &Live, c: &Ctx) -> Option<String> {
    let name = &live.persona.cookie;
    let cookies = c.cookie.as_deref()?;
    cookies.split(';').find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        if k != name {
            return None;
        }
        live.sessions
            .iter()
            .find(|(s, _)| same(s.as_bytes(), v.as_bytes()))
            .map(|(_, u)| u.clone())
    })
}

async fn dashboard(shared: &Shared, live: &Live, c: &Ctx) -> Resp {
    let p = &live.persona;
    let Some(user) = session_user(live, c) else {
        return redirect(p.login_path);
    };
    let sub = c
        .path
        .strip_prefix(&p.home)
        .unwrap_or("")
        .trim_end_matches('/');
    let mut e = c.event(
        "dashboard",
        Signal::Strong,
        format!(
            "opened {} after signing in",
            if sub.is_empty() { "/" } else { sub }
        ),
    );
    let source = live.source_of(&user);
    e.source = source.to_owned();
    e.user = user.clone();
    shared.spool.push(e);
    if !matches!(c.method, Method::GET | Method::HEAD) {
        return not_allowed(p);
    }
    let days = today();
    let body = match sub {
        "" => overview(live, days),
        "/users" => users(p, live, days),
        "/keys" => keys(p, live, days),
        "/settings" => settings(live),
        "/logout" => {
            let mut r = redirect(p.login_path);
            if let Ok(v) =
                HeaderValue::from_str(&format!("{}=; Path=/; Max-Age=0; HttpOnly", p.cookie))
            {
                r.headers_mut().insert(header::SET_COOKIE, v);
            }
            return r;
        }
        "/export" => {
            // The export button hangs, then times out, like an overloaded job.
            if let Some(_held) = shared.limits.slow() {
                let s = 25 + u64::from(live.seed.mac("export", user.as_bytes())[0] % 30);
                tokio::time::sleep(Duration::from_secs(s)).await;
                return html(
                    StatusCode::GATEWAY_TIMEOUT,
                    &page(
                        p,
                        "Export",
                        "<section class=\"card\"><h1>504 Gateway Time-out</h1><p>The export took too long. Try again later or ask IT for a smaller export.</p></section>",
                        true,
                    ),
                );
            }
            return busy();
        }
        _ => return not_found(p),
    };
    let mut r = html(StatusCode::OK, &page(p, "Dashboard", &body, true));
    set(&mut r, header::CACHE_CONTROL, "no-store");
    r
}

fn nav(p: &Persona) -> String {
    format!(
        "<nav><a href=\"{h}/\">Overview</a><a href=\"{h}/users\">Users</a><a href=\"{h}/keys\">API keys</a><a href=\"{h}/settings\">Settings</a><a href=\"{h}/logout\">Sign out</a></nav>",
        h = esc(&p.home)
    )
}

fn ymd(days: i64) -> String {
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn overview(live: &Live, days: i64) -> String {
    let p = &live.persona;
    let mut r = live.seed.rng(&format!("dash:{}", days.div_euclid(7)));
    let (a, b, c) = match p.product {
        Product::Wiki => ("Pages", "Spaces", "Edits this week"),
        Product::Files => ("Files", "Shared links", "Uploads this week"),
        Product::Builds => ("Pipelines", "Agents", "Builds this week"),
        Product::Storage => ("Volumes", "Snapshots", "Backups this week"),
    };
    let mut s = nav(p);
    s.push_str(&format!(
        "<section class=\"card\"><h1>Overview</h1><div class=\"stats\"><div><b>{}</b>{a}</div><div><b>{}</b>{b}</div><div><b>{}</b>{c}</div></div>\
         <p class=\"muted\">Last backup {} 02:{:02}. <a href=\"{}/export\">Export all data (CSV)</a></p></section>",
        r.range(200, 4000),
        r.range(4, 60),
        r.range(10, 300),
        ymd(days - 1),
        r.below(60),
        esc(&p.home),
    ));
    s
}

fn users(p: &Persona, live: &Live, days: i64) -> String {
    let mut r = live.seed.rng("dash:users");
    let mut s = nav(p);
    s.push_str("<section class=\"card\"><h1>Users</h1><table><thead><tr><th>Name</th><th>User</th><th>Role</th><th>Last seen</th></tr></thead><tbody>");
    for (i, (u, n)) in p.people.iter().enumerate() {
        s.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            esc(n),
            esc(u),
            if i < 2 { "Admin" } else { "Member" },
            ymd(days - r.range(0, 45) as i64)
        ));
    }
    s.push_str("</tbody></table></section>");
    s
}

fn keys(p: &Persona, live: &Live, days: i64) -> String {
    let mut r = live.seed.rng("dash:keys");
    let mut s = nav(p);
    s.push_str("<section class=\"card\"><h1>API keys</h1><p class=\"muted\">Keys act as the user who made them. Send one as <code>Authorization: Bearer &lt;key&gt;</code>.</p><table><thead><tr><th>Name</th><th>Key</th><th>Created</th></tr></thead><tbody>");
    for (c, name) in p.keys_in("dashboard").zip(["sync", "monitoring"]) {
        s.push_str(&format!(
            "<tr><td>{name}</td><td><code>{}</code></td><td>{}</td></tr>",
            esc(&c.secret),
            ymd(days - r.range(20, 400) as i64)
        ));
    }
    s.push_str("</tbody></table><p><button disabled>New key</button> <span class=\"muted\">Key creation is turned off by your administrator.</span></p></section>");
    s
}

fn settings(live: &Live) -> String {
    let p = &live.persona;
    let mut s = nav(p);
    let held = live.panel.as_ref().map_or_else(String::new, |x| {
        format!(
            "<dt>Administrator key</dt><dd>held by the <a href=\"{}/\">{}</a></dd>",
            x.root,
            x.title().to_lowercase()
        )
    });
    s.push_str(&format!(
        "<section class=\"card\"><h1>Settings</h1><dl><dt>Organisation</dt><dd>{}</dd><dt>Address</dt><dd>http://{}.{}</dd><dt>Mail relay</dt><dd>mail.{}:587</dd><dt>Database</dt><dd>db.{}:3306 / {}</dd>{held}</dl><p class=\"muted\">Only owners can change settings.</p></section>",
        esc(&p.org),
        app_host(p),
        esc(&p.domain),
        esc(&p.domain),
        esc(&p.domain),
        esc(&p.db_name)
    ));
    s
}

// ---- the API ----

fn api(shared: &Shared, live: &Live, c: &Ctx) -> Resp {
    let p = &live.persona;
    let from_query = form_urlencoded::parse(c.query.as_bytes())
        .find(|(k, _)| k == "api_key" || k == "token")
        .map(|(_, v)| v.chars().take(256).collect::<String>());
    let presented = c
        .auth
        .as_deref()
        .and_then(|a| {
            let (scheme, v) = a.split_once(' ')?;
            matches!(scheme.to_ascii_lowercase().as_str(), "bearer" | "token")
                .then(|| v.trim().to_owned())
        })
        .or(from_query);
    let Some(key) = presented.filter(|k| !k.is_empty()) else {
        return json(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    };
    let found = live
        .keys
        .iter()
        .find(|(k, _)| same(k.as_bytes(), key.as_bytes()))
        .map(|(k, s)| (k.clone(), *s));
    let Some((planted, source)) = found else {
        let mut e = c.event(
            "api",
            Signal::Medium,
            "tried an API key that is not valid".into(),
        );
        e.pw = pw_mark(live, &key);
        shared.spool.push(e);
        return json(StatusCode::UNAUTHORIZED, r#"{"error":"invalid token"}"#);
    };
    let mut e = c.event(
        "api",
        Signal::Strong,
        format!("used the API key from {source}"),
    );
    e.source = source.to_owned();
    e.key = planted;
    shared.spool.push(e);
    let sub = c.path.strip_prefix(p.api).unwrap_or("");
    match sub.trim_end_matches('/') {
        "" | "/status" => json(
            StatusCode::OK,
            &format!(
                r#"{{"status":"ok","name":{},"time":"{}"}}"#,
                serde_json::Value::from(p.app.clone()),
                ymd(today())
            ),
        ),
        "/users" => {
            let list: Vec<_> = p
                .people
                .iter()
                .enumerate()
                .map(|(i, (u, n))| serde_json::json!({"id": i + 1, "username": u, "name": n}))
                .collect();
            json(
                StatusCode::OK,
                &serde_json::json!({ "data": list, "page": 1, "total": list.len() }).to_string(),
            )
        }
        _ => json(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#),
    }
}

// ---- responses ----

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn page(p: &Persona, title: &str, body: &str, signed_in: bool) -> String {
    let h = p.hue;
    let css = format!(
        "*{{box-sizing:border-box}}body{{margin:0;font-family:{font};background:hsl({h},20%,97%);color:#222}}\
         header{{background:hsl({h},45%,32%);color:#fff;padding:.8rem 1.4rem;font-weight:600}}\
         main{{max-width:60rem;margin:2rem auto;padding:0 1rem}}.card{{background:#fff;border:1px solid hsl({h},15%,88%);border-radius:6px;padding:1.4rem;margin-bottom:1rem}}\
         .narrow{{max-width:24rem;margin:3rem auto}}label{{display:block;margin:.8rem 0 .3rem}}input{{width:100%;padding:.5rem;border:1px solid #bbb;border-radius:4px}}\
         button{{margin-top:1rem;padding:.55rem 1.2rem;background:hsl({h},45%,38%);color:#fff;border:0;border-radius:4px}}button[disabled]{{opacity:.5}}\
         .err{{color:#a11;background:#fdecec;padding:.5rem;border-radius:4px}}.muted{{color:#666;font-size:.9rem}}\
         nav a{{margin-right:1rem}}table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:.4rem;border-bottom:1px solid #eee}}\
         .stats{{display:flex;gap:2rem}}.stats b{{display:block;font-size:1.6rem}}footer{{text-align:center;color:#888;font-size:.8rem;padding:2rem}}",
        font = p.font,
    );
    let who = if signed_in { " · signed in" } else { "" };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"robots\" content=\"noindex, nofollow\"><title>{t} · {app}</title><style>{css}</style></head><body><header>{app}{who}</header><main>{body}</main><footer>{org} · internal use only · <a href=\"{docs}/\">Help</a></footer></body></html>",
        t = esc(title),
        app = esc(&p.app),
        org = esc(&p.org),
        docs = esc(p.maze_root),
    )
}

fn set(r: &mut Resp, name: header::HeaderName, v: &'static str) {
    r.headers_mut().insert(name, HeaderValue::from_static(v));
}

fn plain(status: StatusCode, ctype: &'static str, body: &str) -> Resp {
    let mut r = Response::new(Full::new(Bytes::from(body.to_owned())));
    *r.status_mut() = status;
    set(&mut r, header::CONTENT_TYPE, ctype);
    r
}

fn html(status: StatusCode, body: &str) -> Resp {
    let mut end = body.len().min(MAX_PAGE);
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    plain(status, "text/html; charset=utf-8", &body[..end])
}

fn json(status: StatusCode, body: &str) -> Resp {
    plain(status, "application/json", body)
}

fn redirect(to: &str) -> Resp {
    let mut r = plain(StatusCode::FOUND, "text/html; charset=utf-8", "");
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

fn not_found(p: &Persona) -> Resp {
    html(
        StatusCode::NOT_FOUND,
        &page(
            p,
            "Not found",
            "<section class=\"card\"><h1>Page not found</h1><p>The page you asked for does not exist or was moved.</p></section>",
            false,
        ),
    )
}

fn not_allowed(p: &Persona) -> Resp {
    html(
        StatusCode::METHOD_NOT_ALLOWED,
        &page(
            p,
            "Not allowed",
            "<section class=\"card\"><h1>Method not allowed</h1></section>",
            false,
        ),
    )
}

/// Over a budget: short, fast, and no different for anyone.
fn busy() -> Resp {
    let mut r = plain(
        StatusCode::SERVICE_UNAVAILABLE,
        "text/plain; charset=utf-8",
        "Service temporarily unavailable\n",
    );
    set(&mut r, header::RETRY_AFTER, "120");
    r
}

/// Headers every answer carries; the persona picks the optional ones.
fn decorate(p: &Persona, r: &mut Resp) {
    set(r, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(
        r,
        header::HeaderName::from_static("x-robots-tag"),
        "noindex, nofollow",
    );
    if p.frame_header {
        set(r, header::X_FRAME_OPTIONS, "SAMEORIGIN");
    }
    if !r.headers().contains_key(header::CACHE_CONTROL) {
        set(r, header::CACHE_CONTROL, "no-cache");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_page_is_cut_between_characters() {
        let r = html(StatusCode::OK, &format!("x{}", "\u{fc}".repeat(MAX_PAGE)));
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[test]
    fn escaping_and_compare() {
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"ab"));
    }
}
