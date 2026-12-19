//! Bait kits: a folder of ordinary-looking files (a .env, a compose override,
//! review notes, a database dump) planted on one host. Every file is a canary,
//! so opening it raises an alert, and every secret in it is a honeytoken, so
//! using it anywhere Palisade checks raises a second, stronger one.
//!
//! The contents are made here, sealed with this server's key and sent to the
//! host once; the host writes each file only where nothing exists yet (on an
//! agent, only inside its CANARY_DIRS) and the sealed copy is dropped once the
//! host reports the file in place. Retiring a kit stops the watch and revokes
//! its honeytokens; the files stay on the host for the admin to remove.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::decoys::{self, AGENT_TOKEN, API_TOKEN, LOGIN, URL};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::bait;
use crate::db::baitkits::MAX_PER_HOST;
use crate::db::honeytokens::NewHoneytoken;
use crate::db::sessions::Session;

const HOME: &str = "/admin/bait-kits";

/// System folders a kit never goes into.
const REFUSED: [&str; 11] = [
    "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/run",
];

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(HOME, get(page).post(create))
        .route("/admin/bait-kits/{id}/retire", post(retire))
}

/// A kit folder an admin may pick: absolute, plain, not a system folder. Returned without a trailing `/`.
pub fn valid_dir(d: &str) -> Result<String, &'static str> {
    let d = d.trim();
    let d = if d.len() > 1 {
        d.trim_end_matches('/')
    } else {
        d
    };
    if d.len() > 512 {
        return Err("The folder path is too long.");
    }
    crate::canary::valid_path(d)
        .map_err(|_| "Use an absolute folder path without . or .. parts, such as /srv/app.")?;
    if REFUSED
        .iter()
        .any(|r| d == *r || d.starts_with(&format!("{r}/")))
    {
        return Err("Pick a data or home folder, not a system folder.");
    }
    Ok(d.to_owned())
}

struct FileRow {
    path: String,
    /// "armed", "missing" or "waiting".
    state: &'static str,
    tripped: String,
}

struct KitRow {
    id: String,
    host: String,
    dir: String,
    created: String,
    by: String,
    files: Vec<FileRow>,
    tokens: usize,
    uses: i64,
}

struct Planted {
    path: String,
    body: String,
}

#[derive(Template)]
#[template(path = "bait_kits.html")]
struct KitsPage {
    nav: Nav,
    kits: Vec<KitRow>,
    hosts: Vec<(String, String)>,
    planted: Vec<Planted>,
    public_url: bool,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show(&st, Nav::new("baitkits", &s, &u), Vec::new()).await
}

async fn show(st: &AppState, nav: Nav, planted: Vec<Planted>) -> Response {
    let (Ok(kits), Ok(canaries), Ok(tokens), Ok(agents)) = (
        st.db.list_bait_kits().await,
        st.db.list_canaries().await,
        st.db.list_honeytokens().await,
        st.db.list_agents().await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let server = crate::canary::hostname();
    let host = |a: Option<i64>| match a {
        None => server.clone(),
        Some(id) => agents
            .iter()
            .find(|x| x.id == id)
            .map_or_else(|| format!("agent {id}"), |x| x.name.clone()),
    };
    let rows = kits
        .into_iter()
        .map(|k| {
            let files = canaries
                .iter()
                .filter(|c| c.kit_id.as_deref() == Some(k.id.as_str()))
                .map(|c| {
                    let armed = match c.agent_id {
                        None => st.canaries.armed(&c.path),
                        Some(_) => c.armed,
                    };
                    FileRow {
                        path: c.path.clone(),
                        state: match armed {
                            Some(true) => "armed",
                            Some(false) => "missing",
                            None => "waiting",
                        },
                        tripped: c.last_tripped_at.map(fmt_ts).unwrap_or_default(),
                    }
                })
                .collect();
            let mine: Vec<_> = tokens
                .iter()
                .filter(|t| t.kit_id.as_deref() == Some(k.id.as_str()))
                .collect();
            KitRow {
                host: host(k.agent_id),
                dir: k.dir,
                created: fmt_ts(k.created_at),
                by: k.created_by.unwrap_or_default(),
                files,
                tokens: mine.len(),
                uses: mine.iter().map(|t| t.trips).sum(),
                id: k.id,
            }
        })
        .collect();
    let mut hosts = vec![(String::new(), format!("{server} (this server)"))];
    hosts.extend(agents.iter().map(|a| (a.id.to_string(), a.name.clone())));
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &KitsPage {
            nav,
            kits: rows,
            hosts,
            planted,
            public_url: st.cfg.public_url.is_some(),
        },
    )
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    dir: String,
    env: Option<String>,
    compose: Option<String>,
    notes: Option<String>,
    dump: Option<String>,
}

fn back(s: &Session, error: Option<String>, ok: Option<String>) -> Response {
    super::ux::back(s, HOME, error, ok)
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let fail = |m: String| back(&s, Some(m), None);
    let dir = match valid_dir(&f.dir) {
        Ok(d) => d,
        Err(m) => return fail(m.into()),
    };
    let picked: Vec<&str> = [
        (bait::ENV, &f.env),
        (bait::COMPOSE, &f.compose),
        (bait::NOTES, &f.notes),
        (bait::DUMP, &f.dump),
    ]
    .into_iter()
    .filter(|(_, v)| v.is_some())
    .map(|(k, _)| k)
    .collect();
    if picked.is_empty() {
        return fail("Pick at least one file.".into());
    }
    let agent = match f.host.trim() {
        "" => None,
        v => match v.parse::<i64>() {
            Ok(id) => match st.db.agent(id).await {
                Ok(Some(a)) => Some(a),
                _ => return fail("Unknown agent.".into()),
            },
            Err(_) => return fail("Unknown agent.".into()),
        },
    };
    let agent_id = agent.as_ref().map(|a| a.id);
    let host = agent
        .as_ref()
        .map_or_else(crate::canary::hostname, |a| a.name.clone());
    let (Ok(kits), Ok(live), Ok(canaries)) = (
        st.db.list_bait_kits().await,
        st.db.list_honeytokens().await,
        st.db.host_canaries(agent_id).await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let same_host: Vec<_> = kits.iter().filter(|k| k.agent_id == agent_id).collect();
    if same_host.len() >= MAX_PER_HOST {
        return fail(format!("At most {MAX_PER_HOST} bait kits per host."));
    }
    if same_host.iter().any(|k| k.dir == dir) {
        return fail(format!("{host} already has a bait kit in {dir}."));
    }
    if canaries.len() + picked.len() > crate::db::canaries::MAX_PER_HOST {
        return fail(format!(
            "At most {} canaries per host; this kit adds {}.",
            crate::db::canaries::MAX_PER_HOST,
            picked.len()
        ));
    }
    let live = live
        .iter()
        .filter(|t| t.agent_id == agent_id && t.revoked_at.is_none())
        .count();
    if live + 4 > crate::db::honeytokens::MAX_PER_HOST {
        return fail(format!(
            "At most {} live honeytokens per host; retire some on the Decoys page first.",
            crate::db::honeytokens::MAX_PER_HOST
        ));
    }
    let base = st.cfg.public_url.as_ref().map_or_else(
        || "https://palisade.lan".to_owned(),
        |u| u.as_str().to_owned(),
    );
    // Mint the kit's honeytokens; a sign-in that names a real account is skipped and minted again.
    let mut minted = Vec::new();
    for k in [API_TOKEN, AGENT_TOKEN, LOGIN, URL] {
        let mut m = None;
        for _ in 0..3 {
            let Some(c) = decoys::mint(k, &base) else {
                break;
            };
            if k == LOGIN && !matches!(st.db.user_by_username(&c.secret).await, Ok(None)) {
                continue;
            }
            m = Some(c);
            break;
        }
        let Some(m) = m else {
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        };
        minted.push(m);
    }
    let by_kind = |k: &str| minted.iter().find(|m| m.kind == k);
    let (Some(api), Some(agt), Some(login), Some(url)) = (
        by_kind(API_TOKEN),
        by_kind(AGENT_TOKEN),
        by_kind(LOGIN),
        by_kind(URL),
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let secrets = bait::Secrets {
        api_token: api.secret.clone(),
        agent_token: agt.secret.clone(),
        user: login.secret.clone(),
        pass: login.pass.clone(),
        url: url.secret.clone(),
    };
    let files = bait::generate(
        &picked,
        &base,
        &host,
        &secrets,
        crate::db::now_ms(),
        &mut rand::rng(),
    );
    for file in &files {
        if let Err(m) =
            super::canaries::placement(&st, agent.as_ref(), &format!("{dir}/{}", file.rel), None)
                .await
        {
            return fail(m);
        }
    }
    // Only the tokens some picked file quotes are kept.
    let quoted = |k: &str| match k {
        API_TOKEN => picked.contains(&bait::ENV),
        AGENT_TOKEN => picked.contains(&bait::COMPOSE),
        _ => picked.contains(&bait::NOTES) || picked.contains(&bait::DUMP),
    };
    let Ok(kit) = st.db.add_bait_kit(agent_id, &dir, &me.username).await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    for m in minted.iter().filter(|m| quoted(m.kind)) {
        let label = decoys::clean_label(&format!(
            "bait kit {dir} on {host} ({})",
            decoys::kind_name(m.kind)
        ));
        if st
            .db
            .add_honeytoken(NewHoneytoken {
                agent_id,
                kind: m.kind,
                label: &label,
                lookup: m.lookup(),
                hint: &m.hint,
                by: &me.username,
                kit_id: Some(&kit),
            })
            .await
            .is_err()
        {
            let _ = st.db.retire_bait_kit(&kit).await;
            decoys::load(&st).await;
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
    }
    let mut planted = Vec::new();
    for file in files {
        let path = format!("{dir}/{}", file.rel);
        // The canary id seals the contents, so the row is made first and the contents set after.
        let id = crate::db::new_id();
        let Ok(sealed) = st
            .sealer
            .seal(file.body.as_bytes(), &crate::canary::bait_context(&id))
        else {
            let _ = st.db.retire_bait_kit(&kit).await;
            decoys::load(&st).await;
            return fail(
                "This server's secret key is not available, so kit contents can't be sealed. See the logs about the key file.".into(),
            );
        };
        if st
            .db
            .add_kit_canary(&id, agent_id, &path, &kit, &sealed, &me.username)
            .await
            .is_err()
        {
            let _ = st.db.retire_bait_kit(&kit).await;
            decoys::load(&st).await;
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
        planted.push(Planted {
            path,
            body: file.body,
        });
    }
    decoys::load(&st).await;
    if agent_id.is_none() {
        crate::canary::reload(&st).await;
    } else {
        st.agents.poke();
    }
    let names: Vec<&str> = planted.iter().map(|p| p.path.as_str()).collect();
    audit(
        &st,
        &me,
        &info,
        "BAIT_KIT_CREATE",
        format!("{host}: {}", names.join(", ")),
    )
    .await;
    tracing::info!(event = "baitkit.added", host = %host, dir = %dir, files = planted.len(), by = %me.username, "bait kit planted");
    let mut nav = Nav::new("baitkits", &s, &me);
    nav.success = Some(if agent_id.is_some() {
        format!(
            "Bait kit made for {host}. It writes the files within a few seconds if it is online and {dir} is inside its CANARY_DIRS."
        )
    } else {
        format!(
            "Bait kit made. The files are written in {dir} now; existing files are never overwritten."
        )
    });
    // The contents are shown on this response only; the sealed copy goes once the host has the files.
    show(&st, nav, planted).await
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

async fn retire(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(k)) = st.db.bait_kit(&id).await else {
        return back(&s, Some("No such bait kit.".into()), None);
    };
    if st.db.retire_bait_kit(&id).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    decoys::load(&st).await;
    if k.agent_id.is_none() {
        crate::canary::reload(&st).await;
    } else {
        st.agents.poke();
    }
    audit(&st, &me, &info, "BAIT_KIT_RETIRE", k.dir.clone()).await;
    back(
        &s,
        None,
        Some(format!(
            "Retired the bait kit in {}. Its files are no longer watched and its tokens no longer work; delete the files from the host.",
            k.dir
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kit_folders_are_checked() {
        assert_eq!(valid_dir(" /srv/app/ ").as_deref(), Ok("/srv/app"));
        assert_eq!(valid_dir("/home/ops").as_deref(), Ok("/home/ops"));
        assert!(valid_dir("srv/app").is_err());
        assert!(valid_dir("/").is_err());
        assert!(valid_dir("/srv/../etc").is_err());
        assert!(valid_dir("/etc").is_err());
        assert!(valid_dir("/etc/ssh").is_err());
        assert!(valid_dir("/proc/1").is_err());
        assert!(valid_dir("/etcetera").is_ok());
        assert!(valid_dir(&format!("/{}", "a".repeat(600))).is_err());
    }
}
