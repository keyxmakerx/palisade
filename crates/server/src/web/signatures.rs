//! Scanners > Extra signatures: third-party and local signature sets for clamd
//! (Sanesecurity, URLhaus, your own `.ndb` or YARA rules), their false-positive
//! counts per set and per rule, and rules switched off (left out of clamd's copy).
//!
//! Adding, turning on or off and removing a set, and switching a rule off or on
//! again, need a fresh "Confirm it's you": each one changes what clamd detects.

use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Multipart, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, csrf, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::sigsets::{NewSigSet, SigSet};
use crate::sigsets::{self, MAX_SETS, format};

const PAGE: &str = "/admin/signatures";
const CONFIRM_FIRST: &str = "Confirm it's you first, then try again.";
/// Rules listed with their counts.
const RULES_SHOWN: i64 = 200;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(PAGE, get(page))
        .route("/admin/signatures/preset", post(add_preset))
        .route("/admin/signatures/{id}/enabled", post(set_enabled))
        .route("/admin/signatures/{id}/refresh", post(refresh))
        .route("/admin/signatures/{id}/delete", post(delete))
        .route("/admin/signatures/ignore", post(ignore))
        .route("/admin/signatures/unignore", post(unignore))
}

/// Adding a set takes a file upload, so it has its own body limit.
pub fn upload_routes() -> Router<Arc<AppState>> {
    Router::new().route("/admin/signatures/add", post(create))
}

/// The largest request the add form may send: one file of SIGNATURES_MAX_MB and the fields.
pub fn upload_limit(cfg: &crate::config::Config) -> u64 {
    cfg.signatures_max_mb
        .saturating_mul(1024 * 1024)
        .saturating_add(64 * 1024)
}

fn rate(hits: i64, fps: i64) -> String {
    if hits == 0 {
        String::new()
    } else {
        format!("{:.0}%", fps as f64 * 100.0 / hits as f64)
    }
}

pub struct SetView {
    id: i64,
    name: String,
    kind: String,
    /// The URL's host, or empty for an uploaded file.
    host: String,
    url: String,
    pinned: bool,
    enabled: bool,
    rules: Option<i64>,
    updated: String,
    error: Option<String>,
    error_since: String,
    hits: i64,
    fps: i64,
    rate: String,
}

pub struct RuleView {
    signature: String,
    /// Detections of this rule.
    href: String,
    set: String,
    hits: i64,
    fps: i64,
    rate: String,
    last: String,
    ignored: bool,
    /// From a set Palisade knows, so it may be switched off here.
    known: bool,
}

pub struct IgnoreView {
    signature: String,
    reason: String,
    by: String,
    at: String,
}

pub struct HostView {
    name: String,
    /// applied, failed, waiting, off, relay or none.
    state: &'static str,
    detail: String,
    at: String,
}

pub struct PresetView {
    key: &'static str,
    name: &'static str,
    vendor: &'static str,
    url: &'static str,
    added: bool,
}

#[derive(Template)]
#[template(path = "admin_signatures.html")]
struct Page {
    nav: Nav,
    dir: Option<String>,
    sets: Vec<SetView>,
    rules: Vec<RuleView>,
    ignores: Vec<IgnoreView>,
    hosts: Vec<HostView>,
    presets: Vec<PresetView>,
    kinds: Vec<(&'static str, &'static str)>,
    can_add: bool,
    max_mb: u64,
    update_hours: u64,
    confirm: super::mfa::ConfirmView,
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

fn hosts(st: &AppState, agents: &[crate::db::agents::Agent], want: Option<&str>) -> Vec<HostView> {
    let mut out = Vec::new();
    let s = st.sigsets.status();
    let (state, detail, at) = if st.cfg.signatures_dir.is_none() {
        ("off", String::new(), String::new())
    } else if let Some(e) = s.error {
        let kept = if s.rolled_back {
            " The last good set is loaded."
        } else {
            ""
        };
        (
            "failed",
            format!("{e}.{kept}"),
            s.tried_at.map(fmt_ts).unwrap_or_default(),
        )
    } else if s.applied.is_some() && s.applied.as_deref() == want {
        (
            "applied",
            String::new(),
            s.applied_at.map(fmt_ts).unwrap_or_default(),
        )
    } else {
        ("waiting", String::new(), String::new())
    };
    out.push(HostView {
        name: String::new(),
        state,
        detail,
        at,
    });
    for a in agents.iter().filter(|a| a.enabled && !a.checks_only()) {
        let (state, detail, at) = if a.relay_mode {
            ("relay", String::new(), String::new())
        } else {
            match st.sigsets.agent(a.id) {
                None => ("none", String::new(), String::new()),
                Some(r) => {
                    let at = if r.at > 0 {
                        fmt_ts(r.at)
                    } else {
                        String::new()
                    };
                    match (r.error, r.applied) {
                        (Some(e), _) => ("failed", e, at),
                        (None, Some(h)) if Some(h.as_str()) == want => {
                            ("applied", String::new(), at)
                        }
                        _ => ("waiting", String::new(), at),
                    }
                }
            }
        };
        out.push(HostView {
            name: a.name.clone(),
            state,
            detail,
            at,
        });
    }
    out
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (Ok(sets), Ok(counts), Ok(ignored), Ok(agents)) = (
        st.db.list_sigsets().await,
        st.db.extra_signature_counts(RULES_SHOWN).await,
        st.db.list_signature_ignores().await,
        st.db.list_agents().await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let bases: Vec<String> = counts
        .iter()
        .map(|c| format::base_name(&c.signature).to_owned())
        .collect();
    let owner = sigsets::attribute(&st, &sets, &bases).await;
    let mut per_set: HashMap<i64, (i64, i64)> = HashMap::new();
    let names: HashMap<i64, String> = sets.iter().map(|s| (s.id, s.name.clone())).collect();
    let rules: Vec<RuleView> = counts
        .iter()
        .map(|c| {
            let base = format::base_name(&c.signature);
            let set = owner.get(base).copied().flatten();
            if let Some(id) = set {
                let e = per_set.entry(id).or_default();
                e.0 += c.hits;
                e.1 += c.false_positives;
            }
            RuleView {
                href: format!(
                    "/detections?signature={}",
                    url::form_urlencoded::byte_serialize(c.signature.as_bytes())
                        .collect::<String>()
                ),
                signature: c.signature.clone(),
                set: set
                    .and_then(|id| names.get(&id).cloned())
                    .unwrap_or_default(),
                hits: c.hits,
                fps: c.false_positives,
                rate: rate(c.hits, c.false_positives),
                last: fmt_ts(c.last_at),
                ignored: ignored.iter().any(|i| i.signature == base),
                known: set.is_some(),
            }
        })
        .collect();
    let set_views: Vec<SetView> = sets
        .iter()
        .map(|x| {
            let (hits, fps) = per_set.get(&x.id).copied().unwrap_or_default();
            SetView {
                id: x.id,
                name: x.name.clone(),
                kind: x.kind.clone(),
                host: x.url.as_deref().map(host_of).unwrap_or_default(),
                url: x.url.clone().unwrap_or_default(),
                pinned: x.pin_sha256.is_some(),
                enabled: x.enabled,
                rules: x.rules,
                updated: x.fetched_at.map(fmt_ts).unwrap_or_default(),
                error: x.error.clone(),
                error_since: x.error_since.map(fmt_ts).unwrap_or_default(),
                hits,
                fps,
                rate: rate(hits, fps),
            }
        })
        .collect();
    let want = st.sigsets.current_hash();
    let nav = Nav::new("signatures", &s, &u);
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &Page {
            dir: st
                .cfg
                .signatures_dir
                .as_ref()
                .map(|d| d.display().to_string()),
            can_add: (sets.len() as i64) < MAX_SETS,
            presets: sigsets::PRESETS
                .iter()
                .map(|p| PresetView {
                    key: p.key,
                    name: p.name,
                    vendor: p.vendor,
                    url: p.url,
                    added: sets.iter().any(|s| s.url.as_deref() == Some(p.url)),
                })
                .collect(),
            sets: set_views,
            rules,
            ignores: ignored
                .into_iter()
                .map(|i| IgnoreView {
                    signature: i.signature,
                    reason: i.reason.unwrap_or_default(),
                    by: i.created_by.unwrap_or_default(),
                    at: fmt_ts(i.created_at),
                })
                .collect(),
            hosts: hosts(&st, &agents, want.as_deref()),
            kinds: format::KINDS.to_vec(),
            max_mb: st.cfg.signatures_max_mb,
            update_hours: st.live().signatures_update_hours,
            confirm: super::mfa::confirm_view(&st, &s, &u, PAGE).await,
            nav,
        },
    )
}

/// The add form, read from multipart.
#[derive(Default)]
struct AddForm {
    name: String,
    url: String,
    pin: String,
    kind: String,
    enabled: bool,
    file: Option<(String, Vec<u8>)>,
}

/// Read the add form; the file is capped at `max` bytes while it arrives.
async fn read_form(mp: &mut Multipart, max: u64) -> Result<AddForm, String> {
    let mut f = AddForm::default();
    while let Some(mut field) = mp
        .next_field()
        .await
        .map_err(|_| "The form could not be read.".to_owned())?
    {
        let short = |s: String| s.chars().take(2048).collect::<String>();
        match field.name().unwrap_or_default() {
            "name" => f.name = short(field.text().await.unwrap_or_default()),
            "url" => f.url = short(field.text().await.unwrap_or_default()),
            "pin" => f.pin = short(field.text().await.unwrap_or_default()),
            "kind" => f.kind = short(field.text().await.unwrap_or_default()),
            "enabled" => f.enabled = true,
            "file" => {
                let fname = field.file_name().unwrap_or_default().to_owned();
                if fname.is_empty() {
                    continue;
                }
                let mut body = Vec::new();
                while let Some(c) = field
                    .chunk()
                    .await
                    .map_err(|_| "The upload broke off.".to_owned())?
                {
                    sigsets::fetch::push_capped(&mut body, &c, max)?;
                }
                f.file = Some((fname, body));
            }
            _ => {}
        }
    }
    Ok(f)
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    mp: Result<Multipart, axum::extract::multipart::MultipartRejection>,
) -> Response {
    let (s, me) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(mut mp) = mp else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Send the form as multipart/form-data.",
        );
    };
    // The token comes first, so nothing is read for a forged request.
    let token = match mp.next_field().await {
        Ok(Some(f)) if f.name() == Some("_csrf") => f.text().await.ok(),
        _ => None,
    };
    if !csrf::token_ok(&s.csrf_token, token.as_deref()) {
        return error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    // New signatures change what clamd reports: a stolen session alone must not add them.
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let max = sigsets::max_bytes(&st);
    let f = match read_form(&mut mp, max).await {
        Ok(f) => f,
        Err(e) => return super::ux::back(&s, PAGE, Some(e), None),
    };
    super::ux::back_with(&s, PAGE, add(&st, &me, &info, f).await)
}

async fn add(
    st: &AppState,
    me: &crate::db::users::User,
    info: &RequestInfo,
    f: AddForm,
) -> Result<String, String> {
    if st.db.count_sigsets().await.map_or(true, |n| n >= MAX_SETS) {
        return Err(format!("At most {MAX_SETS} sets."));
    }
    let name = f.name.trim().to_owned();
    if !sigsets::valid_set_name(&name) {
        return Err(
            "Name the set with letters, digits, spaces, dots, dashes or underscores (up to 64)."
                .into(),
        );
    }
    let url = f.url.trim();
    let (source, label) = match (&f.file, url.is_empty()) {
        (Some(_), false) => return Err("Give a URL or a file, not both.".into()),
        (None, true) => return Err("Give a URL or a file.".into()),
        (Some((n, _)), true) => ("upload", n.clone()),
        (None, false) => {
            sigsets::fetch::check_url(url)?;
            ("url", url.to_owned())
        }
    };
    let kind = match f.kind.as_str() {
        "" | "auto" => format::kind_from_name(&label).ok_or_else(|| {
            "The type could not be told from the file name; pick it in Type. Only signature files that add detections are accepted.".to_owned()
        })?,
        k => format::known_kind(k).ok_or_else(|| "This file type is not accepted.".to_owned())?,
    };
    let pin = match f.pin.trim() {
        "" => None,
        p => Some(
            format::parse_sha256(p)
                .ok_or_else(|| "The pinned SHA-256 must be 64 hex digits.".to_owned())?,
        ),
    };
    if pin.is_some() && source == "upload" {
        return Err(
            "A pinned SHA-256 is for URL sets; an uploaded file is checked as you send it.".into(),
        );
    }
    let max = sigsets::max_bytes(st);
    // Check the file before anything is stored: a set that fails is never added.
    let body = match f.file {
        Some((_, b)) => b,
        None => match tokio::time::timeout(
            sigsets::FETCH_TIMEOUT,
            sigsets::fetch::fetch(url, pin.as_deref(), max),
        )
        .await
        {
            Ok(r) => r?,
            Err(_) => return Err("The download took too long.".into()),
        },
    };
    let v = format::validate(kind, &body, max)?;
    let set = st
        .db
        .create_sigset(
            &NewSigSet {
                name: &name,
                kind,
                source,
                url: (source == "url").then_some(url),
                pin_sha256: pin.as_deref(),
                enabled: f.enabled,
            },
            &me.username,
        )
        .await
        .map_err(|_| "Could not add the set; is the name taken?".to_owned())?;
    if let Err(e) = sigsets::store(st, &set, &v).await {
        let _ = st.db.delete_sigset(set.id).await;
        return Err(e);
    }
    st.sigsets.changed();
    let from = if source == "url" {
        host_of(url)
    } else {
        "upload".to_owned()
    };
    audit(
        st,
        me,
        info,
        "SIGSET_CREATE",
        format!(
            "{name} ({kind}, {} rules, from {from}, sha256 {}){}",
            v.rules,
            v.sha256,
            if f.enabled { "" } else { " (off)" }
        ),
    )
    .await;
    tracing::info!(event = "signatures.set_added", set = %name, kind, rules = v.rules, source, by = %me.username, "extra signature set added");
    Ok(if f.enabled {
        format!(
            "Added {name} with {} signatures; clamd loads it in a moment.",
            v.rules
        )
    } else {
        format!(
            "Added {name} with {} signatures. It is off until you turn it on.",
            v.rules
        )
    })
}

#[derive(Deserialize)]
struct PresetForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    key: String,
}

async fn add_preset(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<PresetForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let Some(p) = sigsets::preset(&f.key) else {
        return super::ux::back(&s, PAGE, Some("No such preset.".into()), None);
    };
    // A preset is added off: turning it on is a separate, deliberate step.
    let form = AddForm {
        name: p.name.to_owned(),
        url: p.url.to_owned(),
        enabled: false,
        ..AddForm::default()
    };
    super::ux::back_with(&s, PAGE, add(&st, &me, &info, form).await)
}

#[derive(Deserialize)]
struct EnabledForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    enabled: String,
}

async fn load(st: &AppState, id: i64) -> Result<SigSet, String> {
    match st.db.sigset(id).await {
        Ok(Some(x)) => Ok(x),
        Ok(None) => Err("No such set.".into()),
        Err(_) => Err("Service unavailable.".into()),
    }
}

async fn set_enabled(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<i64>,
    Form(f): Form<EnabledForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let on = f.enabled == "1";
    let r = async {
        let x = load(&st, id).await?;
        if on && x.content_sha256.is_none() {
            return Err("This set has no good copy yet; update it first.".to_owned());
        }
        st.db
            .set_sigset_enabled(id, on)
            .await
            .map_err(|_| "Service unavailable.".to_owned())?;
        st.sigsets.changed();
        audit(&st, &me, &info, if on { "SIGSET_ENABLE" } else { "SIGSET_DISABLE" }, x.name.clone()).await;
        tracing::info!(event = "signatures.set_changed", set = %x.name, enabled = on, by = %me.username, "extra signature set turned on or off");
        Ok(if on {
            format!("{} is on; clamd loads it in a moment.", x.name)
        } else {
            format!("{} is off; clamd drops it in a moment.", x.name)
        })
    }
    .await;
    super::ux::back_with(&s, PAGE, r)
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

async fn refresh(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, _) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let r = async {
        let x = load(&st, id).await?;
        let n = sigsets::refresh(&st, &x).await?;
        st.sigsets.changed();
        Ok(format!("{} is up to date: {n} signatures.", x.name))
    }
    .await;
    super::ux::back_with(&s, PAGE, r)
}

async fn delete(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let r = async {
        let x = load(&st, id).await?;
        st.db
            .delete_sigset(id)
            .await
            .map_err(|_| "Service unavailable.".to_owned())?;
        let _ = std::fs::remove_file(sigsets::content_path(&st, &x));
        st.sigsets.changed();
        audit(&st, &me, &info, "SIGSET_DELETE", x.name.clone()).await;
        tracing::info!(event = "signatures.set_removed", set = %x.name, by = %me.username, "extra signature set removed");
        Ok(format!("Removed {}; clamd drops it in a moment.", x.name))
    }
    .await;
    super::ux::back_with(&s, PAGE, r)
}

#[derive(Deserialize)]
struct RuleForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    reason: String,
}

async fn ignore(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<RuleForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Switching a rule off loosens detection: the same confirmation as adding a set.
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let r = async {
        let base = format::base_name(f.signature.trim()).to_owned();
        if !format::is_extra(f.signature.trim()) || !format::valid_name(&base) {
            return Err("Only rules from extra sets can be switched off here.".to_owned());
        }
        let sets = st.db.list_sigsets().await.map_err(|_| "Service unavailable.".to_owned())?;
        let owner = sigsets::attribute(&st, &sets, std::slice::from_ref(&base)).await;
        let Some(set_id) = owner.get(&base).copied().flatten() else {
            return Err("This rule is in none of the extra sets, so there is nothing to switch off.".to_owned());
        };
        // A YARA rule others refer to cannot leave the file without breaking it.
        if let (Some(rule), Some(set)) = (base.strip_prefix("YARA."), sets.iter().find(|x| x.id == set_id)) {
            let text = std::fs::read_to_string(sigsets::content_path(&st, set)).unwrap_or_default();
            if format::yara_scan(&text).is_ok_and(|y| y.used.contains(rule)) {
                return Err(format!("Other rules in {} use {base}, so it cannot be switched off alone. Switch the set off instead.", set.name));
            }
        }
        let n = st.db.list_signature_ignores().await.map_err(|_| "Service unavailable.".to_owned())?;
        if n.len() >= sigsets::MAX_IGNORES {
            return Err(format!("At most {} rules can be switched off.", sigsets::MAX_IGNORES));
        }
        let reason: String = f.reason.trim().chars().filter(|c| !c.is_control()).take(255).collect();
        let added = st
            .db
            .add_signature_ignore(&base, (!reason.is_empty()).then_some(reason.as_str()), &me.username)
            .await
            .map_err(|_| "Service unavailable.".to_owned())?;
        if !added {
            return Ok(format!("{base} is already off."));
        }
        st.sigsets.changed();
        audit(&st, &me, &info, "SIGNATURE_IGNORE", format!("{base}: {reason}")).await;
        tracing::warn!(event = "signatures.rule_ignored", signature = %base, by = %me.username, "an extra signature rule was switched off; it is left out of the copy clamd gets");
        Ok(format!("{base} is off; clamd stops reporting it in a moment. The set itself is unchanged."))
    }
    .await;
    super::ux::back_with(&s, PAGE, r)
}

async fn unignore(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<RuleForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let r = async {
        let base = format::base_name(f.signature.trim()).to_owned();
        let gone = st
            .db
            .remove_signature_ignore(&base)
            .await
            .map_err(|_| "Service unavailable.".to_owned())?;
        if !gone {
            return Err("That rule is not switched off.".to_owned());
        }
        st.sigsets.changed();
        audit(&st, &me, &info, "SIGNATURE_UNIGNORE", base.clone()).await;
        tracing::info!(event = "signatures.rule_restored", signature = %base, by = %me.username, "an extra signature rule was switched on again");
        Ok(format!("{base} is on again."))
    }
    .await;
    super::ux::back_with(&s, PAGE, r)
}
