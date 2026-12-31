//! One-click "Protect this server" and "Protect this host" (B2).
//!
//! The page first lists exactly what it will create: a weekly scan of the
//! scan roots with the EICAR control on, a real-time watch of a downloads
//! folder if one exists inside the roots (only as a ticked box the admin can
//! untick), and an EICAR self-test now. Posting it creates only what is still
//! missing, so pressing it twice changes nothing the second time.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;

use super::admin::{admin_post, audit};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::schedules::{NewSchedule, Schedule};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/admin/protect", get(page).post(apply))
}

/// Folder names that look like a place downloads land, compared without case.
const DOWNLOAD_NAMES: [&str; 5] = ["downloads", "download", "incoming", "uploads", "inbox"];
/// How deep under a root to look, and how many folders at most.
const DOWNLOAD_DEPTH: usize = 2;
const DOWNLOAD_SCAN_MAX: usize = 400;
const FS_PROBE: Duration = Duration::from_secs(2);

/// What "Protect" will do for one host.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// None for this server.
    pub agent_id: Option<i64>,
    /// The host's name for the page ("" for this server).
    pub host: String,
    /// A new weekly schedule: its name and paths.
    pub create: Option<(String, Vec<String>)>,
    /// A paused schedule that already covers the roots: (id, name, its times).
    pub resume: Option<(String, String, String)>,
    /// Enabled schedules that already cover some or all of the roots.
    pub existing: Vec<String>,
    /// A downloads-style folder inside the roots that is not watched yet.
    pub watch: Option<String>,
    /// Why nothing can be done, or empty.
    pub blocked: String,
    /// The server has no zone set, so a new schedule takes the browser's.
    pub browser_zone: bool,
}

impl Plan {
    /// The default preset's words, for the page.
    pub fn when(&self) -> &'static str {
        super::schedules::cron_label(super::schedules::DEFAULT_PRESET)
    }

    /// Something to do (the EICAR self-test always runs when a schedule exists).
    pub fn ready(&self) -> bool {
        self.blocked.is_empty()
    }

    /// Everything is already in place apart from the self-test.
    pub fn done(&self) -> bool {
        self.create.is_none() && self.resume.is_none() && self.watch.is_none()
    }
}

/// `inner` is `outer` or lies under it.
fn covers(outer: &str, inner: &str) -> bool {
    Path::new(inner.trim_end_matches('/')).starts_with(outer.trim_end_matches('/'))
}

/// `s` scans all of `root`: a path covers it and it is not left out.
fn scans(s: &Schedule, root: &str) -> bool {
    s.paths.iter().any(|p| covers(p, root)) && !s.exclusions.iter().any(|e| covers(e, root))
}

/// A schedule that already scans every root on this target.
fn equivalent<'a>(
    list: &'a [Schedule],
    agent: Option<i64>,
    roots: &[String],
    enabled: bool,
) -> Option<&'a Schedule> {
    list.iter()
        .find(|s| s.agent_id == agent && s.enabled == enabled && roots.iter().all(|r| scans(s, r)))
}

/// A schedule name that is free: `base`, then `base 2`, `base 3`...
fn free_name(list: &[Schedule], base: &str) -> String {
    let taken = |n: &str| list.iter().any(|s| s.name.eq_ignore_ascii_case(n));
    if !taken(base) {
        return base.to_owned();
    }
    (2..100)
        .map(|i| format!("{base} {i}"))
        .find(|n| !taken(n))
        .unwrap_or_else(|| format!("{base} {}", crate::db::new_id()))
}

/// The first downloads-style folder under `roots`, breadth first, symlinks not followed.
fn find_downloads(roots: &[PathBuf]) -> Option<PathBuf> {
    let mut seen = 0usize;
    for root in roots {
        let mut level = vec![root.clone()];
        for _ in 0..DOWNLOAD_DEPTH {
            let mut next = Vec::new();
            for dir in &level {
                let Ok(rd) = std::fs::read_dir(dir) else {
                    continue;
                };
                for e in rd.flatten() {
                    seen += 1;
                    if seen > DOWNLOAD_SCAN_MAX {
                        return None;
                    }
                    if !e.file_type().is_ok_and(|t| t.is_dir()) {
                        continue;
                    }
                    let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                    if DOWNLOAD_NAMES.contains(&name.as_str()) {
                        return Some(e.path());
                    }
                    next.push(e.path());
                }
            }
            next.sort();
            level = next;
        }
    }
    None
}

/// What the file system says: the roots as real paths, and a downloads-style
/// folder inside them (as a real path), if any.
type FsLook = (Vec<String>, Option<String>);

/// Resolve the roots and look for a downloads folder, off the async threads.
fn look(roots: &[PathBuf]) -> FsLook {
    let real: Vec<PathBuf> = roots
        .iter()
        .filter(|r| !r.as_os_str().is_empty())
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .filter(|r| r.is_dir())
        .collect();
    let mut shown: Vec<String> = Vec::new();
    for r in &real {
        if let Some(s) = r.to_str()
            && !shown.iter().any(|x| x == s)
        {
            shown.push(s.to_owned());
        }
    }
    // Real path, and still inside a root once links are resolved.
    let dl = find_downloads(&real)
        .and_then(|d| std::fs::canonicalize(d).ok())
        .filter(|d| real.iter().any(|r| d.starts_with(r)))
        .and_then(|d| d.to_str().map(str::to_owned));
    (shown, dl)
}

/// `look`, bounded to a second or two and never twice at once.
async fn look_bounded(busy: &Arc<AtomicBool>, roots: Vec<PathBuf>) -> Result<FsLook, &'static str> {
    if busy.swap(true, Ordering::AcqRel) {
        return Err(
            "The scan roots are still being read from an earlier request. Try again in a moment.",
        );
    }
    let flag = busy.clone();
    let job = tokio::task::spawn_blocking(move || {
        let r = look(&roots);
        flag.store(false, Ordering::Release);
        r
    });
    match tokio::time::timeout(FS_PROBE, job).await {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(_)) => {
            busy.store(false, Ordering::Release);
            Err("The scan roots could not be read.")
        }
        // The thread clears the flag itself if the mount ever answers.
        Err(_) => Err("The scan roots did not answer within two seconds (a hung network mount?)."),
    }
}

/// What protecting this server would do now.
pub async fn plan_server(st: &AppState) -> Plan {
    let mut plan = Plan {
        browser_zone: crate::schedule::configured_zone(&st.live()).is_none(),
        ..Plan::default()
    };
    if st.cfg.scan_roots.iter().all(|r| r.as_os_str().is_empty()) {
        plan.blocked =
            "SCAN_ROOTS is not set, so there is no folder to scan. Set it on the Setup page first."
                .into();
        return plan;
    }
    let (roots, dl) = match look_bounded(&st.health.fs_busy, st.cfg.scan_roots.clone()).await {
        Ok(x) => x,
        Err(m) => {
            plan.blocked = m.into();
            return plan;
        }
    };
    let roots: Vec<String> = roots.into_iter().filter(|r| !st.excluded(r)).collect();
    if roots.is_empty() {
        plan.blocked =
            "None of the SCAN_ROOTS folders can be read here. The Setup page says why.".into();
        return plan;
    }
    let list = st.db.list_schedules().await.unwrap_or_default();
    fill_schedule(st, &mut plan, &list, None, roots, "Weekly scan");
    // Suggested only if not excluded and not already watched.
    if let Some(path) = dl.filter(|p| !st.excluded(p)) {
        let watched = st.db.list_watches().await.unwrap_or_default();
        if !watched.iter().any(|w| w.enabled && covers(&w.path, &path)) {
            plan.watch = Some(path);
        }
    }
    plan
}

/// What protecting an agent's host would do now.
pub async fn plan_agent(st: &AppState, id: i64) -> Plan {
    let mut plan = Plan {
        agent_id: Some(id),
        browser_zone: crate::schedule::configured_zone(&st.live()).is_none(),
        ..Plan::default()
    };
    let a = match st.db.agent(id).await {
        Ok(Some(a)) => a,
        _ => {
            plan.blocked = "No such agent.".into();
            return plan;
        }
    };
    plan.host = a.name.clone();
    if !a.enabled {
        plan.blocked = "This agent is disabled. Enable it first.".into();
        return plan;
    }
    if a.checks_only() {
        plan.blocked = "This host only runs host checks; it has no folders to scan.".into();
        return plan;
    }
    if a.roots.is_empty() {
        plan.blocked =
            "This host has not reported its scan roots yet; it does when it first connects.".into();
        return plan;
    }
    let list = st.db.list_schedules().await.unwrap_or_default();
    let base = format!("Weekly scan on {}", a.name);
    fill_schedule(st, &mut plan, &list, Some(id), a.roots.clone(), &base);
    plan
}

fn fill_schedule(
    st: &AppState,
    plan: &mut Plan,
    list: &[Schedule],
    agent: Option<i64>,
    roots: Vec<String>,
    base: &str,
) {
    // Several schedules may cover the roots together, e.g. one per folder.
    let on: Vec<&Schedule> = list
        .iter()
        .filter(|s| s.enabled && s.agent_id == agent && roots.iter().any(|r| scans(s, r)))
        .collect();
    plan.existing = on.iter().map(|s| s.name.clone()).collect();
    let (have, missing): (Vec<String>, Vec<String>) = roots
        .into_iter()
        .partition(|r| on.iter().any(|s| scans(s, r)));
    if missing.is_empty() {
        return;
    }
    // Resuming one that also scans a covered folder would scan that folder twice.
    let paused: Vec<Schedule> = list
        .iter()
        .filter(|s| !have.iter().any(|r| scans(s, r)))
        .cloned()
        .collect();
    if let Some(s) = equivalent(&paused, agent, &missing, false) {
        plan.resume = Some((s.id.clone(), s.name.clone(), times(st, s)));
    } else {
        plan.create = Some((free_name(list, base), missing));
    }
}

/// When a saved schedule runs, in words where the cron line has some, with its zone.
fn times(st: &AppState, s: &Schedule) -> String {
    let when = match super::schedules::cron_label(&s.cron) {
        "" => s.cron.trim(),
        label => label,
    };
    let (zone, _) = crate::schedule::zone_of(&st.live(), s);
    format!("{when} {zone}")
}

/// True when this agent has connected but nothing is scheduled on it yet.
pub fn offer_for_agent(a: &crate::db::agents::Agent, schedules: &[Schedule]) -> bool {
    a.enabled
        && a.last_seen_at.is_some()
        && !a.roots.is_empty()
        && !schedules.iter().any(|s| s.agent_id == Some(a.id))
}

#[derive(Template)]
#[template(path = "protect.html")]
struct ProtectPage {
    nav: Nav,
    plan: Plan,
}

#[derive(Deserialize)]
struct PageQuery {
    agent: Option<i64>,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, Query(q): Query<PageQuery>) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let plan = match q.agent {
        Some(id) => plan_agent(&st, id).await,
        None => plan_server(&st).await,
    };
    let page = if plan.agent_id.is_some() {
        "agents"
    } else {
        "dashboard"
    };
    render(
        StatusCode::OK,
        &ProtectPage {
            nav: Nav::new(page, &s, &u),
            plan,
        },
    )
}

#[derive(Deserialize)]
struct ApplyForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    agent: Option<String>,
    /// The suggested folder, when its box is ticked.
    watch: Option<String>,
    /// Leave out unchanged files between monthly full scans, for a new schedule.
    skip_unchanged: Option<String>,
    /// The browser's time zone, for a new schedule.
    #[serde(default)]
    time_zone: String,
}

async fn apply(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<ApplyForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let agent = match f.agent.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        None => None,
        Some(v) => match v.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => {
                return super::ux::back(&s, "/admin/agents", Some("No such agent.".into()), None);
            }
        },
    };
    let back = if agent.is_some() {
        "/admin/agents"
    } else {
        "/dashboard"
    };
    // Recomputed here: only what the page offered, and only what is still missing.
    let plan = match agent {
        Some(id) => plan_agent(&st, id).await,
        None => plan_server(&st).await,
    };
    if !plan.ready() {
        return super::ux::back(&s, back, Some(plan.blocked), None);
    }
    let mut done = Vec::new();
    let mut sched = None;
    if let Some((name, paths)) = &plan.create {
        // An unknown name falls back to the server's zone rather than failing.
        let zone = Some(f.time_zone.trim())
            .filter(|z| plan.browser_zone && !z.is_empty() && crate::cron::zone(z).is_ok());
        let n = NewSchedule {
            name,
            cron: super::schedules::DEFAULT_PRESET,
            paths,
            endpoint_id: None,
            agent_id: agent,
            eicar_check: true,
            exclusions: &[],
            window: None,
            time_zone: zone,
            skip_unchanged: f.skip_unchanged.is_some(),
        };
        match st.db.create_schedule(n).await {
            Ok(x) => {
                done.push(format!(
                    "added the schedule {name} ({}{}, EICAR control on, {}) for {}",
                    plan.when(),
                    zone.map(|z| format!(" {z}")).unwrap_or_default(),
                    if x.skip_unchanged {
                        "skipping unchanged files"
                    } else {
                        "every file on every run"
                    },
                    paths.join(", ")
                ));
                sched = Some(x);
            }
            Err(e) => {
                // A second press racing the first: the other one made it, which is fine.
                let list = st.db.list_schedules().await.unwrap_or_default();
                sched = equivalent(&list, agent, paths, true).cloned();
                if sched.is_none() {
                    tracing::warn!(error = %e, "protect: could not add the schedule");
                    return super::ux::back(
                        &s,
                        back,
                        Some("The schedule could not be added; reload and try again.".into()),
                        None,
                    );
                }
            }
        }
    } else if let Some((id, name, when)) = &plan.resume {
        if st.db.set_schedule_enabled(id, true).await.is_err() {
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
        done.push(format!("resumed the schedule {name} ({when})"));
        sched = st.db.schedule(id).await.ok().flatten();
    } else if let Some(name) = plan.existing.first() {
        sched = st
            .db
            .list_schedules()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|x| &x.name == name);
    }
    // The folder must be the one offered; anything else posted is ignored.
    if let (Some(want), Some(path)) = (f.watch.as_deref(), plan.watch.as_deref())
        && want == path
    {
        crate::watch::baseline(&st, PathBuf::from(path)).await;
        match st.db.create_watch(path, None).await {
            Ok(_) => done.push(format!("now watching {path} in real time")),
            Err(e) => tracing::warn!(error = %e, "protect: could not add the watched folder"),
        }
    }
    let test = match &sched {
        Some(x) => self_test(&st, x).await,
        None => false,
    };
    if test {
        done.push("started an EICAR self-test".into());
    }
    let action = if agent.is_some() {
        "PROTECT_HOST"
    } else {
        "PROTECT_SERVER"
    };
    let host = if plan.host.is_empty() {
        "this server".to_owned()
    } else {
        plan.host.clone()
    };
    audit(
        &st,
        &me,
        &info,
        action,
        format!(
            "{host}: {}",
            if done.is_empty() {
                "nothing new".to_owned()
            } else {
                done.join("; ")
            }
        ),
    )
    .await;
    tracing::info!(event = "protect.applied", host = %host, user = %me.username, changes = done.len(), "protect: {}", done.join("; "));
    let msg = if done.is_empty() {
        format!("{host} was already protected; nothing changed.")
    } else {
        let mut m = format!("Protected {host}: {}.", done.join("; "));
        if test {
            m.push_str(" The self-test result shows on the dashboard in a few seconds.");
        }
        m
    };
    super::ux::back(&s, back, None, Some(msg))
}

/// Run the EICAR self-test for `sched` now: in the background on this server,
/// or queued for the agent. False if there is nowhere to run it.
async fn self_test(st: &Arc<AppState>, sched: &Schedule) -> bool {
    match sched.agent_id {
        Some(id) => {
            crate::schedule::queue_control(st, sched, id).await;
            st.agents.poke();
            true
        }
        None => {
            let Some(ep) = crate::scan::pick_endpoint(st, sched.endpoint_id).await else {
                return false;
            };
            let (st, sched) = (st.clone(), sched.clone());
            tokio::spawn(async move {
                crate::schedule::control(&st, &sched, &ep).await;
            });
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(name: &str, paths: &[&str], agent: Option<i64>, enabled: bool) -> Schedule {
        Schedule {
            id: name.into(),
            name: name.into(),
            cron: "0 2 * * *".into(),
            paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            endpoint_id: None,
            agent_id: agent,
            enabled,
            eicar_check: true,
            created_at: 0,
            last_run_at: None,
            last_job_id: None,
            exclusions: Vec::new(),
            window: None,
            time_zone: None,
            skip_unchanged: false,
            skip_off: Vec::new(),
            full_since: None,
            full_done_at: None,
        }
    }

    #[test]
    fn equivalent_schedules_cover_every_root_on_the_same_target() {
        let roots = vec!["/scan".to_owned(), "/media".to_owned()];
        let list = vec![
            sched("partial", &["/scan"], None, true),
            sched("agent", &["/"], Some(1), true),
            sched("paused", &["/scan", "/media"], None, false),
        ];
        assert!(equivalent(&list, None, &roots, true).is_none());
        assert_eq!(
            equivalent(&list, None, &roots, false).map(|s| s.name.as_str()),
            Some("paused")
        );
        assert!(equivalent(&list, Some(1), &roots, true).is_some());
        let list = vec![sched("all", &["/"], None, true)];
        assert!(equivalent(&list, None, &roots, true).is_some());
    }

    #[test]
    fn a_left_out_folder_is_not_covered() {
        let roots = vec!["/scan/docs".to_owned()];
        let mut s = sched("all but docs", &["/scan"], None, true);
        assert!(equivalent(std::slice::from_ref(&s), None, &roots, true).is_some());
        s.exclusions = vec!["/scan/docs".into()];
        assert!(equivalent(&[s], None, &roots, true).is_none());
    }

    #[test]
    fn names_are_never_reused() {
        let list = vec![
            sched("Weekly scan", &[], None, true),
            sched("weekly scan 2", &[], None, true),
        ];
        assert_eq!(free_name(&list, "Weekly scan"), "Weekly scan 3");
        assert_eq!(free_name(&[], "Weekly scan"), "Weekly scan");
    }

    #[test]
    fn downloads_folders_are_found_without_following_links() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let base = std::env::temp_dir().join(format!("palisade-dl-{}", crate::db::new_id()));
        std::fs::create_dir_all(base.join("media/tv")).expect("mkdir");
        assert_eq!(find_downloads(std::slice::from_ref(&base)), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/tmp", base.join("Downloads")).expect("link");
            assert_eq!(find_downloads(std::slice::from_ref(&base)), None, "symlink");
            std::fs::remove_file(base.join("Downloads")).expect("rm");
        }
        std::fs::create_dir_all(base.join("media/Incoming")).expect("mkdir");
        assert_eq!(
            find_downloads(std::slice::from_ref(&base)),
            Some(base.join("media/Incoming"))
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
