//! Admin page for scheduled scans (F1) with the EICAR control (F2).

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::scan::RunOn;
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::cron::Cron;
use crate::db::endpoints::Endpoint;
use crate::db::schedules::{NewSchedule, Schedule, SkipRun, SkipSummary};
use crate::db::sessions::Session;
use crate::db::users::User;
use crate::db::{jobs, now_ms};
use crate::scan;

const MAX_PATHS: usize = 50;

/// Common schedules offered in the form: (cron, label). "custom" means the cron field.
pub const PRESETS: [(&str, &str); 5] = [
    ("0 2 * * *", "Nightly at 02:00"),
    ("0 3 * * 0", "Weekly, Sunday at 03:00"),
    ("0 3 1 * *", "Monthly, on the 1st at 03:00"),
    ("0 */6 * * *", "Every 6 hours"),
    ("0 12 * * *", "Daily at 12:00"),
];

/// The preset a fresh form and "Protect" start on: weekly, because a full scan
/// goes through every file.
pub(crate) const DEFAULT_PRESET: &str = "0 3 * * 0";

/// A plain-words name for a cron line, or empty when it has none.
pub(crate) fn cron_label(cron: &str) -> &'static str {
    match cron.trim() {
        "@hourly" => "Every hour",
        "@daily" => "Daily at 00:00",
        "@weekly" => "Weekly, Sunday at 00:00",
        "@monthly" => "Monthly, on the 1st at 00:00",
        c => PRESETS.iter().find(|p| p.0 == c).map_or("", |p| p.1),
    }
}

/// The preset select's value for a cron line: the preset itself, or "custom".
fn preset_for(cron: &str) -> String {
    let c = cron.trim();
    if PRESETS.iter().any(|p| p.0 == c) {
        c.to_owned()
    } else {
        "custom".to_owned()
    }
}

/// The cron line a form asks for: a typed cron line wins, else the preset.
fn chosen_cron(preset: &str, cron: &str) -> Result<String, String> {
    if !cron.trim().is_empty() {
        return Ok(cron.trim().to_owned());
    }
    match preset.trim() {
        "" | "custom" => Ok(String::new()),
        p => PRESETS
            .iter()
            .find(|x| x.0 == p)
            .map(|x| x.0.to_owned())
            .ok_or_else(|| "Unknown schedule preset.".to_owned()),
    }
}

/// `HH:MM` → minute of the day.
fn parse_hhmm(v: &str) -> Result<Option<i64>, String> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(None);
    }
    let bad = || format!("{v} is not a time like 22:00.");
    let (h, m) = v.split_once(':').ok_or_else(bad)?;
    let (h, m): (i64, i64) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if !(0..24).contains(&h) || !(0..60).contains(&m) {
        return Err(bad());
    }
    Ok(Some(h * 60 + m))
}

fn hhmm(m: i64) -> String {
    format!("{:02}:{:02}", m / 60, m % 60)
}

/// A time in `tz`, as `2026-11-20 02:00`.
fn fmt_in(tz: &jiff::tz::TimeZone, ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms)
        .map(|t| tz.to_datetime(t).strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// One coming run, in the schedule's zone and, when they differ, the user's.
pub struct Run {
    at: String,
    /// UTC text the browser shows in the user's own zone; empty when the
    /// schedule already runs in it.
    yours: String,
}

/// Runs as the pages list them. `offset` is the browser's (`tz_offset_ms`).
fn runs(tz: &jiff::tz::TimeZone, offset: i64, times: &[i64]) -> Vec<Run> {
    let same = crate::cron::offset_ms(tz, now_ms()) == Some(offset);
    times
        .iter()
        .map(|t| Run {
            at: fmt_in(tz, *t),
            yours: if same { String::new() } else { fmt_ts(*t) },
        })
        .collect()
}

/// What the form holds, kept when it is shown again (errors, preview).
#[derive(Default)]
pub struct Draft {
    name: String,
    /// A cron line from PRESETS, or "custom" for the cron field.
    preset: String,
    cron: String,
    paths: String,
    endpoint: String,
    eicar: bool,
    skip_unchanged: bool,
    time_zone: String,
    window_start: String,
    window_end: String,
    exclusions: String,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/schedules", get(page).post(create))
        .route("/admin/schedules/{id}/run", post(run_now))
        .route("/admin/schedules/{id}/edit", post(edit))
        .route("/admin/schedules/{id}/enabled", post(toggle))
        .route("/admin/schedules/{id}/skip", post(skip_folder))
        .route("/admin/schedules/{id}/delete", post(delete))
}

pub struct Row {
    id: String,
    name: String,
    cron: String,
    /// The cron line in words, e.g. "Nightly at 02:00", or empty.
    cron_label: &'static str,
    next: String,
    folders: Vec<Folder>,
    endpoint: String,
    /// What the edit form holds: the saved schedule, or what was just typed.
    form: Draft,
    /// The edit form is shown again, with these next runs if asked for.
    editing: bool,
    preview: Vec<Run>,
    enabled: bool,
    eicar: bool,
    control: &'static str,
    control_job: String,
    last_run: String,
    last_job: String,
    zone: String,
    window: String,
    exclusions: Vec<String>,
    upcoming: Vec<String>,
    /// Set for a schedule that leaves out unchanged files.
    skip: Option<SkipView>,
}

/// What the page says about a schedule that skips unchanged files.
pub struct SkipView {
    /// The last run, once a part of it has finished.
    last: Option<SkipRun>,
    /// When the last finished full scan began, or empty.
    full: String,
    limit: Option<super::scan::LimitView>,
}

/// A folder of a schedule, and whether unchanged files are skipped there.
pub struct Folder {
    path: String,
    /// `None` for a schedule that scans everything.
    skip: Option<FolderSkip>,
}

pub enum FolderSkip {
    /// An admin turned it off here.
    Unwanted,
    /// Its first scan has yet to find out.
    Unknown,
    /// The agent is too old, or has no clamd of its own.
    Unable,
    Known(super::scan::NoteView),
}

#[derive(Template)]
#[template(path = "admin_schedules.html")]
struct SchedulesPage {
    nav: Nav,
    rows: Vec<Row>,
    endpoints: Vec<Endpoint>,
    agents: Vec<super::scan::AgentChoice>,
    roots: Vec<String>,
    default_zone: String,
    draft: Draft,
    preview: Vec<Run>,
    /// No zone is set on the server, so a new schedule starts in the browser's.
    browser_zone: bool,
    presets: &'static [(&'static str, &'static str)],
}

impl SchedulesPage {
    /// The message on the page is about the Add form, not an edit.
    fn add_failed(&self) -> bool {
        self.nav.error.is_some() && !self.rows.iter().any(|r| r.editing)
    }

    /// The "Run on" value an endpoint has in the form.
    fn endpoint_value(&self, e: &Endpoint) -> String {
        if e.is_default {
            String::new()
        } else {
            e.id.to_string()
        }
    }
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Start from every scan root, so a weekly scan of everything is one click.
    let mut draft = fresh();
    draft.paths = st
        .cfg
        .scan_roots
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let again = Again::Add {
        draft,
        preview: Vec::new(),
        fresh: true,
    };
    show(&st, Nav::new("schedules", &s, &u), again).await
}

/// Which form the page shows filled in.
enum Again {
    Add {
        draft: Draft,
        preview: Vec<Run>,
        /// A first look at the page, not a form coming back.
        fresh: bool,
    },
    Edit {
        id: String,
        draft: Draft,
        preview: Vec<Run>,
    },
}

fn fresh() -> Draft {
    Draft {
        eicar: true,
        skip_unchanged: true,
        preset: DEFAULT_PRESET.to_owned(),
        ..Draft::default()
    }
}

/// The edit form's values for a saved schedule.
fn saved(s: &Schedule) -> Draft {
    let preset = preset_for(&s.cron);
    Draft {
        name: s.name.clone(),
        cron: if preset == "custom" {
            s.cron.clone()
        } else {
            String::new()
        },
        preset,
        paths: s.paths.join("\n"),
        endpoint: match (s.agent_id, s.endpoint_id) {
            (Some(a), _) => format!("a:{a}"),
            (None, Some(e)) => e.to_string(),
            (None, None) => String::new(),
        },
        eicar: s.eicar_check,
        skip_unchanged: s.skip_unchanged,
        time_zone: s.time_zone.clone().unwrap_or_default(),
        window_start: s.window.map(|w| hhmm(w.0)).unwrap_or_default(),
        window_end: s.window.map(|w| hhmm(w.1)).unwrap_or_default(),
        exclusions: s.exclusions.join("\n"),
    }
}

async fn row(st: &AppState, s: Schedule, names: &super::scan::Names) -> Row {
    let (zone, tz) = crate::schedule::zone_of(&st.live(), &s);
    let from = now_ms().max(s.last_run_at.unwrap_or(0));
    let runs = match s.cron.parse::<Cron>() {
        Ok(c) => crate::schedule::next_runs(&c, s.window, &tz, from, 3),
        Err(_) => Vec::new(),
    };
    let next = match s.cron.parse::<Cron>() {
        Ok(_) if s.enabled => runs.first().map_or_else(|| "never".into(), |t| fmt_ts(*t)),
        Ok(_) => "paused".into(),
        Err(_) => "invalid".into(),
    };
    let upcoming = runs.iter().map(|t| fmt_in(&tz, *t)).collect();
    let window = s
        .window
        .map(|(a, b)| format!("{}–{}", hhmm(a), hhmm(b)))
        .unwrap_or_default();
    let control = st.db.last_control_job(&s.id).await.ok().flatten();
    let (state, cj) = match &control {
        None => ("none", String::new()),
        Some(j) if j.verdict.as_deref() == Some(jobs::OK) => ("passed", j.id.clone()),
        Some(j) if j.status == jobs::FINISHED => ("failed", j.id.clone()),
        Some(j) => ("running", j.id.clone()),
    };
    let sum = if s.skips_any() {
        st.db.skip_summary(&s).await.unwrap_or_default()
    } else {
        SkipSummary::default()
    };
    let folders = s
        .paths
        .iter()
        .map(|p| Folder {
            path: p.clone(),
            skip: s.skip_unchanged.then(|| {
                if !s.skips(p) {
                    return FolderSkip::Unwanted;
                }
                match sum.folders.iter().find(|(f, _)| f == p) {
                    None => FolderSkip::Unknown,
                    Some((_, None)) => FolderSkip::Unable,
                    Some((_, Some(n))) => FolderSkip::Known(n.into()),
                }
            }),
        })
        .collect();
    let skip = s.skips_any().then(|| SkipView {
        limit: sum
            .folders
            .iter()
            .filter_map(|(_, n)| super::scan::LimitView::of(n.as_ref()?))
            .next(),
        last: sum.last,
        full: s.full_done_at.map(fmt_ts).unwrap_or_default(),
    });
    Row {
        skip,
        endpoint: names.label(s.endpoint_id, s.agent_id),
        form: saved(&s),
        editing: false,
        preview: Vec::new(),
        next,
        control: state,
        control_job: cj,
        last_run: s.last_run_at.map_or_else(|| "never".into(), fmt_ts),
        last_job: s.last_job_id.clone().unwrap_or_default(),
        id: s.id,
        name: s.name,
        cron_label: cron_label(&s.cron),
        cron: s.cron,
        folders,
        enabled: s.enabled,
        eicar: s.eicar_check,
        zone,
        window,
        exclusions: s.exclusions,
        upcoming,
    }
}

async fn show(st: &AppState, nav: Nav, again: Again) -> Response {
    let (Ok(list), Ok(endpoints)) = (st.db.list_schedules().await, st.db.list_endpoints().await)
    else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let names = super::scan::endpoint_names(st).await;
    let mut rows = Vec::with_capacity(list.len());
    for s in list {
        rows.push(row(st, s, &names).await);
    }
    let (draft, preview, first) = match again {
        Again::Add {
            draft,
            preview,
            fresh,
        } => (draft, preview, fresh),
        Again::Edit { id, draft, preview } => {
            if let Some(r) = rows.iter_mut().find(|r| r.id == id) {
                r.form = draft;
                r.preview = preview;
                r.editing = true;
            }
            (fresh(), Vec::new(), true)
        }
    };
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &SchedulesPage {
            nav,
            rows,
            endpoints: endpoints.into_iter().filter(|e| e.enabled).collect(),
            agents: super::scan::agent_choices(st).await,
            roots: st
                .cfg
                .scan_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            default_zone: crate::schedule::default_zone(&st.live()).0,
            draft,
            preview,
            browser_zone: first && crate::schedule::configured_zone(&st.live()).is_none(),
            presets: &PRESETS,
        },
    )
}

async fn result(
    _st: &AppState,
    s: &Session,
    _me: &User,
    error: Option<String>,
    success: Option<String>,
) -> Response {
    super::ux::back(s, "/admin/schedules", error, success)
}

/// The page again with a form as it was typed: an error or a preview.
async fn with_draft(
    st: &AppState,
    s: &Session,
    me: &User,
    error: Option<String>,
    again: Again,
) -> Response {
    let mut nav = Nav::new("schedules", s, me);
    nav.error = error;
    show(st, nav, again).await
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    name: String,
    /// A cron line from PRESETS; empty or "custom" uses `cron`.
    #[serde(default)]
    preset: String,
    #[serde(default)]
    cron: String,
    #[serde(default)]
    paths: String,
    endpoint: Option<String>,
    eicar: Option<String>,
    skip_unchanged: Option<String>,
    #[serde(default)]
    time_zone: String,
    #[serde(default)]
    window_start: String,
    #[serde(default)]
    window_end: String,
    #[serde(default)]
    exclusions: String,
    /// Show the next run times instead of saving.
    preview: Option<String>,
}

impl CreateForm {
    /// What was typed, to show again.
    fn draft(&self) -> Draft {
        Draft {
            name: self.name.clone(),
            preset: if self.preset.is_empty() {
                "custom".to_owned()
            } else {
                self.preset.clone()
            },
            cron: self.cron.clone(),
            paths: self.paths.clone(),
            endpoint: self.endpoint.clone().unwrap_or_default(),
            eicar: self.eicar.is_some(),
            skip_unchanged: self.skip_unchanged.is_some(),
            time_zone: self.time_zone.clone(),
            window_start: self.window_start.clone(),
            window_end: self.window_end.clone(),
            exclusions: self.exclusions.clone(),
        }
    }
}

/// Check one exclusion line for where the schedule runs.
async fn exclusion(st: &AppState, run_on: &RunOn, line: &str) -> Result<String, String> {
    match run_on {
        RunOn::Agent(a) => match crate::agent::refuse(a, line) {
            None => Ok(line.trim_end_matches('/').to_owned()),
            Some(m) => Err(format!("{line}: {m}")),
        },
        RunOn::Endpoint(_) => match scan::resolve_path(&st.cfg.scan_roots, line).await {
            Ok(p) => p
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{line}: only UTF-8 paths can be excluded.")),
            Err(m) => Err(format!("{line}: {m}")),
        },
    }
}

/// A checked schedule form.
struct Checked {
    name: String,
    cron: String,
    paths: Vec<String>,
    endpoint_id: Option<i64>,
    agent_id: Option<i64>,
    eicar: bool,
    skip_unchanged: bool,
    exclusions: Vec<String>,
    window: Option<(i64, i64)>,
    zone_name: String,
    tz: jiff::tz::TimeZone,
    upcoming: Vec<i64>,
}

/// What a preview says when there is nothing to list.
fn never_runs(c: &Checked) -> Option<String> {
    c.upcoming
        .is_empty()
        .then(|| "That schedule never runs inside its window.".to_owned())
}

impl Checked {
    fn new_schedule(&self) -> NewSchedule<'_> {
        NewSchedule {
            name: &self.name,
            cron: &self.cron,
            paths: &self.paths,
            endpoint_id: self.endpoint_id,
            agent_id: self.agent_id,
            eicar_check: self.eicar,
            exclusions: &self.exclusions,
            window: self.window,
            time_zone: (!self.zone_name.is_empty()).then_some(self.zone_name.as_str()),
            skip_unchanged: self.skip_unchanged,
        }
    }

    fn audit_line(&self) -> String {
        format!(
            "{} [{}{}] {}{}{}",
            self.name,
            self.cron,
            if self.zone_name.is_empty() {
                String::new()
            } else {
                format!(" {}", self.zone_name)
            },
            self.paths.join(", "),
            if self.exclusions.is_empty() {
                String::new()
            } else {
                format!(" excluding {}", self.exclusions.join(", "))
            },
            if self.skip_unchanged {
                ", skipping unchanged files"
            } else {
                ", every file on every run"
            }
        )
    }
}

/// The same checks for a new schedule and an edited one. With `preview_only`
/// the checks stop once the next run times are known.
async fn check(st: &AppState, f: &CreateForm, preview_only: bool) -> Result<Checked, String> {
    let zone_name = f.time_zone.trim();
    let tz = match zone_name {
        "" => crate::schedule::default_zone(&st.live()).1,
        z => crate::cron::zone(z).map_err(|e| format!("Time zone: {e}."))?,
    };
    let window = match (parse_hhmm(&f.window_start), parse_hhmm(&f.window_end)) {
        (Ok(None), Ok(None)) => None,
        (Ok(Some(a)), Ok(Some(b))) if a != b => Some((a, b)),
        (Err(e), _) | (_, Err(e)) => return Err(format!("Scan window: {e}")),
        _ => {
            return Err("Scan window: give a start and a different end, or neither.".into());
        }
    };
    let name = f.name.trim();
    if !preview_only
        && (name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control))
    {
        return Err("Names are 1 to 100 characters.".into());
    }
    let cron = chosen_cron(&f.preset, &f.cron)?;
    let cron = cron.as_str();
    if cron.is_empty() {
        return Err("Pick how often it runs, or write a cron line under Custom.".into());
    }
    let parsed = cron.parse::<Cron>().map_err(|e| {
        format!(
            "When (cron): {e}. Pick a preset, or write five fields like 30 2 * * * (02:30 daily)."
        )
    })?;
    let upcoming = crate::schedule::next_runs(&parsed, window, &tz, now_ms(), 5);
    let mut c = Checked {
        name: name.to_owned(),
        cron: cron.to_owned(),
        paths: Vec::new(),
        endpoint_id: None,
        agent_id: None,
        eicar: f.eicar.is_some(),
        skip_unchanged: f.skip_unchanged.is_some(),
        exclusions: Vec::new(),
        window,
        zone_name: zone_name.to_owned(),
        tz,
        upcoming,
    };
    if preview_only {
        return Ok(c);
    }
    if c.upcoming.is_empty() {
        return Err("That schedule never runs inside its window.".into());
    }
    let run_on = super::scan::chosen_target(st, f.endpoint.as_deref())
        .await
        .map_err(str::to_owned)?;
    for line in f.paths.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let p = match &run_on {
            // The agent checks each path again when it runs.
            RunOn::Agent(a) => match crate::agent::refuse(a, line) {
                None => line.to_owned(),
                Some(m) => return Err(format!("{line}: {m}")),
            },
            RunOn::Endpoint(_) => {
                if st.cfg.scan_roots.is_empty() {
                    return Err("Set SCAN_ROOTS before adding schedules.".into());
                }
                match scan::resolve_path(&st.cfg.scan_roots, line).await {
                    Ok(p) => match p.to_str() {
                        Some(p) if st.excluded(p) => {
                            return Err(format!("{line}: {}", scan::PATH_EXCLUDED));
                        }
                        Some(p) => p.to_owned(),
                        None => return Err(format!("{line}: only UTF-8 paths can be scheduled.")),
                    },
                    Err(m) => return Err(format!("{line}: {m}")),
                }
            }
        };
        if !c.paths.contains(&p) {
            c.paths.push(p);
        }
    }
    if c.paths.is_empty() || c.paths.len() > MAX_PATHS {
        return Err(format!("Give 1 to {MAX_PATHS} paths, one per line."));
    }
    for line in f
        .exclusions
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        let p = exclusion(st, &run_on, line).await?;
        if !c.exclusions.contains(&p) {
            c.exclusions.push(p);
        }
    }
    if c.exclusions.len() > MAX_PATHS {
        return Err(format!("At most {MAX_PATHS} exclusions."));
    }
    if let RunOn::Agent(_) = &run_on {
        // The agent's folders cannot be listed from here to scan around an inner exclusion.
        if let Some(e) = c.exclusions.iter().find(|e| {
            c.paths
                .iter()
                .any(|p| std::path::Path::new(e).starts_with(p) && e != &p)
        }) {
            return Err(format!(
                "{e}: on an agent, exclusions can only leave out whole paths; use ExcludePath in that host's clamd.conf for folders inside a path."
            ));
        }
    } else {
        crate::schedule::expand(&c.paths, &c.exclusions).await?;
    }
    (c.endpoint_id, c.agent_id) = match &run_on {
        RunOn::Agent(a) => (None, Some(a.id)),
        RunOn::Endpoint(e) => (*e, None),
    };
    Ok(c)
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let offset = super::tz_offset_ms(&headers);
    let again = |preview| Again::Add {
        draft: f.draft(),
        preview,
        fresh: false,
    };
    // Errors and the preview show the form again with what was typed.
    let fail = |m: String| with_draft(&st, &s, &me, Some(m), again(Vec::new()));
    let c = match check(&st, &f, f.preview.is_some()).await {
        Ok(c) => c,
        Err(m) => return fail(m).await,
    };
    if f.preview.is_some() {
        let shown = runs(&c.tz, offset, &c.upcoming);
        return with_draft(&st, &s, &me, never_runs(&c), again(shown)).await;
    }
    match st.db.create_schedule(c.new_schedule()).await {
        Ok(_) => {
            audit(&st, &me, &info, "SCHEDULE_CREATE", c.audit_line()).await;
            result(&st, &s, &me, None, Some(format!("Added {}.", c.name))).await
        }
        Err(_) => fail("That name is already taken.".into()).await,
    }
}

async fn edit(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !matches!(st.db.schedule(&id).await, Ok(Some(_))) {
        return result(&st, &s, &me, Some("No such schedule.".into()), None).await;
    }
    let offset = super::tz_offset_ms(&headers);
    let again = |preview| Again::Edit {
        id: id.clone(),
        draft: f.draft(),
        preview,
    };
    let fail = |m: String| with_draft(&st, &s, &me, Some(m), again(Vec::new()));
    let c = match check(&st, &f, f.preview.is_some()).await {
        Ok(c) => c,
        Err(m) => return fail(m).await,
    };
    if f.preview.is_some() {
        let shown = runs(&c.tz, offset, &c.upcoming);
        return with_draft(&st, &s, &me, never_runs(&c), again(shown)).await;
    }
    match st.db.update_schedule(&id, c.new_schedule()).await {
        Ok(_) => {
            audit(&st, &me, &info, "SCHEDULE_UPDATE", c.audit_line()).await;
            result(&st, &s, &me, None, Some(format!("Saved {}.", c.name))).await
        }
        Err(_) => fail("That name is already taken.".into()).await,
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    enabled: Option<String>,
}

async fn target(
    st: &AppState,
    auth: Auth,
    csrf: Option<&str>,
    id: &str,
) -> Result<(Session, User, Schedule), Response> {
    let (s, me) = admin_post(auth, csrf)?;
    match st.db.schedule(id).await {
        Ok(Some(x)) => Ok((s, me, x)),
        _ => Err(result(st, &s, &me, Some("No such schedule.".into()), None).await),
    }
}

async fn run_now(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me, sch) = match target(&st, auth, f.csrf.as_deref(), &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match crate::schedule::run(&st, &sch, "manual").await {
        Ok(n) => {
            audit(&st, &me, &info, "SCHEDULE_RUN", sch.name.clone()).await;
            result(
                &st,
                &s,
                &me,
                None,
                Some(format!("Started {}: {n} job(s) queued.", sch.name)),
            )
            .await
        }
        Err(m) => result(&st, &s, &me, Some(m), None).await,
    }
}

async fn toggle(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me, sch) = match target(&st, auth, f.csrf.as_deref(), &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let enabled = f.enabled.is_some();
    if st.db.set_schedule_enabled(&sch.id, enabled).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit(
        &st,
        &me,
        &info,
        "SCHEDULE_UPDATE",
        format!("{} enabled={enabled}", sch.name),
    )
    .await;
    let word = if enabled { "resumed" } else { "paused" };
    result(&st, &s, &me, None, Some(format!("{} {word}.", sch.name))).await
}

#[derive(Deserialize)]
struct SkipForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    path: String,
    /// Present to skip unchanged files in this folder.
    on: Option<String>,
}

async fn skip_folder(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<SkipForm>,
) -> Response {
    let (s, me, sch) = match target(&st, auth, f.csrf.as_deref(), &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !sch.skip_unchanged || !sch.paths.contains(&f.path) {
        return result(&st, &s, &me, Some("No such folder.".into()), None).await;
    }
    let on = f.on.is_some();
    if st.db.set_folder_skip(&sch, &f.path, on).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    let detail = format!("{} skipUnchanged={on} {}", sch.name, f.path);
    audit(&st, &me, &info, "SCHEDULE_UPDATE", detail).await;
    let now = if on {
        "unchanged files are skipped where that is safe"
    } else {
        "every file is scanned on every run"
    };
    result(&st, &s, &me, None, Some(format!("{}: {now}.", f.path))).await
}

async fn delete(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me, sch) = match target(&st, auth, f.csrf.as_deref(), &id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if st.db.delete_schedule(&sch.id).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit(&st, &me, &info, "SCHEDULE_DELETE", sch.name.clone()).await;
    result(
        &st,
        &s,
        &me,
        None,
        Some(format!(
            "Deleted {}. Its past jobs stay in the job list.",
            sch.name
        )),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_parse_and_typed_cron_wins() {
        for (c, label) in PRESETS {
            assert!(c.parse::<Cron>().is_ok(), "{c}");
            assert_eq!(cron_label(c), label);
            assert_eq!(preset_for(c), c);
        }
        assert_eq!(preset_for("5 4 * * *"), "custom");
        assert_eq!(cron_label("@daily"), "Daily at 00:00");
        assert_eq!(chosen_cron("0 2 * * *", "").as_deref(), Ok("0 2 * * *"));
        assert_eq!(
            chosen_cron("0 2 * * *", " 5 4 * * * ").as_deref(),
            Ok("5 4 * * *")
        );
        assert_eq!(chosen_cron("custom", "").as_deref(), Ok(""));
        assert!(chosen_cron("1 1 1 1 1", "").is_err(), "only listed presets");
    }
}
