//! Scheduled scans (F1). A run is claimed by moving `last_run_at` with a
//! compare-and-set, so a run starts once even with several replicas.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, new_id, now_ms};

#[derive(Debug, Clone)]
pub struct Schedule {
    pub id: String,
    pub name: String,
    pub cron: String,
    pub paths: Vec<String>,
    pub endpoint_id: Option<i64>,
    /// Runs on this agent instead of this server.
    pub agent_id: Option<i64>,
    pub enabled: bool,
    pub eicar_check: bool,
    pub created_at: i64,
    pub last_run_at: Option<i64>,
    pub last_job_id: Option<String>,
    /// Paths (and everything under them) left out of each run.
    pub exclusions: Vec<String>,
    /// Minutes of the day, in the schedule's zone, when runs may start: (start, end).
    /// End before start spans midnight.
    pub window: Option<(i64, i64)>,
    /// IANA zone for the cron fields and the window; None means the server default.
    pub time_zone: Option<String>,
    /// Leave out files found clean since the last full scan began (`crate::skip`).
    pub skip_unchanged: bool,
    /// The folders among `paths` where nothing is skipped all the same.
    pub skip_off: Vec<String>,
    /// The full scan going on; its start is its number.
    pub full_since: Option<i64>,
    /// When the last finished full scan began.
    pub full_done_at: Option<i64>,
}

impl Schedule {
    /// The folder of this schedule that a job's target is, or lies in.
    pub fn folder_of(&self, target: &str) -> Option<&str> {
        self.paths
            .iter()
            .filter(|p| std::path::Path::new(target).starts_with(p))
            .max_by_key(|p| p.len())
            .map(String::as_str)
    }

    /// Unchanged files may be left out in this folder, or in what lies in it.
    pub fn skips(&self, target: &str) -> bool {
        self.skip_unchanged
            && !self
                .folder_of(target)
                .is_some_and(|f| self.skip_off.iter().any(|o| o == f))
    }

    pub fn skips_any(&self) -> bool {
        self.paths.iter().any(|p| self.skips(p))
    }
}

pub struct NewSchedule<'a> {
    pub name: &'a str,
    pub cron: &'a str,
    pub paths: &'a [String],
    pub endpoint_id: Option<i64>,
    pub agent_id: Option<i64>,
    pub eicar_check: bool,
    pub exclusions: &'a [String],
    pub window: Option<(i64, i64)>,
    pub time_zone: Option<&'a str>,
    pub skip_unchanged: bool,
}

/// What the last run of a schedule left out, and where it could.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkipSummary {
    /// Of the current or last run, once a job of it has finished.
    pub last: Option<SkipRun>,
    /// What the newest scan of each folder found out; `None` when that machine said nothing.
    pub folders: Vec<(String, Option<crate::skip::Note>)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkipRun {
    pub scanned: i64,
    /// `None` when no job of the run could leave anything out (e.g. an old agent).
    pub skipped: Option<i64>,
    pub full: bool,
}

macro_rules! cols {
    () => {
        "id, name, cron, paths_json, endpoint_id, agent_id, enabled, eicar_check, created_at, last_run_at, \
         last_job_id, exclusions_json, window_start_min, window_end_min, time_zone, skip_unchanged, skip_off_json, full_since, full_done_at"
    };
}

fn from_row(r: &AnyRow) -> Result<Schedule, DbError> {
    let paths: String = r.try_get("paths_json")?;
    let exclusions: String = r.try_get("exclusions_json")?;
    Ok(Schedule {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        cron: r.try_get("cron")?,
        paths: serde_json::from_str(&paths).unwrap_or_default(),
        endpoint_id: r.try_get("endpoint_id")?,
        agent_id: r.try_get("agent_id")?,
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        eicar_check: r.try_get::<i64, _>("eicar_check")? != 0,
        created_at: r.try_get("created_at")?,
        last_run_at: r.try_get("last_run_at")?,
        last_job_id: r.try_get("last_job_id")?,
        exclusions: serde_json::from_str(&exclusions).unwrap_or_default(),
        window: match (
            r.try_get::<Option<i64>, _>("window_start_min")?,
            r.try_get::<Option<i64>, _>("window_end_min")?,
        ) {
            (Some(a), Some(b)) if a != b => Some((a, b)),
            _ => None,
        },
        time_zone: r.try_get("time_zone")?,
        skip_unchanged: r.try_get::<i64, _>("skip_unchanged")? != 0,
        skip_off: r
            .try_get::<Option<String>, _>("skip_off_json")?
            .and_then(|p| serde_json::from_str(&p).ok())
            .unwrap_or_default(),
        full_since: r.try_get("full_since")?,
        full_done_at: r.try_get("full_done_at")?,
    })
}

impl Db {
    pub async fn list_schedules(&self) -> Result<Vec<Schedule>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM scan_schedules ORDER BY name"
        )))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn schedule(&self, id: &str) -> Result<Option<Schedule>, DbError> {
        let row = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM scan_schedules WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn create_schedule(&self, s: NewSchedule<'_>) -> Result<Schedule, DbError> {
        let id = new_id();
        let now = now_ms();
        let paths = serde_json::to_string(s.paths).map_err(|e| DbError::Encode(e.to_string()))?;
        let excl =
            serde_json::to_string(s.exclusions).map_err(|e| DbError::Encode(e.to_string()))?;
        sqlx::query(self.sql(
            "INSERT INTO scan_schedules (id, name, cron, paths_json, exclusions_json, endpoint_id, agent_id, enabled, \
             eicar_check, window_start_min, window_end_min, time_zone, skip_unchanged, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&id)
        .bind(s.name)
        .bind(s.cron)
        .bind(paths)
        .bind(excl)
        .bind(s.endpoint_id)
        .bind(s.agent_id)
        .bind(i64::from(s.eicar_check))
        .bind(s.window.map(|w| w.0))
        .bind(s.window.map(|w| w.1))
        .bind(s.time_zone)
        .bind(i64::from(s.skip_unchanged))
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;
        self.schedule(&id).await?.ok_or(DbError::Missing)
    }

    /// Change what a schedule scans and when; its run history stays. When it now covers
    /// something else, or starts to skip files, its next run is a full scan.
    pub async fn update_schedule(&self, id: &str, s: NewSchedule<'_>) -> Result<bool, DbError> {
        let old = self.schedule(id).await?;
        // The choice per folder stays with the folders that stay.
        let off: Vec<&String> = old
            .iter()
            .flat_map(|o| &o.skip_off)
            .filter(|p| s.paths.contains(p))
            .collect();
        let off = serde_json::to_string(&off).map_err(|e| DbError::Encode(e.to_string()))?;
        let other = old.is_some_and(|o| {
            s.skip_unchanged != o.skip_unchanged
                || s.paths != o.paths
                || s.exclusions != o.exclusions
                || (s.endpoint_id, s.agent_id) != (o.endpoint_id, o.agent_id)
        });
        let paths = serde_json::to_string(s.paths).map_err(|e| DbError::Encode(e.to_string()))?;
        let excl =
            serde_json::to_string(s.exclusions).map_err(|e| DbError::Encode(e.to_string()))?;
        let r = sqlx::query(self.sql(
            "UPDATE scan_schedules SET name = ?, cron = ?, paths_json = ?, exclusions_json = ?, endpoint_id = ?, \
             agent_id = ?, eicar_check = ?, window_start_min = ?, window_end_min = ?, time_zone = ?, skip_unchanged = ?, skip_off_json = ?, updated_at = ? \
             WHERE id = ?",
        ))
        .bind(s.name)
        .bind(s.cron)
        .bind(paths)
        .bind(excl)
        .bind(s.endpoint_id)
        .bind(s.agent_id)
        .bind(i64::from(s.eicar_check))
        .bind(s.window.map(|w| w.0))
        .bind(s.window.map(|w| w.1))
        .bind(s.time_zone)
        .bind(i64::from(s.skip_unchanged))
        .bind(off)
        .bind(now_ms())
        .bind(id)
        .execute(self.pool())
        .await?;
        if other {
            self.forget_full_scan(id).await?;
        }
        Ok(r.rows_affected() > 0)
    }

    /// Turn skipping unchanged files on or off; turned on, the next run is a full scan.
    pub async fn set_schedule_skip(&self, id: &str, on: bool) -> Result<(), DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE scan_schedules SET skip_unchanged = ?, updated_at = ? WHERE id = ? AND skip_unchanged <> ?",
        ))
        .bind(i64::from(on))
        .bind(now_ms())
        .bind(id)
        .bind(i64::from(on))
        .execute(self.pool())
        .await?;
        if on && r.rows_affected() > 0 {
            self.forget_full_scan(id).await?;
        }
        Ok(())
    }

    /// Skip unchanged files in one folder of a schedule, or not.
    pub async fn set_folder_skip(&self, s: &Schedule, path: &str, on: bool) -> Result<(), DbError> {
        let mut now = s.clone();
        now.skip_off.retain(|p| p != path);
        if !on {
            now.skip_off.push(path.to_owned());
        }
        let off =
            serde_json::to_string(&now.skip_off).map_err(|e| DbError::Encode(e.to_string()))?;
        sqlx::query(
            self.sql("UPDATE scan_schedules SET skip_off_json = ?, updated_at = ? WHERE id = ?"),
        )
        .bind(off)
        .bind(now_ms())
        .bind(&s.id)
        .execute(self.pool())
        .await?;
        // Nobody kept the full scans going while no folder used them.
        if now.skips_any() && !s.skips_any() {
            self.forget_full_scan(&s.id).await?;
        }
        Ok(())
    }

    pub async fn set_schedule_enabled(&self, id: &str, enabled: bool) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE scan_schedules SET enabled = ?, updated_at = ? WHERE id = ?"))
            .bind(i64::from(enabled))
            .bind(now_ms())
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn delete_schedule(&self, id: &str) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM scan_schedules WHERE id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }

    /// Claim a run: true only for the caller that moved `last_run_at` from `prev`.
    pub async fn claim_schedule_run(
        &self,
        id: &str,
        prev: Option<i64>,
        now: i64,
    ) -> Result<bool, DbError> {
        let r = match prev {
            Some(p) => {
                sqlx::query(self.sql(
                    "UPDATE scan_schedules SET last_run_at = ? WHERE id = ? AND last_run_at = ?",
                ))
                .bind(now)
                .bind(id)
                .bind(p)
                .execute(self.pool())
                .await?
            }
            None => sqlx::query(self.sql(
                "UPDATE scan_schedules SET last_run_at = ? WHERE id = ? AND last_run_at IS NULL",
            ))
            .bind(now)
            .bind(id)
            .execute(self.pool())
            .await?,
        };
        Ok(r.rows_affected() == 1)
    }

    /// Start or carry on a full scan numbered `cycle`, or (`None`) a run that only looks
    /// for changes. Call before queueing the run's jobs.
    pub async fn begin_skip_run(&self, id: &str, full: Option<i64>) -> Result<(), DbError> {
        sqlx::query(
            self.sql("UPDATE scan_schedules SET full_since = ?, run_jobs = 0 WHERE id = ?"),
        )
        .bind(full)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// The next run of this schedule is a full one: what it covers changed.
    pub async fn forget_full_scan(&self, id: &str) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE scan_schedules SET full_since = NULL, full_done_at = NULL, run_jobs = 0 WHERE id = ?",
        ))
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// How many jobs the run just queued has.
    pub async fn set_run_jobs(&self, id: &str, n: i64) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE scan_schedules SET run_jobs = ? WHERE id = ?"))
            .bind(n)
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Mark the full scan `cycle` finished if every job of the current run went through
    /// its whole folder. A folder that is missing or refused doesn't hold it up: its
    /// memory keeps the old number, so it is scanned in full when it is back.
    pub async fn settle_full_scan(&self, id: &str, cycle: i64) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE scan_schedules SET full_done_at = full_since, full_since = NULL \
             WHERE id = ? AND full_since = ? AND run_jobs > 0 AND run_jobs = (\
             SELECT COUNT(*) FROM scan_jobs j WHERE j.schedule_id = scan_schedules.id AND j.skip_cycle = ? \
             AND j.full_scan = 1 AND j.submitted_at >= scan_schedules.last_run_at AND j.status = 'FINISHED' \
             AND j.incomplete = 0)",
        ))
        .bind(id)
        .bind(cycle)
        .bind(cycle)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// What the last run left out, and what is known about skipping in each folder.
    pub async fn skip_summary(&self, s: &Schedule) -> Result<SkipSummary, DbError> {
        // The jobs of one run are queued within moments of each other.
        const ONE_RUN_MS: i64 = 60_000;
        let mut out = SkipSummary::default();
        // Not run since what it covers changed: older jobs say nothing about it.
        let (Some(since), true) = (
            s.last_run_at,
            s.full_since.is_some() || s.full_done_at.is_some(),
        ) else {
            return Ok(out);
        };
        let rows = sqlx::query(self.sql(
            "SELECT target, submitted_at, verdict, files_scanned, files_skipped, full_scan, skip_note_json FROM scan_jobs \
             WHERE schedule_id = ? AND skip_cycle IS NOT NULL AND status = 'FINISHED' \
             ORDER BY submitted_at DESC, id DESC LIMIT 1000",
        ))
        .bind(&s.id)
        .fetch_all(self.pool())
        .await?;
        let mut newest: std::collections::BTreeMap<String, (i64, Option<crate::skip::Note>)> =
            std::collections::BTreeMap::new();
        let mut seen = std::collections::HashSet::new();
        for r in &rows {
            let at: i64 = r.try_get("submitted_at")?;
            let skipped: Option<i64> = r.try_get("files_skipped")?;
            if at >= since {
                let l = out.last.get_or_insert_default();
                l.scanned += r.try_get::<i64, _>("files_scanned")?;
                l.full |= r.try_get::<i64, _>("full_scan")? != 0;
                if let Some(n) = skipped {
                    l.skipped = Some(l.skipped.unwrap_or(0) + n);
                }
            }
            let note: Option<crate::skip::Note> = r
                .try_get::<Option<String>, _>("skip_note_json")?
                .and_then(|n| serde_json::from_str(&n).ok());
            // A job that failed before it got that far says nothing.
            if note.is_none()
                && r.try_get::<Option<String>, _>("verdict")?.as_deref() == Some("ERROR")
            {
                continue;
            }
            let target: String = r.try_get("target")?;
            if !seen.insert(target.clone()) {
                continue;
            }
            let Some(folder) = s.folder_of(&target) else {
                continue;
            };
            match newest.get_mut(folder) {
                None => {
                    newest.insert(folder.to_owned(), (at, note));
                }
                Some((t, sum)) if *t - at < ONE_RUN_MS => match (sum.as_mut(), note) {
                    (Some(sum), Some(n)) => sum.merge(n),
                    (None, n) => *sum = n,
                    _ => {}
                },
                Some(_) => {}
            }
        }
        out.folders = newest.into_iter().map(|(p, (_, n))| (p, n)).collect();
        Ok(out)
    }

    pub async fn set_schedule_last_job(&self, id: &str, job_id: &str) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE scan_schedules SET last_job_id = ? WHERE id = ?"))
            .bind(job_id)
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Jobs of this schedule that have not finished yet.
    pub async fn schedule_active_jobs(&self, id: &str) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(
            self.sql(
                "SELECT COUNT(*) FROM scan_jobs WHERE schedule_id = ? AND status <> 'FINISHED'",
            ),
        )
        .bind(id)
        .fetch_one(self.pool())
        .await?)
    }

    /// The newest EICAR control job of a schedule, if any.
    pub async fn last_control_job(&self, id: &str) -> Result<Option<super::jobs::Job>, DbError> {
        let job_id: Option<String> = sqlx::query_scalar(self.sql(
            "SELECT id FROM scan_jobs WHERE schedule_id = ? AND kind = 'CONTROL' ORDER BY submitted_at DESC, id DESC LIMIT 1",
        ))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        match job_id {
            Some(j) => self.job(&j).await,
            None => Ok(None),
        }
    }

    /// A schedule's jobs still waiting to start, oldest first.
    pub async fn schedule_queued_jobs(&self, id: &str) -> Result<Vec<super::jobs::Job>, DbError> {
        let ids: Vec<String> = sqlx::query_scalar(self.sql(
            "SELECT id FROM scan_jobs WHERE schedule_id = ? AND status = 'QUEUED' ORDER BY submitted_at, id LIMIT 1000",
        ))
        .bind(id)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(ids.len());
        for j in ids {
            if let Some(job) = self.job(&j).await? {
                out.push(job);
            }
        }
        Ok(out)
    }
}
