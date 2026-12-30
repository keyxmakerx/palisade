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
    /// The full scan going on; its start is its number.
    pub full_since: Option<i64>,
    /// When the last finished full scan began.
    pub full_done_at: Option<i64>,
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

/// What the last run of a schedule left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkipSummary {
    pub scanned: i64,
    /// `None` when no job of the run could leave anything out (e.g. an old agent).
    pub skipped: Option<i64>,
    pub full: bool,
    /// Names of file systems whose files are scanned every time.
    pub always: Vec<String>,
    /// Files over clamd's size limits pass as clean on that machine, or that can't be seen.
    pub limits_off: bool,
    pub limits_unknown: bool,
}

macro_rules! cols {
    () => {
        "id, name, cron, paths_json, endpoint_id, agent_id, enabled, eicar_check, created_at, last_run_at, \
         last_job_id, exclusions_json, window_start_min, window_end_min, time_zone, skip_unchanged, full_since, full_done_at"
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
        let other = self.schedule(id).await?.is_some_and(|o| {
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
             agent_id = ?, eicar_check = ?, window_start_min = ?, window_end_min = ?, time_zone = ?, skip_unchanged = ?, updated_at = ? \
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

    /// What the run that began at `since` left out; `None` before one has finished a job.
    pub async fn skip_summary(&self, id: &str, since: i64) -> Result<Option<SkipSummary>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT files_scanned, files_skipped, full_scan, always_scanned, limits_alert FROM scan_jobs \
             WHERE schedule_id = ? AND submitted_at >= ? AND skip_cycle IS NOT NULL AND status = 'FINISHED'",
        ))
        .bind(id)
        .bind(since)
        .fetch_all(self.pool())
        .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut s = SkipSummary::default();
        for r in &rows {
            s.scanned += r.try_get::<i64, _>("files_scanned")?;
            if let Some(n) = r.try_get::<Option<i64>, _>("files_skipped")? {
                s.skipped = Some(s.skipped.unwrap_or(0) + n);
                match r.try_get::<Option<i64>, _>("limits_alert")? {
                    Some(0) => s.limits_off = true,
                    Some(_) => {}
                    None => s.limits_unknown = true,
                }
            }
            s.full |= r.try_get::<i64, _>("full_scan")? != 0;
            if let Some(a) = r.try_get::<Option<String>, _>("always_scanned")? {
                s.always.extend(a.split(", ").map(str::to_owned));
            }
        }
        s.always.sort();
        s.always.dedup();
        Ok(Some(s))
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
