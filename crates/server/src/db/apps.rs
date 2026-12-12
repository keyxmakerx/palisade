//! Apps that use Palisade as their clamd (shared clamd for apps), and one row
//! per scan each one sent: time, size, verdict, signature and duration. File
//! contents and names are never stored; the clamd protocol does not carry names.

use std::collections::HashMap;

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, now_ms};

/// One app, known by the networks it connects from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub id: i64,
    pub name: String,
    /// Addresses or CIDRs, as entered (already checked).
    pub sources: Vec<String>,
    pub max_file_mb: u64,
    pub requests_per_minute: u32,
    pub max_connections: u32,
    pub enabled: bool,
    pub created_at: i64,
    pub created_by: Option<String>,
    pub last_seen_at: Option<i64>,
    pub last_ip: Option<String>,
}

/// What an admin sets for an app.
#[derive(Debug, Clone)]
pub struct AppSettings<'a> {
    pub name: &'a str,
    pub sources: &'a [String],
    pub max_file_mb: u64,
    pub requests_per_minute: u32,
    pub max_connections: u32,
    pub enabled: bool,
}

/// One scan an app sent. Never holds content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppScan {
    pub id: i64,
    pub app_id: i64,
    pub at: i64,
    pub size_bytes: i64,
    /// OK, VIRUS_FOUND or ERROR.
    pub verdict: String,
    pub signature: Option<String>,
    pub error_code: Option<String>,
    pub duration_ms: i64,
    /// The detection's job, for VIRUS_FOUND.
    pub job_id: Option<String>,
}

/// A scan to record.
#[derive(Debug, Clone)]
pub struct NewAppScan<'a> {
    pub app_id: i64,
    pub at: i64,
    pub size_bytes: i64,
    pub verdict: &'a str,
    pub signature: Option<&'a str>,
    pub error_code: Option<&'a str>,
    pub duration_ms: i64,
    pub job_id: Option<&'a str>,
}

/// Counts for the Apps page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppStats {
    pub day: i64,
    pub week: i64,
    pub detections_week: i64,
    pub errors_week: i64,
    pub last: Option<AppScan>,
}

fn join(sources: &[String]) -> String {
    sources.join("\n")
}

fn from_row(r: &AnyRow) -> Result<App, DbError> {
    let sources: String = r.try_get("sources")?;
    Ok(App {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        sources: sources
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        max_file_mb: u64::try_from(r.try_get::<i64, _>("max_file_mb")?).unwrap_or(0),
        requests_per_minute: u32::try_from(r.try_get::<i64, _>("requests_per_minute")?)
            .unwrap_or(0),
        max_connections: u32::try_from(r.try_get::<i64, _>("max_connections")?).unwrap_or(0),
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        last_seen_at: r.try_get("last_seen_at")?,
        last_ip: r.try_get("last_ip")?,
    })
}

fn scan_row(r: &AnyRow) -> Result<AppScan, DbError> {
    Ok(AppScan {
        id: r.try_get("id")?,
        app_id: r.try_get("app_id")?,
        at: r.try_get("at")?,
        size_bytes: r.try_get("size_bytes")?,
        verdict: r.try_get("verdict")?,
        signature: r.try_get("signature")?,
        error_code: r.try_get("error_code")?,
        duration_ms: r.try_get("duration_ms")?,
        job_id: r.try_get("job_id")?,
    })
}

macro_rules! select_app {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, sources, max_file_mb, requests_per_minute, max_connections, enabled, \
             created_at, created_by, last_seen_at, last_ip FROM apps ",
            $tail
        )
    };
}

macro_rules! select_scan {
    ($tail:literal) => {
        concat!(
            "SELECT id, app_id, at, size_bytes, verdict, signature, error_code, duration_ms, job_id \
             FROM app_scans ",
            $tail
        )
    };
}

fn int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl Db {
    pub async fn list_apps(&self) -> Result<Vec<App>, DbError> {
        let rows = sqlx::query(self.sql(select_app!("ORDER BY name, id")))
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn app(&self, id: i64) -> Result<Option<App>, DbError> {
        let row = sqlx::query(self.sql(select_app!("WHERE id = ?")))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn count_apps(&self) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM apps"))
            .fetch_one(self.pool())
            .await?)
    }

    /// Add an app. Fails if the name is taken.
    pub async fn create_app(&self, s: &AppSettings<'_>, by: &str) -> Result<App, DbError> {
        sqlx::query(self.sql(
            "INSERT INTO apps (name, sources, max_file_mb, requests_per_minute, max_connections, \
             enabled, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(s.name)
        .bind(join(s.sources))
        .bind(int(s.max_file_mb))
        .bind(i64::from(s.requests_per_minute))
        .bind(i64::from(s.max_connections))
        .bind(i64::from(s.enabled))
        .bind(now_ms())
        .bind(by)
        .execute(self.pool())
        .await?;
        // Names are unique; this reads back the generated id on every backend.
        let row = sqlx::query(self.sql(select_app!("WHERE name = ?")))
            .bind(s.name)
            .fetch_one(self.pool())
            .await?;
        from_row(&row)
    }

    /// Change an app's settings; false if it is gone.
    pub async fn update_app(&self, id: i64, s: &AppSettings<'_>) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE apps SET name = ?, sources = ?, max_file_mb = ?, requests_per_minute = ?, \
             max_connections = ?, enabled = ? WHERE id = ?",
        ))
        .bind(s.name)
        .bind(join(s.sources))
        .bind(int(s.max_file_mb))
        .bind(i64::from(s.requests_per_minute))
        .bind(i64::from(s.max_connections))
        .bind(i64::from(s.enabled))
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Remove an app and its scan rows (detection jobs stay, under their own retention).
    pub async fn delete_app(&self, id: i64) -> Result<bool, DbError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql("DELETE FROM app_scans WHERE app_id = ?"))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let r = sqlx::query(self.sql("DELETE FROM apps WHERE id = ?"))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(r.rows_affected() == 1)
    }

    /// The app was heard from at `at`, from `ip`.
    pub async fn touch_app(&self, id: i64, ip: &str, at: i64) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE apps SET last_seen_at = ?, last_ip = ? WHERE id = ? \
             AND (last_seen_at IS NULL OR last_seen_at < ?)",
        ))
        .bind(at)
        .bind(ip)
        .bind(id)
        .bind(at)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Long values are cut to their column's width (characters, so never
    /// mid-character): `signature` 255, `error_code` 32.
    pub async fn record_app_scan(&self, s: &NewAppScan<'_>) -> Result<(), DbError> {
        let cut = |v: Option<&str>, n: usize| v.map(|v| v.chars().take(n).collect::<String>());
        sqlx::query(self.sql(
            "INSERT INTO app_scans (app_id, at, size_bytes, verdict, signature, error_code, \
             duration_ms, job_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(s.app_id)
        .bind(s.at)
        .bind(s.size_bytes)
        .bind(s.verdict)
        .bind(cut(s.signature, 255))
        .bind(cut(s.error_code, 32))
        .bind(s.duration_ms)
        .bind(s.job_id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// An app's newest scans first.
    pub async fn app_scans(&self, app_id: i64, limit: i64) -> Result<Vec<AppScan>, DbError> {
        let rows = sqlx::query(self.sql(select_scan!(
            "WHERE app_id = ? ORDER BY at DESC, id DESC LIMIT ?"
        )))
        .bind(app_id)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(scan_row).collect()
    }

    /// Per app: scans since `day`, since `week`, detections and errors since `week`, and the last scan.
    pub async fn app_stats(&self, day: i64, week: i64) -> Result<HashMap<i64, AppStats>, DbError> {
        let mut out: HashMap<i64, AppStats> = HashMap::new();
        let counts = |q: &'static str, since: i64| async move {
            let rows = sqlx::query(self.sql(q))
                .bind(since)
                .fetch_all(self.pool())
                .await?;
            rows.iter()
                .map(|r| Ok((r.try_get::<i64, _>(0)?, r.try_get::<i64, _>(1)?)))
                .collect::<Result<Vec<(i64, i64)>, DbError>>()
        };
        const ALL: &str = "SELECT app_id, COUNT(*) FROM app_scans WHERE at >= ? GROUP BY app_id";
        for (id, n) in counts(ALL, day).await? {
            out.entry(id).or_default().day = n;
        }
        for (id, n) in counts(ALL, week).await? {
            out.entry(id).or_default().week = n;
        }
        for (id, n) in counts(
            "SELECT app_id, COUNT(*) FROM app_scans WHERE at >= ? AND verdict = 'VIRUS_FOUND' GROUP BY app_id",
            week,
        )
        .await?
        {
            out.entry(id).or_default().detections_week = n;
        }
        for (id, n) in counts(
            "SELECT app_id, COUNT(*) FROM app_scans WHERE at >= ? AND verdict = 'ERROR' GROUP BY app_id",
            week,
        )
        .await?
        {
            out.entry(id).or_default().errors_week = n;
        }
        let rows = sqlx::query(self.sql(select_scan!(
            "WHERE id IN (SELECT MAX(id) FROM app_scans GROUP BY app_id)"
        )))
        .fetch_all(self.pool())
        .await?;
        for r in &rows {
            let s = scan_row(r)?;
            let id = s.app_id;
            out.entry(id).or_default().last = Some(s);
        }
        Ok(out)
    }

    /// Delete app scan rows from before `before_ms`; detections also have to be
    /// older than `detections_before_ms` (the same rule as jobs).
    pub async fn prune_app_scans(
        &self,
        before_ms: i64,
        detections_before_ms: i64,
    ) -> Result<u64, DbError> {
        let r = sqlx::query(
            self.sql("DELETE FROM app_scans WHERE at < ? AND (verdict <> 'VIRUS_FOUND' OR at < ?)"),
        )
        .bind(before_ms)
        .bind(detections_before_ms)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected())
    }
}
