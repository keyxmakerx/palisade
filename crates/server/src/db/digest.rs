//! The weekly digest's stored settings and its send claim. One row, `weekly`.
//!
//! `schedule_key` names the schedule `last_slot` belongs to; when the effective
//! schedule changes, the slot is moved to the latest past one so a change never
//! sends at once. A send is claimed by moving `last_slot` forward with a
//! conditional UPDATE, so instances sharing the database send it once.

use sqlx::Row;

use super::{Db, DbError, now_ms};

const ID: &str = "weekly";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestRow {
    pub enabled: bool,
    /// 0 = Sunday … 6 = Saturday, as in cron.
    pub day: u8,
    pub hour: u8,
    /// None: the server's default zone (SCHEDULE_TZ).
    pub time_zone: Option<String>,
    pub schedule_key: Option<String>,
    pub last_slot: Option<i64>,
    pub last_sent_at: Option<i64>,
    pub last_result: Option<String>,
    pub updated_at: i64,
    pub updated_by: Option<String>,
}

impl Default for DigestRow {
    fn default() -> Self {
        Self {
            enabled: false,
            day: 1,
            hour: 8,
            time_zone: None,
            schedule_key: None,
            last_slot: None,
            last_sent_at: None,
            last_result: None,
            updated_at: 0,
            updated_by: None,
        }
    }
}

impl Db {
    /// The stored settings, or the defaults when the row is missing.
    pub async fn digest_settings(&self) -> Result<DigestRow, DbError> {
        let row = sqlx::query(self.sql(
            "SELECT enabled, day_of_week, hour_of_day, time_zone, schedule_key, last_slot, \
             last_sent_at, last_result, updated_at, updated_by FROM digest_settings WHERE id = ?",
        ))
        .bind(ID)
        .fetch_optional(self.pool())
        .await?;
        let Some(r) = row else {
            return Ok(DigestRow::default());
        };
        Ok(DigestRow {
            enabled: r.try_get::<i64, _>("enabled")? != 0,
            day: u8::try_from(r.try_get::<i64, _>("day_of_week")?.rem_euclid(7)).unwrap_or(1),
            hour: u8::try_from(r.try_get::<i64, _>("hour_of_day")?.clamp(0, 23)).unwrap_or(8),
            time_zone: r.try_get("time_zone")?,
            schedule_key: r.try_get("schedule_key")?,
            last_slot: r.try_get("last_slot")?,
            last_sent_at: r.try_get("last_sent_at")?,
            last_result: r.try_get("last_result")?,
            updated_at: r.try_get("updated_at")?,
            updated_by: r.try_get("updated_by")?,
        })
    }

    /// Store the settings an admin chose. `rebase` moves the schedule to a new
    /// key and slot (None keeps both).
    pub async fn save_digest_settings(
        &self,
        r: &DigestRow,
        rebase: Option<(Option<&str>, Option<i64>)>,
        by: &str,
    ) -> Result<(), DbError> {
        let now = now_ms();
        let res = match rebase {
            Some((key, slot)) => {
                sqlx::query(self.sql(
                    "UPDATE digest_settings SET enabled = ?, day_of_week = ?, hour_of_day = ?, \
                     time_zone = ?, schedule_key = ?, last_slot = ?, updated_at = ?, updated_by = ? \
                     WHERE id = ?",
                ))
                .bind(i64::from(r.enabled))
                .bind(i64::from(r.day))
                .bind(i64::from(r.hour))
                .bind(r.time_zone.as_deref())
                .bind(key)
                .bind(slot)
                .bind(now)
                .bind(by)
                .bind(ID)
                .execute(self.pool())
                .await?
            }
            None => {
                sqlx::query(self.sql(
                    "UPDATE digest_settings SET enabled = ?, day_of_week = ?, hour_of_day = ?, \
                     time_zone = ?, updated_at = ?, updated_by = ? WHERE id = ?",
                ))
                .bind(i64::from(r.enabled))
                .bind(i64::from(r.day))
                .bind(i64::from(r.hour))
                .bind(r.time_zone.as_deref())
                .bind(now)
                .bind(by)
                .bind(ID)
                .execute(self.pool())
                .await?
            }
        };
        if res.rows_affected() == 0 {
            let (key, slot) = rebase.unwrap_or((None, None));
            sqlx::query(self.sql(
                "INSERT INTO digest_settings (id, enabled, day_of_week, hour_of_day, time_zone, \
                 schedule_key, last_slot, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ))
            .bind(ID)
            .bind(i64::from(r.enabled))
            .bind(i64::from(r.day))
            .bind(i64::from(r.hour))
            .bind(r.time_zone.as_deref())
            .bind(key)
            .bind(slot)
            .bind(now)
            .bind(by)
            .execute(self.pool())
            .await?;
        }
        Ok(())
    }

    /// Point the schedule at `key` with `slot` as already done, unless it
    /// already is. True for the caller that changed it.
    pub async fn rebase_digest(
        &self,
        key: Option<&str>,
        slot: Option<i64>,
    ) -> Result<bool, DbError> {
        let r = match key {
            Some(k) => {
                sqlx::query(self.sql(
                    "UPDATE digest_settings SET schedule_key = ?, last_slot = ? \
                     WHERE id = ? AND (schedule_key IS NULL OR schedule_key <> ?)",
                ))
                .bind(k)
                .bind(slot)
                .bind(ID)
                .bind(k)
                .execute(self.pool())
                .await?
            }
            None => {
                sqlx::query(self.sql(
                    "UPDATE digest_settings SET schedule_key = NULL \
                     WHERE id = ? AND schedule_key IS NOT NULL",
                ))
                .bind(ID)
                .execute(self.pool())
                .await?
            }
        };
        Ok(r.rows_affected() > 0)
    }

    /// Claim the digest for `slot` under `key`: true only for the one caller
    /// that moved `last_slot` forward to it.
    pub async fn claim_digest(&self, key: &str, slot: i64) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE digest_settings SET last_slot = ? \
             WHERE id = ? AND schedule_key = ? AND (last_slot IS NULL OR last_slot < ?)",
        ))
        .bind(slot)
        .bind(ID)
        .bind(key)
        .bind(slot)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Remember when a digest went out and what happened (no secrets).
    pub async fn set_digest_result(&self, at: i64, result: &str) -> Result<(), DbError> {
        let result: String = result.chars().take(250).collect();
        sqlx::query(
            self.sql("UPDATE digest_settings SET last_sent_at = ?, last_result = ? WHERE id = ?"),
        )
        .bind(at)
        .bind(result)
        .bind(ID)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Failed jobs since `since` per error code, most first.
    pub async fn failed_job_reasons(
        &self,
        since: i64,
        limit: i64,
    ) -> Result<Vec<(String, i64)>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT COALESCE(error_code, 'ERROR') AS code, COUNT(*) AS n FROM scan_jobs \
             WHERE status = 'FINISHED' AND verdict = 'ERROR' AND submitted_at >= ? \
             GROUP BY COALESCE(error_code, 'ERROR') ORDER BY n DESC, code LIMIT ?",
        ))
        .bind(since)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| Ok((r.try_get("code")?, r.try_get("n")?)))
            .collect()
    }

    /// Detections in [`since`, `until`) per (endpoint, agent), most first,
    /// leaving out app detections: those are counted per app instead.
    pub async fn digest_detection_hosts(
        &self,
        since: i64,
        until: i64,
    ) -> Result<Vec<(Option<i64>, Option<i64>, i64)>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT endpoint_id, agent_id, COUNT(*) AS n FROM detections \
             WHERE found_at >= ? AND found_at < ? AND kind <> ? \
             GROUP BY endpoint_id, agent_id ORDER BY n DESC",
        ))
        .bind(since)
        .bind(until)
        .bind(crate::appscan::KIND)
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get("endpoint_id")?,
                    r.try_get("agent_id")?,
                    r.try_get("n")?,
                ))
            })
            .collect()
    }

    /// App detections in [`since`, `until`) per app (the job's target is the
    /// app's name), most first.
    pub async fn digest_detection_apps(
        &self,
        since: i64,
        until: i64,
    ) -> Result<Vec<(String, i64)>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT j.target AS app, COUNT(*) AS n FROM detections d \
             JOIN scan_jobs j ON j.id = d.job_id \
             WHERE d.found_at >= ? AND d.found_at < ? AND d.kind = ? \
             GROUP BY j.target ORDER BY n DESC, app",
        ))
        .bind(since)
        .bind(until)
        .bind(crate::appscan::KIND)
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| Ok((r.try_get("app")?, r.try_get("n")?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn claim_moves_forward_once() {
        let db = Db::open("sqlite::memory:", 1).await.expect("db");
        let d = db.digest_settings().await.expect("row");
        assert!(!d.enabled);
        assert_eq!((d.day, d.hour), (1, 8));
        assert!(
            db.rebase_digest(Some("k1"), Some(100))
                .await
                .expect("rebase")
        );
        assert!(
            !db.rebase_digest(Some("k1"), Some(900))
                .await
                .expect("same key")
        );
        assert!(!db.claim_digest("k1", 100).await.expect("not newer"));
        assert!(!db.claim_digest("k2", 200).await.expect("other key"));
        assert!(db.claim_digest("k1", 200).await.expect("claim"));
        assert!(!db.claim_digest("k1", 200).await.expect("twice"));
        assert_eq!(
            db.digest_settings().await.expect("row").last_slot,
            Some(200)
        );
        assert!(db.rebase_digest(None, None).await.expect("off"));
        assert!(!db.rebase_digest(None, None).await.expect("off again"));
        assert_eq!(db.digest_settings().await.expect("row").schedule_key, None);
    }
}
