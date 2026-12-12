//! Health alert state (the last state an alert went out for) and the
//! small summaries the protection-status checks read.

use sqlx::Row;

use super::{Db, DbError, Kind, now_ms};

/// A health state an alert was sent for and not yet cleared by a recovery alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alerted {
    pub key: String,
    pub state: String,
    /// When the state was first seen.
    pub since: i64,
    pub alerted_at: i64,
}

/// Path jobs of one scheduled run: how many, how many failed, how many are not finished.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub total: i64,
    pub failed: i64,
    pub active: i64,
}

impl Db {
    pub async fn list_health_alerts(&self) -> Result<Vec<Alerted>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT check_key, state, since_at, alerted_at FROM health_alerts ORDER BY check_key",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(Alerted {
                    key: r.try_get("check_key")?,
                    state: r.try_get("state")?,
                    since: r.try_get("since_at")?,
                    alerted_at: r.try_get("alerted_at")?,
                })
            })
            .collect()
    }

    /// Remember that an alert for `state` went out for `key`.
    pub async fn set_health_alert(
        &self,
        key: &str,
        state: &str,
        since: i64,
    ) -> Result<(), DbError> {
        let q = match self.kind() {
            Kind::Sqlite | Kind::Postgres => {
                "INSERT INTO health_alerts (check_key, state, since_at, alerted_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT (check_key) DO UPDATE SET state = excluded.state, \
                 since_at = excluded.since_at, alerted_at = excluded.alerted_at"
            }
            Kind::MySql => {
                "INSERT INTO health_alerts (check_key, state, since_at, alerted_at) VALUES (?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE state = VALUES(state), \
                 since_at = VALUES(since_at), alerted_at = VALUES(alerted_at)"
            }
        };
        sqlx::query(self.sql(q))
            .bind(key)
            .bind(state)
            .bind(since)
            .bind(now_ms())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn clear_health_alert(&self, key: &str) -> Result<(), DbError> {
        sqlx::query(self.sql("DELETE FROM health_alerts WHERE check_key = ?"))
            .bind(key)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// The path jobs a schedule queued at or after `since` (its last run).
    pub async fn schedule_run_summary(
        &self,
        schedule_id: &str,
        since: i64,
    ) -> Result<RunSummary, DbError> {
        let row = sqlx::query(self.sql(
            "SELECT COUNT(*) AS total, \
             COUNT(CASE WHEN status = 'FINISHED' AND verdict = 'ERROR' THEN 1 END) AS failed, \
             COUNT(CASE WHEN status <> 'FINISHED' THEN 1 END) AS active \
             FROM scan_jobs WHERE schedule_id = ? AND kind = 'PATH' AND submitted_at >= ?",
        ))
        .bind(schedule_id)
        .bind(since)
        .fetch_one(self.pool())
        .await?;
        Ok(RunSummary {
            total: row.try_get("total")?,
            failed: row.try_get("failed")?,
            active: row.try_get("active")?,
        })
    }
}

/// A health state change as it was alerted (`health.*` or `eicar.control_failed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthEvent {
    pub at: i64,
    pub event: String,
    pub key: String,
    pub subject: String,
    pub detail: String,
}

impl Db {
    /// Keep one health state change, for the digest and "since your last visit".
    pub async fn record_health_event(&self, e: &HealthEvent) -> Result<(), DbError> {
        let clip = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        sqlx::query(self.sql(
            "INSERT INTO health_events (id, happened_at, event_name, check_key, subject, detail) \
             VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(super::new_id())
        .bind(e.at)
        .bind(clip(&e.event, 64))
        .bind(clip(&e.key, 191))
        .bind(clip(&e.subject, 255))
        .bind(clip(&e.detail, 500))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Health state changes at or after `since`, newest first.
    pub async fn health_events_since(
        &self,
        since: i64,
        limit: i64,
    ) -> Result<Vec<HealthEvent>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT happened_at, event_name, check_key, subject, detail FROM health_events \
             WHERE happened_at >= ? ORDER BY happened_at DESC, id DESC LIMIT ?",
        ))
        .bind(since)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(HealthEvent {
                    at: r.try_get("happened_at")?,
                    event: r.try_get("event_name")?,
                    key: r.try_get("check_key")?,
                    subject: r.try_get("subject")?,
                    detail: r.try_get("detail")?,
                })
            })
            .collect()
    }

    pub async fn prune_health_events(&self, before_ms: i64) -> Result<u64, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM health_events WHERE happened_at < ?"))
            .bind(before_ms)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn alert_state_round_trips() {
        let db = Db::open("sqlite::memory:", 1).await.expect("db");
        db.set_health_alert("clamd:default", "bad", 10)
            .await
            .expect("set");
        db.set_health_alert("clamd:default", "bad", 20)
            .await
            .expect("upsert");
        let all = db.list_health_alerts().await.expect("list");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].since, 20);
        db.clear_health_alert("clamd:default").await.expect("clear");
        assert!(db.list_health_alerts().await.expect("list").is_empty());
        let s = db.schedule_run_summary("none", 0).await.expect("summary");
        assert_eq!(s, RunSummary::default());
    }
}
