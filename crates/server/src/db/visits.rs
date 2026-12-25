//! "Since your last visit": when each user was last seen, and where their
//! current visit's comparison starts. Writes are throttled by the caller and
//! again by the UPDATE's own condition, so several instances write rarely too.

use sqlx::Row;

use super::{Db, DbError};

/// A user's visit times (unix ms).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Visit {
    /// Last time the user was seen (at most `throttle` old while active).
    pub seen_at: Option<i64>,
    /// The end of the previous visit: what the panel compares against. None
    /// on a first visit or once the panel was dismissed.
    pub prev_at: Option<i64>,
}

impl Db {
    pub async fn visit(&self, user_id: &str) -> Result<Visit, DbError> {
        let row =
            sqlx::query(self.sql("SELECT visit_seen_at, visit_prev_at FROM users WHERE id = ?"))
                .bind(user_id)
                .fetch_optional(self.pool())
                .await?;
        Ok(match row {
            Some(r) => Visit {
                seen_at: r.try_get("visit_seen_at")?,
                prev_at: r.try_get("visit_prev_at")?,
            },
            None => Visit::default(),
        })
    }

    /// Record that the user is here at `now`. Nothing is written when they were
    /// seen less than `throttle_ms` ago. After a gap of `gap_ms` or more a new
    /// visit starts, and the previous one's end becomes the comparison point.
    /// True when a row was written.
    pub async fn touch_visit(
        &self,
        user_id: &str,
        now: i64,
        gap_ms: i64,
        throttle_ms: i64,
    ) -> Result<bool, DbError> {
        // visit_prev_at is assigned first: MySQL reads columns already set in the same UPDATE.
        let r = sqlx::query(self.sql(
            "UPDATE users SET visit_prev_at = CASE WHEN visit_seen_at IS NOT NULL AND visit_seen_at <= ? \
             THEN visit_seen_at ELSE visit_prev_at END, visit_seen_at = ? \
             WHERE id = ? AND (visit_seen_at IS NULL OR visit_seen_at <= ?)",
        ))
        .bind(now.saturating_sub(gap_ms))
        .bind(now)
        .bind(user_id)
        .bind(now.saturating_sub(throttle_ms))
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    /// Detections recorded since this user last opened the Detections page that
    /// nobody has triaged, counted up to `cap`. By id, so a late report from an agent counts too.
    pub async fn new_detections(&self, user_id: &str, cap: i64) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(self.sql(
            "SELECT COUNT(*) FROM (SELECT id FROM detections WHERE triage IS NULL AND id > \
             (SELECT COALESCE(MAX(detections_seen_id), 0) FROM users WHERE id = ?) LIMIT ?) n",
        ))
        .bind(user_id)
        .bind(cap)
        .fetch_one(self.pool())
        .await?)
    }

    /// Note that this user has opened the Detections page.
    pub async fn mark_detections_seen(&self, user_id: &str) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE users SET detections_seen_id = (SELECT COALESCE(MAX(id), 0) FROM detections) WHERE id = ?",
        ))
        .bind(user_id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Hide the panel until the next visit.
    pub async fn dismiss_visit(&self, user_id: &str) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE users SET visit_prev_at = NULL WHERE id = ?"))
            .bind(user_id)
            .execute(self.pool())
            .await?;
        Ok(())
    }
}
