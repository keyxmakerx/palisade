//! Browser sessions. Only the SHA-256 of the cookie value is stored.

use sqlx::Row;

use super::{Db, DbError, now_ms};
use crate::auth::token::{hash_secret, random_secret};
use crate::db::users::User;

#[derive(Debug, Clone)]
pub struct Session {
    pub id_hash: String,
    pub user_id: String,
    pub csrf_token: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    /// UI language for this request; set by the web layer, not stored.
    pub lang: &'static str,
    /// Detections this user has not seen yet; set by the web layer, not stored.
    pub new_detections: i64,
}

/// One of a user's sign-ins, for the Account page.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id_hash: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl Db {
    /// Returns the raw cookie value; it is never stored.
    pub async fn create_session(
        &self,
        user_id: &str,
        ttl_ms: i64,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(String, Session), DbError> {
        let raw = random_secret();
        let now = now_ms();
        let s = Session {
            id_hash: hash_secret(&raw),
            user_id: user_id.to_owned(),
            csrf_token: random_secret(),
            created_at: now,
            last_seen_at: now,
            expires_at: now.saturating_add(ttl_ms),
            lang: "en",
            new_detections: 0,
        };
        let ua: Option<String> = user_agent.map(|u| u.chars().take(255).collect());
        sqlx::query(self.sql(
            "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&s.id_hash)
        .bind(&s.user_id)
        .bind(&s.csrf_token)
        .bind(s.created_at)
        .bind(s.last_seen_at)
        .bind(s.expires_at)
        .bind(ip)
        .bind(ua)
        .execute(self.pool())
        .await?;
        Ok((raw, s))
    }

    /// Valid, unexpired, not idle, and the user is still enabled.
    pub async fn session_user(
        &self,
        raw: &str,
        idle_ms: i64,
        touch: bool,
    ) -> Result<Option<(Session, User)>, DbError> {
        let now = now_ms();
        let id_hash = hash_secret(raw);
        let row = sqlx::query(self.sql(
            "SELECT s.user_id, s.csrf_token, s.created_at, s.last_seen_at, s.expires_at \
             FROM sessions s WHERE s.id_hash = ?",
        ))
        .bind(&id_hash)
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else { return Ok(None) };
        let s = Session {
            id_hash,
            user_id: row.try_get("user_id")?,
            csrf_token: row.try_get("csrf_token")?,
            created_at: row.try_get("created_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            expires_at: row.try_get("expires_at")?,
            lang: "en",
            new_detections: 0,
        };
        if s.expires_at <= now || now.saturating_sub(s.last_seen_at) > idle_ms {
            self.delete_session_by_hash(&s.id_hash).await?;
            return Ok(None);
        }
        let Some(user) = self.user_by_id(&s.user_id).await? else {
            return Ok(None);
        };
        if !user.enabled {
            self.delete_session_by_hash(&s.id_hash).await?;
            return Ok(None);
        }
        // At most one write a minute per session. Background refreshes pass
        // `touch = false` so an open tab still reaches the idle limit.
        if touch && now - s.last_seen_at > 60_000 {
            sqlx::query(self.sql("UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?"))
                .bind(now)
                .bind(&s.id_hash)
                .execute(self.pool())
                .await?;
        }
        Ok(Some((s, user)))
    }

    pub async fn delete_session(&self, raw: &str) -> Result<(), DbError> {
        self.delete_session_by_hash(&hash_secret(raw)).await
    }

    pub async fn delete_session_by_hash(&self, id_hash: &str) -> Result<(), DbError> {
        sqlx::query(self.sql("DELETE FROM sessions WHERE id_hash = ?"))
            .bind(id_hash)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// End sessions no later than a shortened limit allows: `local_ms` after
    /// sign-in, or `external_ms` for SSO and LDAP users. Never extends one.
    pub async fn cap_sessions(&self, local_ms: i64, external_ms: i64) -> Result<(), DbError> {
        for (q, ms) in [
            (
                "UPDATE sessions SET expires_at = created_at + ? WHERE expires_at > created_at + ? \
                 AND user_id IN (SELECT id FROM users WHERE password_hash <> ?)",
                local_ms,
            ),
            (
                "UPDATE sessions SET expires_at = created_at + ? WHERE expires_at > created_at + ? \
                 AND user_id IN (SELECT id FROM users WHERE password_hash = ?)",
                external_ms,
            ),
        ] {
            sqlx::query(self.sql(q))
                .bind(ms)
                .bind(ms)
                .bind(super::users::NO_PASSWORD)
                .execute(self.pool())
                .await?;
        }
        Ok(())
    }

    pub async fn delete_user_sessions(&self, user_id: &str) -> Result<u64, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM sessions WHERE user_id = ?"))
            .bind(user_id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected())
    }

    /// This user's sessions that still work, most recently used first.
    pub async fn list_user_sessions(
        &self,
        user_id: &str,
        idle_ms: i64,
    ) -> Result<Vec<SessionInfo>, DbError> {
        let now = now_ms();
        let rows = sqlx::query(self.sql(
            "SELECT id_hash, created_at, last_seen_at, ip, user_agent FROM sessions \
             WHERE user_id = ? AND expires_at > ? AND last_seen_at >= ? \
             ORDER BY last_seen_at DESC, created_at DESC",
        ))
        .bind(user_id)
        .bind(now)
        .bind(now.saturating_sub(idle_ms))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(SessionInfo {
                    id_hash: r.try_get("id_hash")?,
                    created_at: r.try_get("created_at")?,
                    last_seen_at: r.try_get("last_seen_at")?,
                    ip: r.try_get("ip")?,
                    user_agent: r.try_get("user_agent")?,
                })
            })
            .collect()
    }

    /// End every session of this user except `keep` (an id hash).
    pub async fn delete_other_sessions(&self, user_id: &str, keep: &str) -> Result<u64, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?"))
            .bind(user_id)
            .bind(keep)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected())
    }

    pub async fn purge_expired_sessions(&self, idle_ms: i64) -> Result<u64, DbError> {
        let now = now_ms();
        let r =
            sqlx::query(self.sql("DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at < ?"))
                .bind(now)
                .bind(now.saturating_sub(idle_ms))
                .execute(self.pool())
                .await?;
        Ok(r.rows_affected())
    }
}
