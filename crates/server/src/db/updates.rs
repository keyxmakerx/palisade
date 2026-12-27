//! The latest pending-updates snapshot of each host (this server and every agent).

use sqlx::Row;

use super::{Db, DbError, Kind};
use crate::updates::Snapshot;

/// One host's latest check.
#[derive(Debug, Clone)]
pub struct Stored {
    /// None: this server.
    pub agent_id: Option<i64>,
    pub snapshot: Snapshot,
    /// When the server received (or made) it, unix ms.
    pub checked_at: i64,
    /// Since when security updates have been waiting without a break, unix ms.
    pub security_since: Option<i64>,
}

impl Stored {
    /// When the package index was last refreshed, unix ms, if known.
    pub fn index_at(&self) -> Option<i64> {
        let age = i64::try_from(self.snapshot.index_age_secs?).ok()?;
        Some(self.checked_at.saturating_sub(age.saturating_mul(1000)))
    }
}

fn key(agent: Option<i64>) -> String {
    agent.map_or_else(|| "server".to_owned(), |id| format!("agent:{id}"))
}

impl Db {
    /// Keep `s` as the host's latest snapshot. Security updates waiting keep their
    /// first-seen time until none are left, so "pending for N days" survives restarts.
    pub async fn store_updates(
        &self,
        agent: Option<i64>,
        s: &Snapshot,
        now: i64,
    ) -> Result<(), DbError> {
        let k = key(agent);
        let before: Option<Option<i64>> = sqlx::query_scalar(
            self.sql("SELECT security_since FROM host_updates WHERE host_key = ?"),
        )
        .bind(&k)
        .fetch_optional(self.pool())
        .await?;
        let since = match (s.state.as_str(), s.security) {
            (crate::updates::OK, Some(n)) if n > 0 => Some(before.flatten().unwrap_or(now)),
            // Not known this time (a failed check): keep the clock running.
            (crate::updates::OK, _) => None,
            _ => before.flatten(),
        };
        let json = serde_json::to_string(s).map_err(|e| DbError::Encode(e.to_string()))?;
        let q = match self.kind() {
            Kind::Sqlite | Kind::Postgres => {
                "INSERT INTO host_updates (host_key, agent_id, snapshot, checked_at, security_since) VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT (host_key) DO UPDATE SET agent_id = excluded.agent_id, snapshot = excluded.snapshot, \
                 checked_at = excluded.checked_at, security_since = excluded.security_since"
            }
            Kind::MySql => {
                "INSERT INTO host_updates (host_key, agent_id, snapshot, checked_at, security_since) VALUES (?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE agent_id = VALUES(agent_id), snapshot = VALUES(snapshot), \
                 checked_at = VALUES(checked_at), security_since = VALUES(security_since)"
            }
        };
        sqlx::query(self.sql(q))
            .bind(&k)
            .bind(agent)
            .bind(json)
            .bind(now)
            .bind(since)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// One host's latest snapshot. One that can't be read is an error, not "none".
    pub async fn host_updates(&self, agent: Option<i64>) -> Result<Option<Stored>, DbError> {
        let r = sqlx::query(self.sql(
            "SELECT snapshot, checked_at, security_since FROM host_updates WHERE host_key = ?",
        ))
        .bind(key(agent))
        .fetch_optional(self.pool())
        .await?;
        let Some(r) = r else { return Ok(None) };
        let raw: String = r.try_get("snapshot")?;
        Ok(Some(Stored {
            agent_id: agent,
            snapshot: serde_json::from_str(&raw).map_err(|e| DbError::Encode(e.to_string()))?,
            checked_at: r.try_get("checked_at")?,
            security_since: r.try_get("security_since")?,
        }))
    }

    /// Every host's latest snapshot; rows that no longer parse are skipped.
    pub async fn list_updates(&self) -> Result<Vec<Stored>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT agent_id, snapshot, checked_at, security_since FROM host_updates ORDER BY host_key",
        ))
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let raw: String = r.try_get("snapshot")?;
            let Ok(snapshot) = serde_json::from_str::<Snapshot>(&raw) else {
                continue;
            };
            out.push(Stored {
                agent_id: r.try_get("agent_id")?,
                snapshot,
                checked_at: r.try_get("checked_at")?,
                security_since: r.try_get("security_since")?,
            });
        }
        Ok(out)
    }
}
