//! Stored AIDE and rkhunter runs.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, new_id, now_ms};
use crate::integrity::Report;

#[derive(Debug, Clone)]
pub struct StoredReport {
    pub agent_id: Option<i64>,
    pub report: Report,
    pub received_at: i64,
}

fn from_row(r: &AnyRow) -> Result<StoredReport, DbError> {
    let findings: String = r.try_get("findings_json")?;
    Ok(StoredReport {
        agent_id: r.try_get("agent_id")?,
        received_at: r.try_get("received_at")?,
        report: Report {
            tool: r.try_get("tool")?,
            ran_at: r.try_get("ran_at")?,
            ok: r.try_get::<i64, _>("ok")? != 0,
            summary: r.try_get("summary")?,
            findings: serde_json::from_str(&findings).unwrap_or_default(),
            baseline: None,
        },
    })
}

impl Db {
    /// Store a run unless this host already sent it. True when stored.
    pub async fn add_integrity_report(
        &self,
        agent_id: Option<i64>,
        r: &Report,
    ) -> Result<bool, DbError> {
        let q = match agent_id {
            Some(_) => {
                "SELECT COUNT(*) FROM integrity_reports WHERE agent_id = ? AND tool = ? AND ran_at = ?"
            }
            None => {
                "SELECT COUNT(*) FROM integrity_reports WHERE agent_id IS NULL AND tool = ? AND ran_at = ?"
            }
        };
        let mut c = sqlx::query_scalar::<_, i64>(self.sql(q));
        if let Some(a) = agent_id {
            c = c.bind(a);
        }
        if c.bind(&r.tool)
            .bind(r.ran_at)
            .fetch_one(self.pool())
            .await?
            > 0
        {
            return Ok(false);
        }
        let findings =
            serde_json::to_string(&r.findings).map_err(|e| DbError::Encode(e.to_string()))?;
        sqlx::query(self.sql(
            "INSERT INTO integrity_reports (id, agent_id, tool, ran_at, ok, summary, findings_json, received_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(new_id())
        .bind(agent_id)
        .bind(&r.tool)
        .bind(r.ran_at)
        .bind(i64::from(r.ok))
        .bind(r.summary.chars().take(500).collect::<String>())
        .bind(findings)
        .bind(now_ms())
        .execute(self.pool())
        .await?;
        Ok(true)
    }

    /// One stored run. Findings that can't be read are an error here, never an empty list.
    pub async fn integrity_report(
        &self,
        agent_id: Option<i64>,
        tool: &str,
        ran_at: i64,
    ) -> Result<Option<Report>, DbError> {
        let r = sqlx::query(self.sql(
            "SELECT agent_id, tool, ran_at, ok, summary, findings_json, received_at FROM integrity_reports \
             WHERE COALESCE(agent_id, 0) = ? AND tool = ? AND ran_at = ? LIMIT 1",
        ))
        .bind(agent_id.unwrap_or(0))
        .bind(tool)
        .bind(ran_at)
        .fetch_optional(self.pool())
        .await?;
        let Some(r) = r else { return Ok(None) };
        let raw: String = r.try_get("findings_json")?;
        serde_json::from_str::<Vec<String>>(&raw).map_err(|e| DbError::Encode(e.to_string()))?;
        Ok(Some(from_row(&r)?.report))
    }

    /// The newest run per host and tool.
    pub async fn latest_integrity(&self) -> Result<Vec<StoredReport>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT r.agent_id, r.tool, r.ran_at, r.ok, r.summary, r.findings_json, r.received_at \
             FROM integrity_reports r JOIN (SELECT agent_id, tool, MAX(ran_at) AS m FROM integrity_reports \
             GROUP BY agent_id, tool) x ON x.tool = r.tool AND x.m = r.ran_at \
             AND (x.agent_id = r.agent_id OR (x.agent_id IS NULL AND r.agent_id IS NULL)) \
             ORDER BY r.ran_at DESC",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    /// (tool, ran_at) of the newest runs on one host, so restarts do not repeat alerts.
    pub async fn latest_integrity_runs(
        &self,
        agent_id: Option<i64>,
    ) -> Result<Vec<(String, i64)>, DbError> {
        Ok(self
            .latest_integrity()
            .await?
            .into_iter()
            .filter(|r| r.agent_id == agent_id)
            .map(|r| (r.report.tool, r.report.ran_at))
            .collect())
    }

    /// Recent runs, newest first, for the integrity page.
    pub async fn recent_integrity(&self, limit: i64) -> Result<Vec<StoredReport>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT agent_id, tool, ran_at, ok, summary, findings_json, received_at \
             FROM integrity_reports ORDER BY ran_at DESC LIMIT ?",
        ))
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    /// One host's recent runs, newest first; `None` is this server.
    pub async fn host_integrity(
        &self,
        agent_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<StoredReport>, DbError> {
        let sql = match agent_id {
            Some(_) => {
                "SELECT agent_id, tool, ran_at, ok, summary, findings_json, received_at \
                 FROM integrity_reports WHERE agent_id = ? ORDER BY ran_at DESC LIMIT ?"
            }
            None => {
                "SELECT agent_id, tool, ran_at, ok, summary, findings_json, received_at \
                 FROM integrity_reports WHERE agent_id IS NULL ORDER BY ran_at DESC LIMIT ?"
            }
        };
        let mut q = sqlx::query(self.sql(sql));
        if let Some(a) = agent_id {
            q = q.bind(a);
        }
        let rows = q.bind(limit).fetch_all(self.pool()).await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn prune_integrity(&self, before_ms: i64) -> Result<u64, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM integrity_reports WHERE received_at < ?"))
            .bind(before_ms)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected())
    }

    /// The pinned baseline hash of one host's tool. `agent_id` 0 is this server.
    pub async fn integrity_pin(&self, agent_id: i64, tool: &str) -> Result<Option<Pin>, DbError> {
        let r = sqlx::query(self.sql(
            "SELECT sha256, pinned_at, pinned_by, accept_until, accept_by FROM integrity_baselines \
             WHERE agent_id = ? AND tool = ?",
        ))
        .bind(agent_id)
        .bind(tool)
        .fetch_optional(self.pool())
        .await?;
        r.map(|r| {
            Ok(Pin {
                sha256: r.try_get("sha256")?,
                pinned_at: r.try_get("pinned_at")?,
                pinned_by: r.try_get("pinned_by")?,
                accept_until: r.try_get("accept_until")?,
                accept_by: r.try_get("accept_by")?,
            })
        })
        .transpose()
    }

    /// Every pin, for the Host Checks page.
    pub async fn integrity_pins(&self) -> Result<Vec<(i64, String, Pin)>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT agent_id, tool, sha256, pinned_at, pinned_by, accept_until, accept_by \
             FROM integrity_baselines ORDER BY agent_id, tool",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get("agent_id")?,
                    r.try_get("tool")?,
                    Pin {
                        sha256: r.try_get("sha256")?,
                        pinned_at: r.try_get("pinned_at")?,
                        pinned_by: r.try_get("pinned_by")?,
                        accept_until: r.try_get("accept_until")?,
                        accept_by: r.try_get("accept_by")?,
                    },
                ))
            })
            .collect()
    }

    /// Pin a new hash and close any open acceptance.
    pub async fn set_integrity_pin(
        &self,
        agent_id: i64,
        tool: &str,
        sha256: &str,
        by: Option<&str>,
    ) -> Result<(), DbError> {
        let now = now_ms();
        let r = sqlx::query(self.sql(
            "UPDATE integrity_baselines SET sha256 = ?, pinned_at = ?, pinned_by = ?, accept_until = 0, accept_by = NULL \
             WHERE agent_id = ? AND tool = ?",
        ))
        .bind(sha256)
        .bind(now)
        .bind(by)
        .bind(agent_id)
        .bind(tool)
        .execute(self.pool())
        .await?;
        if r.rows_affected() == 0 {
            sqlx::query(self.sql(
                "INSERT INTO integrity_baselines (agent_id, tool, sha256, pinned_at, pinned_by, accept_until, accept_by) \
                 VALUES (?, ?, ?, ?, ?, 0, NULL)",
            ))
            .bind(agent_id)
            .bind(tool)
            .bind(sha256)
            .bind(now)
            .bind(by)
            .execute(self.pool())
            .await?;
        }
        Ok(())
    }

    /// Let the next new hash from this host's tool replace the pin until `until`.
    /// Does nothing when the tool was never pinned: its first report pins it.
    pub async fn open_integrity_accept(
        &self,
        agent_id: i64,
        tool: &str,
        until: i64,
        by: &str,
    ) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE integrity_baselines SET accept_until = ?, accept_by = ? WHERE agent_id = ? AND tool = ?",
        ))
        .bind(until)
        .bind(by)
        .bind(agent_id)
        .bind(tool)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }
}

impl Db {
    /// The drift state last accepted for a host (`agent_id` 0 is this server), as JSON.
    pub async fn drift_baseline(&self, agent_id: i64) -> Result<Option<String>, DbError> {
        Ok(sqlx::query_scalar::<_, String>(
            self.sql("SELECT items_json FROM drift_baselines WHERE agent_id = ?"),
        )
        .bind(agent_id)
        .fetch_optional(self.pool())
        .await?)
    }

    pub async fn set_drift_baseline(
        &self,
        agent_id: i64,
        items_json: &str,
        by: Option<&str>,
    ) -> Result<(), DbError> {
        let now = now_ms();
        let r = sqlx::query(self.sql(
            "UPDATE drift_baselines SET items_json = ?, accepted_at = ?, accepted_by = ? WHERE agent_id = ?",
        ))
        .bind(items_json)
        .bind(now)
        .bind(by)
        .bind(agent_id)
        .execute(self.pool())
        .await?;
        if r.rows_affected() == 0 {
            sqlx::query(self.sql(
                "INSERT INTO drift_baselines (agent_id, items_json, accepted_at, accepted_by) VALUES (?, ?, ?, ?)",
            ))
            .bind(agent_id)
            .bind(items_json)
            .bind(now)
            .bind(by)
            .execute(self.pool())
            .await?;
        }
        Ok(())
    }
}

/// A host's newest update notes.
#[derive(Debug, Clone)]
pub struct StoredNotes {
    pub ran_at: i64,
    pub notes: crate::update_notes::Notes,
    pub accepted_by: Option<String>,
}

fn notes_row(r: &AnyRow) -> Result<StoredNotes, DbError> {
    let json: String = r.try_get("notes_json")?;
    Ok(StoredNotes {
        ran_at: r.try_get("ran_at")?,
        notes: serde_json::from_str(&json).unwrap_or_default(),
        accepted_by: r.try_get("accepted_by")?,
    })
}

impl Db {
    /// `agent_id` 0 is this server.
    pub async fn update_notes(&self, agent_id: i64) -> Result<Option<StoredNotes>, DbError> {
        let r = sqlx::query(
            self.sql("SELECT ran_at, notes_json, accepted_by FROM update_notes WHERE agent_id = ?"),
        )
        .bind(agent_id)
        .fetch_optional(self.pool())
        .await?;
        r.as_ref().map(notes_row).transpose()
    }

    pub async fn all_update_notes(&self) -> Result<Vec<(i64, StoredNotes)>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT agent_id, ran_at, notes_json, accepted_by FROM update_notes ORDER BY agent_id",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| Ok((r.try_get("agent_id")?, notes_row(r)?)))
            .collect()
    }

    /// Keeps newer notes that are already there; says whether these were stored.
    pub async fn set_update_notes(
        &self,
        agent_id: i64,
        ran_at: i64,
        notes: &crate::update_notes::Notes,
        accepted_by: Option<&str>,
    ) -> Result<bool, DbError> {
        let json = serde_json::to_string(notes).map_err(|e| DbError::Encode(e.to_string()))?;
        let mut tries = 0;
        loop {
            let r = sqlx::query(self.sql(
                "UPDATE update_notes SET ran_at = ?, notes_json = ?, accepted_by = ? WHERE agent_id = ? AND ran_at < ?",
            ))
            .bind(ran_at)
            .bind(&json)
            .bind(accepted_by)
            .bind(agent_id)
            .bind(ran_at)
            .execute(self.pool())
            .await?;
            if r.rows_affected() > 0 {
                return Ok(true);
            }
            if self.update_notes(agent_id).await?.is_some() {
                return Ok(false);
            }
            let r = sqlx::query(self.sql(
                "INSERT INTO update_notes (agent_id, ran_at, notes_json, accepted_by) VALUES (?, ?, ?, ?)",
            ))
            .bind(agent_id)
            .bind(ran_at)
            .bind(&json)
            .bind(accepted_by)
            .execute(self.pool())
            .await;
            match r {
                Ok(_) => return Ok(true),
                // Another check of this host was stored just now: see which one is newer.
                Err(sqlx::Error::Database(e)) if e.is_unique_violation() && tries == 0 => tries = 1,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// A baseline hash held by the server, so the host cannot quietly replace it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub sha256: String,
    pub pinned_at: i64,
    pub pinned_by: Option<String>,
    /// Until when (unix ms) a changed hash is taken as an accepted baseline; 0 when closed.
    pub accept_until: i64,
    pub accept_by: Option<String>,
}
