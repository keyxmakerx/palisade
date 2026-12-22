//! The response engine's decisions, protected list and state (migration 0021).

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, new_id, now_ms};
use crate::agent::autoblock::Autoblock;
use crate::banset::Net;

/// Decision rows kept; older ones are pruned.
pub const MAX_DECISIONS: i64 = 20_000;
/// Operator protected entries allowed.
pub const MAX_PROTECTED: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub id: String,
    pub at: i64,
    /// honeytoken, decoy or manual.
    pub source: String,
    /// The honeytoken trip or decoy event it came from.
    pub source_id: Option<String>,
    pub decoy_id: Option<String>,
    pub label: Option<String>,
    pub ip: String,
    pub tier: i64,
    /// What the policy asked for: alert, button, local or fleet.
    pub planned: String,
    /// What it ended as after the guards and caps.
    pub action: String,
    /// simulate, live or manual.
    pub mode: String,
    /// simulated, applied, widened (an earlier block went fleet-wide), alert, button, refused, capped or failed.
    pub outcome: String,
    pub reason: Option<String>,
    pub secs: i64,
    pub expires_at: Option<i64>,
    /// nft, crowdsec or both.
    pub via: Option<String>,
    pub decided_by: Option<String>,
    pub undone_at: Option<i64>,
    pub undone_by: Option<String>,
    /// What an automatic block covers, when wider than `ip`: an IPv6 /64.
    pub scope: Option<String>,
    /// The host whose decoy tripped; None is this server.
    pub agent_id: Option<i64>,
}

impl Decision {
    /// What this decision blocks: its scope, or the address alone.
    pub fn net(&self) -> Option<Net> {
        Net::parse(self.scope.as_deref().unwrap_or(&self.ip))
    }

    /// Whether an agent on `agent_id`, whose own AUTOBLOCK is `accepts`, gets this block.
    /// Only the engine's live blocks go out: a tier's `local` to the tripped host, `fleet` to all.
    pub fn for_agent(&self, agent_id: i64, accepts: Autoblock) -> bool {
        // An admin's own ban goes out only once the engine took it fleet-wide.
        (self.mode == "live" || (self.mode == "manual" && self.action == "fleet"))
            && self.outcome == "applied"
            && match (self.action.as_str(), accepts) {
                (_, Autoblock::Off) => false,
                ("fleet", Autoblock::Fleet) => true,
                ("local" | "fleet", _) => self.agent_id == Some(agent_id),
                _ => false,
            }
    }

    /// A block that is (or in simulate would be) in force now.
    pub fn active(&self, now: i64) -> bool {
        matches!(self.outcome.as_str(), "applied" | "simulated")
            && self.undone_at.is_none()
            && self.expires_at.is_some_and(|e| e > now)
    }
}

/// A decision before it is stored.
#[derive(Debug, Clone, Default)]
pub struct NewDecision<'a> {
    pub source: &'a str,
    pub source_id: Option<&'a str>,
    pub decoy_id: Option<&'a str>,
    pub label: Option<&'a str>,
    pub ip: &'a str,
    pub tier: i64,
    pub planned: &'a str,
    pub action: &'a str,
    pub mode: &'a str,
    pub outcome: &'a str,
    pub reason: Option<&'a str>,
    pub secs: i64,
    pub via: Option<&'a str>,
    pub decided_by: Option<&'a str>,
    /// Set when the block is wider than `ip`.
    pub scope: Option<&'a str>,
    pub agent_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub id: String,
    pub cidr: String,
    pub note: String,
    pub created_at: i64,
    pub created_by: Option<String>,
    pub expires_at: Option<i64>,
}

macro_rules! cols {
    () => {
        "id, at, source, source_id, decoy_id, label, ip, tier, planned, action, mode, outcome, reason, secs, expires_at, via, decided_by, undone_at, undone_by, scope, agent_id"
    };
}

fn row(r: &AnyRow) -> Result<Decision, DbError> {
    Ok(Decision {
        id: r.try_get("id")?,
        at: r.try_get("at")?,
        source: r.try_get("source")?,
        source_id: r.try_get("source_id")?,
        decoy_id: r.try_get("decoy_id")?,
        label: r.try_get("label")?,
        ip: r.try_get("ip")?,
        tier: r.try_get("tier")?,
        planned: r.try_get("planned")?,
        action: r.try_get("action")?,
        mode: r.try_get("mode")?,
        outcome: r.try_get("outcome")?,
        reason: r.try_get("reason")?,
        secs: r.try_get("secs")?,
        expires_at: r.try_get("expires_at")?,
        via: r.try_get("via")?,
        decided_by: r.try_get("decided_by")?,
        undone_at: r.try_get("undone_at")?,
        undone_by: r.try_get("undone_by")?,
        scope: r.try_get("scope")?,
        agent_id: r.try_get("agent_id")?,
    })
}

impl Db {
    /// Store one decision and prune the oldest past [`MAX_DECISIONS`].
    pub async fn add_decision(&self, d: NewDecision<'_>) -> Result<String, DbError> {
        let id = new_id();
        let now = now_ms();
        let expires = (d.secs > 0 && matches!(d.outcome, "applied" | "simulated"))
            .then(|| now + d.secs * 1000);
        sqlx::query(self.sql(
            "INSERT INTO response_decisions (id, at, source, source_id, decoy_id, label, ip, tier, planned, action, mode, outcome, reason, secs, expires_at, via, decided_by, scope, agent_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&id)
        .bind(now)
        .bind(d.source)
        .bind(d.source_id)
        .bind(d.decoy_id)
        .bind(d.label)
        .bind(d.ip)
        .bind(d.tier)
        .bind(d.planned)
        .bind(d.action)
        .bind(d.mode)
        .bind(d.outcome)
        .bind(d.reason)
        .bind(d.secs)
        .bind(expires)
        .bind(d.via)
        .bind(d.decided_by)
        .bind(d.scope)
        .bind(d.agent_id)
        .execute(self.pool())
        .await?;
        // The row is stored: a failed clean-up must not read as a decision that was not.
        if let Err(e) = self.prune_decisions(now).await {
            tracing::warn!(event = "response.prune_failed", error = %e, "old decisions could not be pruned");
        }
        Ok(id)
    }

    async fn prune_decisions(&self, now: i64) -> Result<(), DbError> {
        let n: i64 = sqlx::query(self.sql("SELECT COUNT(*) AS n FROM response_decisions"))
            .fetch_one(self.pool())
            .await?
            .try_get("n")?;
        if n > MAX_DECISIONS {
            let cut: Option<i64> = sqlx::query(
                self.sql("SELECT at FROM response_decisions ORDER BY at DESC LIMIT 1 OFFSET ?"),
            )
            .bind(MAX_DECISIONS)
            .fetch_optional(self.pool())
            .await?
            .map(|r| r.try_get("at"))
            .transpose()?;
            if let Some(cut) = cut {
                // Never prune a block that is still in force: undo needs its row.
                sqlx::query(self.sql(
                    "DELETE FROM response_decisions WHERE at <= ? AND (expires_at IS NULL OR expires_at <= ?)",
                ))
                .bind(cut)
                .bind(now)
                .execute(self.pool())
                .await?;
            }
        }
        Ok(())
    }

    /// Mark a block in force as fleet-wide. False if it ended or was undone.
    pub async fn widen_decision(&self, id: &str, via: Option<&str>) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE response_decisions SET action = 'fleet', via = ? WHERE id = ? AND undone_at IS NULL AND expires_at > ?",
        ))
        .bind(via)
        .bind(id)
        .bind(now_ms())
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn decision(&self, id: &str) -> Result<Option<Decision>, DbError> {
        let r = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM response_decisions WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        r.as_ref().map(row).transpose()
    }

    pub async fn recent_decisions(&self, limit: i64) -> Result<Vec<Decision>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM response_decisions ORDER BY at DESC LIMIT ?"
        )))
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(row).collect()
    }

    /// Blocks (applied or simulated) and local ones taken fleet-wide, made at or after `since`, newest first (at most 5000).
    pub async fn blocks_since(&self, since: i64) -> Result<Vec<Decision>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM response_decisions WHERE at >= ? AND outcome IN ('applied', 'simulated', 'widened') ORDER BY at DESC LIMIT 5000"
        )))
        .bind(since)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(row).collect()
    }

    /// Blocks (applied or simulated) still in force at `now`.
    pub async fn active_decisions(&self, now: i64) -> Result<Vec<Decision>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM response_decisions WHERE expires_at > ? AND undone_at IS NULL AND outcome IN ('applied', 'simulated') ORDER BY at DESC LIMIT 5000"
        )))
        .bind(now)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(row).collect()
    }

    /// Earlier blocks on one address (or its whole `scope`) since `since`, for the repeat-offender ladder.
    pub async fn decisions_for(
        &self,
        ip: &str,
        scope: &str,
        since: i64,
    ) -> Result<Vec<Decision>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM response_decisions WHERE (ip = ? OR scope = ?) AND at >= ? ORDER BY at DESC LIMIT 200"
        )))
        .bind(ip)
        .bind(scope)
        .bind(since)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(row).collect()
    }

    /// Mark a decision undone. False if it already was.
    pub async fn undo_decision(&self, id: &str, by: &str) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE response_decisions SET undone_at = ?, undone_by = ? WHERE id = ? AND undone_at IS NULL",
        ))
        .bind(now_ms())
        .bind(by)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    /// A button decision that an admin then took with the passkey: one address, on this server.
    pub async fn decision_banned(
        &self,
        id: &str,
        by: &str,
        via: &str,
        secs: i64,
    ) -> Result<bool, DbError> {
        let now = now_ms();
        let r = sqlx::query(self.sql(
            "UPDATE response_decisions SET outcome = 'applied', mode = 'manual', via = ?, decided_by = ?, secs = ?, expires_at = ?, scope = NULL WHERE id = ?",
        ))
        .bind(via)
        .bind(by)
        .bind(secs)
        .bind(now + secs * 1000)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    // ---- protected list ----

    pub async fn list_protected(&self) -> Result<Vec<Protected>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT id, cidr, note, created_at, created_by, expires_at FROM response_protected ORDER BY created_at",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(Protected {
                    id: r.try_get("id")?,
                    cidr: r.try_get("cidr")?,
                    note: r.try_get("note")?,
                    created_at: r.try_get("created_at")?,
                    created_by: r.try_get("created_by")?,
                    expires_at: r.try_get("expires_at")?,
                })
            })
            .collect()
    }

    pub async fn add_protected(
        &self,
        cidr: &str,
        note: &str,
        by: &str,
        expires_at: Option<i64>,
    ) -> Result<String, DbError> {
        let id = new_id();
        sqlx::query(self.sql(
            "INSERT INTO response_protected (id, cidr, note, created_at, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(&id)
        .bind(cidr)
        .bind(note)
        .bind(now_ms())
        .bind(by)
        .bind(expires_at)
        .execute(self.pool())
        .await?;
        Ok(id)
    }

    pub async fn remove_protected(&self, id: &str) -> Result<Option<Protected>, DbError> {
        let all = self.list_protected().await?;
        let Some(p) = all.into_iter().find(|p| p.id == id) else {
            return Ok(None);
        };
        sqlx::query(self.sql("DELETE FROM response_protected WHERE id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(Some(p))
    }

    // ---- state ----

    pub async fn response_state(&self, name: &str) -> Result<Option<String>, DbError> {
        let v = sqlx::query_scalar::<_, String>(
            self.sql("SELECT value FROM response_state WHERE name = ?"),
        )
        .bind(name)
        .fetch_optional(self.pool())
        .await?;
        Ok(v)
    }

    pub async fn set_response_state(
        &self,
        name: &str,
        value: &str,
        by: Option<&str>,
    ) -> Result<(), DbError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql("DELETE FROM response_state WHERE name = ?"))
            .bind(name)
            .execute(&mut *tx)
            .await?;
        sqlx::query(self.sql(
            "INSERT INTO response_state (name, value, updated_at, updated_by) VALUES (?, ?, ?, ?)",
        ))
        .bind(name)
        .bind(value)
        .bind(now_ms())
        .bind(by)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Addresses an admin used in a session or sign-in at or after `since`.
    pub async fn admin_ips_since(&self, since: i64) -> Result<Vec<String>, DbError> {
        let mut out: Vec<String> = sqlx::query_scalar::<_, Option<String>>(self.sql(
            "SELECT s.ip FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE u.role = 'ADMIN' AND s.last_seen_at >= ? LIMIT 1000",
        ))
        .bind(since)
        .fetch_all(self.pool())
        .await?
        .into_iter()
        .flatten()
        .collect();
        let signed: Vec<Option<String>> = sqlx::query_scalar(self.sql(
            "SELECT a.ip FROM audit_events a JOIN users u ON u.username = a.username \
             WHERE a.action IN ('LOGIN', 'LOGIN_2FA') AND a.outcome = 'OK' AND u.role = 'ADMIN' AND a.at >= ? LIMIT 1000",
        ))
        .bind(since)
        .fetch_all(self.pool())
        .await?;
        out.extend(signed.into_iter().flatten());
        out.sort();
        out.dedup();
        Ok(out)
    }
}
