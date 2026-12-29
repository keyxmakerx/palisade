//! Which host a CrowdSec machine is, as an admin set it.

use std::collections::BTreeMap;

use sqlx::Row;

use super::{Db, DbError, now_ms};

/// Longest machine name kept, as in the alerts read from CrowdSec.
pub const MAX_NAME: usize = 128;

impl Db {
    /// Machine name to agent (`None` is this server). A link goes with its host.
    pub async fn crowdsec_hosts(&self) -> Result<BTreeMap<String, Option<i64>>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT c.machine AS machine, h.agent_id AS agent_id FROM crowdsec_hosts c \
             JOIN host_ids h ON h.id = c.host_id WHERE h.agent_id IS NOT NULL",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                let agent: i64 = r.try_get("agent_id")?;
                Ok((r.try_get("machine")?, Some(agent).filter(|a| *a != 0)))
            })
            .collect()
    }

    /// Say which host a machine is, by the host's id; `None` forgets it.
    pub async fn set_crowdsec_host(
        &self,
        machine: &str,
        host_id: Option<&str>,
        by: &str,
    ) -> Result<(), DbError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql("DELETE FROM crowdsec_hosts WHERE machine = ?"))
            .bind(machine)
            .execute(&mut *tx)
            .await?;
        if let Some(id) = host_id {
            sqlx::query(self.sql(
                "INSERT INTO crowdsec_hosts (machine, host_id, created_at, created_by) VALUES (?, ?, ?, ?)",
            ))
            .bind(machine)
            .bind(id)
            .bind(now_ms())
            .bind(by)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
