//! Bait kits: a folder of generated files on one host (`agent_id` NULL is this server).
//! The files are canaries with `kit_id` set; their honeytokens carry the same `kit_id`.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, new_id, now_ms};

/// Most kits one host may have.
pub const MAX_PER_HOST: usize = 10;

#[derive(Debug, Clone)]
pub struct BaitKit {
    pub id: String,
    pub agent_id: Option<i64>,
    pub dir: String,
    pub created_at: i64,
    pub created_by: Option<String>,
}

fn from_row(r: &AnyRow) -> Result<BaitKit, DbError> {
    Ok(BaitKit {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        dir: r.try_get("dir")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
    })
}

impl Db {
    pub async fn list_bait_kits(&self) -> Result<Vec<BaitKit>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT id, agent_id, dir, created_at, created_by FROM bait_kits ORDER BY created_at DESC",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn bait_kit(&self, id: &str) -> Result<Option<BaitKit>, DbError> {
        let row =
            sqlx::query(self.sql(
                "SELECT id, agent_id, dir, created_at, created_by FROM bait_kits WHERE id = ?",
            ))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn add_bait_kit(
        &self,
        agent_id: Option<i64>,
        dir: &str,
        by: &str,
    ) -> Result<String, DbError> {
        let id = new_id();
        sqlx::query(self.sql(
            "INSERT INTO bait_kits (id, agent_id, dir, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
        ))
        .bind(&id)
        .bind(agent_id)
        .bind(dir)
        .bind(now_ms())
        .bind(by)
        .execute(self.pool())
        .await?;
        Ok(id)
    }

    /// Retire a kit: its files stop being watched and its honeytokens are revoked
    /// (their rows stay, so old trips keep their names). True if the kit existed.
    pub async fn retire_bait_kit(&self, id: &str) -> Result<bool, DbError> {
        sqlx::query(self.sql("DELETE FROM canaries WHERE kit_id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        sqlx::query(
            self.sql(
                "UPDATE honeytokens SET revoked_at = ? WHERE kit_id = ? AND revoked_at IS NULL",
            ),
        )
        .bind(now_ms())
        .bind(id)
        .execute(self.pool())
        .await?;
        let r = sqlx::query(self.sql("DELETE FROM bait_kits WHERE id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }
}
