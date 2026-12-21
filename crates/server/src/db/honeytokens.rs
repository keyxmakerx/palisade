//! Honeytokens and their recorded uses (`agent_id` NULL is this server).

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, new_id, now_ms};

/// Most live honeytokens one host may have.
pub const MAX_PER_HOST: usize = 50;
/// Trip rows kept; older ones are pruned.
pub const MAX_TRIPS: i64 = 5000;

#[derive(Debug, Clone)]
pub struct Honeytoken {
    pub id: String,
    pub agent_id: Option<i64>,
    pub kind: String,
    pub label: String,
    pub lookup: String,
    /// What the admin sees: a token's first characters, the user name or the path.
    pub hint: String,
    pub created_at: i64,
    pub created_by: Option<String>,
    pub revoked_at: Option<i64>,
    pub trips: i64,
    pub last_tripped_at: Option<i64>,
    /// The bait kit it was minted for, if any.
    pub kit_id: Option<String>,
    /// Planted by this decoy service; Palisade makes and retires these itself.
    pub decoy_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Trip {
    pub id: String,
    pub token_id: String,
    pub at: i64,
    pub ip: String,
    pub user_agent: Option<String>,
    pub via: String,
    pub banned_at: Option<i64>,
    pub banned_by: Option<String>,
    pub ban_via: Option<String>,
}

macro_rules! cols {
    () => {
        "id, agent_id, kind, label, lookup, hint, created_at, created_by, revoked_at, trips, last_tripped_at, decoy_id, kit_id"
    };
}
macro_rules! trip_cols {
    () => {
        "id, token_id, at, ip, user_agent, via, banned_at, banned_by, ban_via"
    };
}

fn from_row(r: &AnyRow) -> Result<Honeytoken, DbError> {
    Ok(Honeytoken {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        kind: r.try_get("kind")?,
        label: r.try_get("label")?,
        lookup: r.try_get("lookup")?,
        hint: r.try_get("hint")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        revoked_at: r.try_get("revoked_at")?,
        trips: r.try_get("trips")?,
        last_tripped_at: r.try_get("last_tripped_at")?,
        kit_id: r.try_get("kit_id")?,
        decoy_id: r.try_get("decoy_id")?,
    })
}

fn trip_row(r: &AnyRow) -> Result<Trip, DbError> {
    Ok(Trip {
        id: r.try_get("id")?,
        token_id: r.try_get("token_id")?,
        at: r.try_get("at")?,
        ip: r.try_get("ip")?,
        user_agent: r.try_get("user_agent")?,
        via: r.try_get("via")?,
        banned_at: r.try_get("banned_at")?,
        banned_by: r.try_get("banned_by")?,
        ban_via: r.try_get("ban_via")?,
    })
}

pub struct NewHoneytoken<'a> {
    pub agent_id: Option<i64>,
    pub kind: &'a str,
    pub label: &'a str,
    pub lookup: &'a str,
    pub hint: &'a str,
    pub by: &'a str,
    pub kit_id: Option<&'a str>,
}

impl Db {
    /// Every honeytoken, revoked ones too, newest first.
    pub async fn list_honeytokens(&self) -> Result<Vec<Honeytoken>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM honeytokens ORDER BY created_at DESC"
        )))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn honeytoken(&self, id: &str) -> Result<Option<Honeytoken>, DbError> {
        let row = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM honeytokens WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn add_honeytoken(&self, t: NewHoneytoken<'_>) -> Result<String, DbError> {
        let id = new_id();
        sqlx::query(self.sql(
            "INSERT INTO honeytokens (id, agent_id, kind, label, lookup, hint, created_at, created_by, trips, kit_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        ))
        .bind(&id)
        .bind(t.agent_id)
        .bind(t.kind)
        .bind(t.label)
        .bind(t.lookup)
        .bind(t.hint)
        .bind(now_ms())
        .bind(t.by)
        .bind(t.kit_id)
        .execute(self.pool())
        .await?;
        Ok(id)
    }

    /// A honeytoken a decoy service planted (one of its sign-ins or keys).
    ///
    /// Personas share common user names such as `svc-backup`, and a lookup is
    /// unique. A retired row gives its lookup up (its id takes the place, which
    /// matches nothing). None when a live honeytoken already covers it: a use
    /// still raises the alarm, under that one's label.
    pub async fn add_decoy_honeytoken(
        &self,
        t: NewHoneytoken<'_>,
        decoy_id: &str,
    ) -> Result<Option<String>, DbError> {
        sqlx::query(
            self.sql(
                "UPDATE honeytokens SET lookup = id WHERE lookup = ? AND revoked_at IS NOT NULL",
            ),
        )
        .bind(t.lookup)
        .execute(self.pool())
        .await?;
        let live = sqlx::query(self.sql("SELECT id FROM honeytokens WHERE lookup = ?"))
            .bind(t.lookup)
            .fetch_optional(self.pool())
            .await?;
        if live.is_some() {
            return Ok(None);
        }
        let id = new_id();
        sqlx::query(self.sql(
            "INSERT INTO honeytokens (id, agent_id, kind, label, lookup, hint, created_at, created_by, trips, decoy_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        ))
        .bind(&id)
        .bind(t.agent_id)
        .bind(t.kind)
        .bind(t.label)
        .bind(t.lookup)
        .bind(t.hint)
        .bind(now_ms())
        .bind(t.by)
        .bind(decoy_id)
        .execute(self.pool())
        .await?;
        Ok(Some(id))
    }

    /// Retire every live honeytoken a decoy planted (on reroll or removal).
    pub async fn retire_decoy_honeytokens(&self, decoy_id: &str) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE honeytokens SET revoked_at = ? WHERE decoy_id = ? AND revoked_at IS NULL",
        ))
        .bind(now_ms())
        .bind(decoy_id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// True if a live honeytoken was revoked. Its row stays, so old trips keep their name.
    pub async fn revoke_honeytoken(&self, id: &str) -> Result<bool, DbError> {
        let r = sqlx::query(
            self.sql("UPDATE honeytokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL"),
        )
        .bind(now_ms())
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    /// Record one use and prune the oldest rows past [`MAX_TRIPS`].
    pub async fn add_trip(
        &self,
        token_id: &str,
        ip: &str,
        user_agent: Option<&str>,
        via: &str,
    ) -> Result<String, DbError> {
        let id = new_id();
        let now = now_ms();
        sqlx::query(self.sql(
            "INSERT INTO honeytoken_trips (id, token_id, at, ip, user_agent, via) VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(&id)
        .bind(token_id)
        .bind(now)
        .bind(ip)
        .bind(user_agent)
        .bind(via)
        .execute(self.pool())
        .await?;
        sqlx::query(
            self.sql("UPDATE honeytokens SET trips = trips + 1, last_tripped_at = ? WHERE id = ?"),
        )
        .bind(now)
        .bind(token_id)
        .execute(self.pool())
        .await?;
        let n: i64 = sqlx::query(self.sql("SELECT COUNT(*) AS n FROM honeytoken_trips"))
            .fetch_one(self.pool())
            .await?
            .try_get("n")?;
        if n > MAX_TRIPS {
            // The newest MAX_TRIPS stay; everything at or before the cut-off goes.
            let cut: Option<i64> = sqlx::query(
                self.sql("SELECT at FROM honeytoken_trips ORDER BY at DESC LIMIT 1 OFFSET ?"),
            )
            .bind(MAX_TRIPS)
            .fetch_optional(self.pool())
            .await?
            .map(|r| r.try_get("at"))
            .transpose()?;
            if let Some(cut) = cut {
                sqlx::query(self.sql("DELETE FROM honeytoken_trips WHERE at <= ?"))
                    .bind(cut)
                    .execute(self.pool())
                    .await?;
            }
        }
        Ok(id)
    }

    pub async fn recent_trips(&self, limit: i64) -> Result<Vec<Trip>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            trip_cols!(),
            " FROM honeytoken_trips ORDER BY at DESC LIMIT ?"
        )))
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(trip_row).collect()
    }

    pub async fn trip(&self, id: &str) -> Result<Option<Trip>, DbError> {
        let row = sqlx::query(self.sql(concat!(
            "SELECT ",
            trip_cols!(),
            " FROM honeytoken_trips WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        row.as_ref().map(trip_row).transpose()
    }

    /// Note the ban taken from a trip.
    pub async fn trip_banned(&self, id: &str, by: &str, via: &str) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE honeytoken_trips SET banned_at = ?, banned_by = ?, ban_via = ? WHERE id = ?",
        ))
        .bind(now_ms())
        .bind(by)
        .bind(via)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }
}
