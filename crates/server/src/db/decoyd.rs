//! Decoy services (decoyd containers) and what visitors did on them.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, Kind, new_id, now_ms};
use crate::auth::token::{hash_secret, random_secret};

pub const SECRET_PREFIX: &str = palisade_decoy::proto::TOKEN_PREFIX;
/// Most decoy services; each one is a container someone has to look after.
pub const MAX_SERVICES: usize = 20;
/// Event rows kept; older ones are pruned.
pub const MAX_EVENTS: i64 = 5000;

/// A decoy's status report, as stored by [`Db::decoy_seen`].
pub struct Seen<'a> {
    pub version: &'a str,
    pub kernel: &'a str,
    pub runtime: &'a str,
    pub served: i64,
    pub hidden: i64,
    pub no_gateway: bool,
}

/// Maze rows older than this are pruned.
pub const MAZE_KEEP_MS: i64 = 90 * 86_400_000;

/// Time burned in the maze for one hour (summed over decoys when read back).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MazeHour {
    /// Start of the UTC hour, ms.
    pub hour: i64,
    pub burned_ms: i64,
    pub pages: i64,
    pub visitors: i64,
}

#[derive(Debug, Clone)]
pub struct DecoyService {
    pub id: String,
    pub name: String,
    pub agent_id: Option<i64>,
    pub prefix: String,
    pub seed_sealed: String,
    pub enabled: bool,
    /// "lan" or "internet".
    pub exposure: String,
    pub internet_by: Option<String>,
    pub created_at: i64,
    pub created_by: Option<String>,
    pub last_seen_at: Option<i64>,
    pub last_ip: Option<String>,
    pub version: Option<String>,
    pub kernel: Option<String>,
    pub runtime: Option<String>,
    pub served: i64,
    /// LAN-only connections refused since the decoy started because the source was hidden.
    pub hidden: i64,
    /// LAN mode with no default route seen inside the container.
    pub no_gateway: bool,
    pub preflight_json: Option<String>,
    pub preflight_at: Option<i64>,
    pub verdict: Option<String>,
    pub override_by: Option<String>,
    pub override_at: Option<i64>,
    /// Serve the puzzle (migration 0022).
    pub puzzle: bool,
    /// Context bomb: "off", "stop" (the built-in notice) or "custom" (`bomb_text`).
    pub bomb: String,
    pub bomb_text: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecoyEvent {
    pub id: String,
    pub decoy_id: String,
    pub at: i64,
    pub ip: String,
    pub face: String,
    pub strength: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub user_agent: Option<String>,
    pub detail: Option<String>,
    pub tags: Option<String>,
}

macro_rules! cols {
    () => {
        "id, name, agent_id, prefix, seed_sealed, enabled, exposure, internet_by, created_at, created_by, \
         last_seen_at, last_ip, version, kernel, runtime, served, hidden, preflight_json, preflight_at, verdict, \
         override_by, override_at, no_gateway, puzzle, bomb, bomb_text"
    };
}
macro_rules! event_cols {
    () => {
        "id, decoy_id, at, ip, face, strength, method, path, user_agent, detail, tags"
    };
}

fn from_row(r: &AnyRow) -> Result<DecoyService, DbError> {
    Ok(DecoyService {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        agent_id: r.try_get("agent_id")?,
        prefix: r.try_get("prefix")?,
        seed_sealed: r.try_get("seed_sealed")?,
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        exposure: r.try_get("exposure")?,
        internet_by: r.try_get("internet_by")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        last_seen_at: r.try_get("last_seen_at")?,
        last_ip: r.try_get("last_ip")?,
        version: r.try_get("version")?,
        kernel: r.try_get("kernel")?,
        runtime: r.try_get("runtime")?,
        served: r.try_get("served")?,
        hidden: r.try_get("hidden")?,
        no_gateway: r.try_get::<i64, _>("no_gateway")? != 0,
        preflight_json: r.try_get("preflight_json")?,
        preflight_at: r.try_get("preflight_at")?,
        verdict: r.try_get("verdict")?,
        override_by: r.try_get("override_by")?,
        override_at: r.try_get("override_at")?,
        puzzle: r.try_get::<i64, _>("puzzle")? != 0,
        bomb: r.try_get("bomb")?,
        bomb_text: r.try_get("bomb_text")?,
    })
}

fn event_row(r: &AnyRow) -> Result<DecoyEvent, DbError> {
    Ok(DecoyEvent {
        id: r.try_get("id")?,
        decoy_id: r.try_get("decoy_id")?,
        at: r.try_get("at")?,
        ip: r.try_get("ip")?,
        face: r.try_get("face")?,
        strength: r.try_get("strength")?,
        method: r.try_get("method")?,
        path: r.try_get("path")?,
        user_agent: r.try_get("user_agent")?,
        detail: r.try_get("detail")?,
        tags: r.try_get("tags")?,
    })
}

pub struct NewEvent<'a> {
    pub decoy_id: &'a str,
    pub ip: &'a str,
    pub face: &'a str,
    pub strength: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub user_agent: &'a str,
    pub detail: &'a str,
    pub tags: &'a str,
}

/// The token's first characters, as the page shows them.
pub fn token_prefix(secret: &str) -> String {
    secret.chars().take(SECRET_PREFIX.len() + 4).collect()
}

impl Db {
    pub async fn list_decoy_services(&self) -> Result<Vec<DecoyService>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM decoy_services ORDER BY created_at"
        )))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn decoy_service(&self, id: &str) -> Result<Option<DecoyService>, DbError> {
        let row = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM decoy_services WHERE id = ?"
        )))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn decoy_by_secret(&self, secret: &str) -> Result<Option<DecoyService>, DbError> {
        let row = sqlx::query(self.sql(concat!(
            "SELECT ",
            cols!(),
            " FROM decoy_services WHERE token_hash = ?"
        )))
        .bind(hash_secret(secret))
        .fetch_optional(self.pool())
        .await?;
        row.as_ref().map(from_row).transpose()
    }

    /// Add a decoy service, off and LAN-only. The token is returned once; only its hash is kept.
    pub async fn create_decoy_service(
        &self,
        id: &str,
        name: &str,
        agent_id: Option<i64>,
        seed_sealed: &str,
        by: &str,
    ) -> Result<String, DbError> {
        let secret = format!("{SECRET_PREFIX}{}", random_secret());
        sqlx::query(self.sql(
            "INSERT INTO decoy_services (id, name, agent_id, token_hash, prefix, seed_sealed, enabled, exposure, created_at, created_by, served) \
             VALUES (?, ?, ?, ?, ?, ?, 0, 'lan', ?, ?, 0)",
        ))
        .bind(id)
        .bind(name)
        .bind(agent_id)
        .bind(hash_secret(&secret))
        .bind(token_prefix(&secret))
        .bind(seed_sealed)
        .bind(now_ms())
        .bind(by)
        .execute(self.pool())
        .await?;
        Ok(secret)
    }

    /// A new token for a decoy; the old one stops working at once.
    pub async fn rotate_decoy_token(&self, id: &str) -> Result<String, DbError> {
        let secret = format!("{SECRET_PREFIX}{}", random_secret());
        sqlx::query(self.sql("UPDATE decoy_services SET token_hash = ?, prefix = ? WHERE id = ?"))
            .bind(hash_secret(&secret))
            .bind(token_prefix(&secret))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(secret)
    }

    pub async fn set_decoy_enabled(&self, id: &str, on: bool) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE decoy_services SET enabled = ? WHERE id = ?"))
            .bind(i64::from(on))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// "lan", or "internet" with who allowed it (after a passkey).
    pub async fn set_decoy_exposure(
        &self,
        id: &str,
        exposure: &str,
        by: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query(
            self.sql("UPDATE decoy_services SET exposure = ?, internet_by = ? WHERE id = ?"),
        )
        .bind(exposure)
        .bind(by)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_decoy_puzzle(&self, id: &str, on: bool) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE decoy_services SET puzzle = ? WHERE id = ?"))
            .bind(i64::from(on))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// The context bomb: "off", "stop" or "custom" with its text.
    pub async fn set_decoy_bomb(
        &self,
        id: &str,
        mode: &str,
        text: Option<&str>,
    ) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE decoy_services SET bomb = ?, bomb_text = ? WHERE id = ?"))
            .bind(mode)
            .bind(text)
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn set_decoy_seed(&self, id: &str, seed_sealed: &str) -> Result<(), DbError> {
        sqlx::query(self.sql("UPDATE decoy_services SET seed_sealed = ? WHERE id = ?"))
            .bind(seed_sealed)
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// An admin ran the decoy against a Not advised verdict (passkey); None clears it.
    pub async fn set_decoy_override(&self, id: &str, by: Option<&str>) -> Result<(), DbError> {
        sqlx::query(
            self.sql("UPDATE decoy_services SET override_by = ?, override_at = ? WHERE id = ?"),
        )
        .bind(by)
        .bind(by.map(|_| now_ms()))
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// What the decoy said about itself on its last config call.
    pub async fn decoy_seen(&self, id: &str, ip: &str, seen: &Seen<'_>) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE decoy_services SET last_seen_at = ?, last_ip = ?, version = ?, kernel = ?, runtime = ?, served = ?, hidden = ?, no_gateway = ? WHERE id = ?",
        ))
        .bind(now_ms())
        .bind(ip)
        .bind(seen.version)
        .bind(seen.kernel)
        .bind(seen.runtime)
        .bind(seen.served)
        .bind(seen.hidden)
        .bind(i64::from(seen.no_gateway))
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// A new preflight result. A new verdict clears an override given for the old one.
    pub async fn set_decoy_preflight(
        &self,
        id: &str,
        json: &str,
        ran_at: i64,
        verdict: &str,
        keep_override: bool,
    ) -> Result<(), DbError> {
        let q = if keep_override {
            "UPDATE decoy_services SET preflight_json = ?, preflight_at = ?, verdict = ? WHERE id = ?"
        } else {
            "UPDATE decoy_services SET preflight_json = ?, preflight_at = ?, verdict = ?, override_by = NULL, override_at = NULL WHERE id = ?"
        };
        sqlx::query(self.sql(q))
            .bind(json)
            .bind(ran_at)
            .bind(verdict)
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Remove a decoy and its events; its honeytokens are retired, not deleted.
    pub async fn delete_decoy_service(&self, id: &str) -> Result<bool, DbError> {
        sqlx::query(self.sql("DELETE FROM decoy_events WHERE decoy_id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        sqlx::query(self.sql("DELETE FROM decoy_maze WHERE decoy_id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        self.retire_decoy_honeytokens(id).await?;
        let r = sqlx::query(self.sql("DELETE FROM decoy_services WHERE id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn add_decoy_event(&self, e: NewEvent<'_>) -> Result<String, DbError> {
        let id = new_id();
        sqlx::query(self.sql(
            "INSERT INTO decoy_events (id, decoy_id, at, ip, face, strength, method, path, user_agent, detail, tags) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&id)
        .bind(e.decoy_id)
        .bind(now_ms())
        .bind(e.ip)
        .bind(e.face)
        .bind(e.strength)
        .bind(e.method)
        .bind(e.path)
        .bind(e.user_agent)
        .bind(e.detail)
        .bind(e.tags)
        .execute(self.pool())
        .await?;
        Ok(id)
    }

    /// Drop the oldest events past [`MAX_EVENTS`].
    pub async fn prune_decoy_events(&self) -> Result<(), DbError> {
        let cut: Option<i64> =
            sqlx::query(self.sql("SELECT at FROM decoy_events ORDER BY at DESC LIMIT 1 OFFSET ?"))
                .bind(MAX_EVENTS)
                .fetch_optional(self.pool())
                .await?
                .map(|r| r.try_get("at"))
                .transpose()?;
        if let Some(cut) = cut {
            sqlx::query(self.sql("DELETE FROM decoy_events WHERE at <= ?"))
                .bind(cut)
                .execute(self.pool())
                .await?;
        }
        Ok(())
    }

    pub async fn recent_decoy_events(&self, limit: i64) -> Result<Vec<DecoyEvent>, DbError> {
        let rows = sqlx::query(self.sql(concat!(
            "SELECT ",
            event_cols!(),
            " FROM decoy_events ORDER BY at DESC LIMIT ?"
        )))
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(event_row).collect()
    }

    /// Add maze time to one decoy's hour (`m.hour` must be an hour start).
    pub async fn add_maze_time(&self, decoy_id: &str, m: &MazeHour) -> Result<(), DbError> {
        let update = || {
            sqlx::query(self.sql(
                "UPDATE decoy_maze SET burned_ms = burned_ms + ?, pages = pages + ?, visitors = visitors + ? \
                 WHERE decoy_id = ? AND hour_start = ?",
            ))
            .bind(m.burned_ms)
            .bind(m.pages)
            .bind(m.visitors)
            .bind(decoy_id)
            .bind(m.hour)
        };
        if update().execute(self.pool()).await?.rows_affected() > 0 {
            return Ok(());
        }
        let ins = sqlx::query(self.sql(
            "INSERT INTO decoy_maze (decoy_id, hour_start, burned_ms, pages, visitors) VALUES (?, ?, ?, ?, ?)",
        ))
        .bind(decoy_id)
        .bind(m.hour)
        .bind(m.burned_ms)
        .bind(m.pages)
        .bind(m.visitors)
        .execute(self.pool())
        .await;
        if ins.is_err() {
            // Another batch inserted the row first: add to it.
            update().execute(self.pool()).await?;
        }
        sqlx::query(self.sql("DELETE FROM decoy_maze WHERE hour_start < ?"))
            .bind(now_ms() - MAZE_KEEP_MS)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Maze sums grouped by `key`, as BIGINT on every backend (MySQL and Postgres widen SUM).
    fn maze_query(&self, by_decoy: bool) -> &'static str {
        macro_rules! q {
            ($key:literal, $order:literal, $t:literal) => {
                concat!(
                    "SELECT ",
                    $key,
                    ", CAST(SUM(burned_ms) AS ",
                    $t,
                    ") AS b, CAST(SUM(pages) AS ",
                    $t,
                    ") AS p, CAST(SUM(visitors) AS ",
                    $t,
                    ") AS v FROM decoy_maze WHERE hour_start >= ? GROUP BY ",
                    $key,
                    $order
                )
            };
        }
        match (self.kind(), by_decoy) {
            (Kind::MySql, false) => q!("hour_start", " ORDER BY hour_start", "SIGNED"),
            (Kind::MySql, true) => q!("decoy_id", "", "SIGNED"),
            (Kind::Postgres | Kind::Sqlite, false) => {
                q!("hour_start", " ORDER BY hour_start", "BIGINT")
            }
            (Kind::Postgres | Kind::Sqlite, true) => q!("decoy_id", "", "BIGINT"),
        }
    }

    /// Maze time per hour since `since`, summed over every decoy.
    pub async fn maze_hours(&self, since: i64) -> Result<Vec<MazeHour>, DbError> {
        let rows = sqlx::query(self.sql(self.maze_query(false)))
            .bind(since)
            .fetch_all(self.pool())
            .await?;
        rows.iter()
            .map(|r| {
                Ok(MazeHour {
                    hour: r.try_get("hour_start")?,
                    burned_ms: r.try_get("b")?,
                    pages: r.try_get("p")?,
                    visitors: r.try_get("v")?,
                })
            })
            .collect()
    }

    /// Maze time since `since` per decoy: (decoy id, totals).
    pub async fn maze_by_decoy(&self, since: i64) -> Result<Vec<(String, MazeHour)>, DbError> {
        let rows = sqlx::query(self.sql(self.maze_query(true)))
            .bind(since)
            .fetch_all(self.pool())
            .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get("decoy_id")?,
                    MazeHour {
                        hour: since,
                        burned_ms: r.try_get("b")?,
                        pages: r.try_get("p")?,
                        visitors: r.try_get("v")?,
                    },
                ))
            })
            .collect()
    }
}
