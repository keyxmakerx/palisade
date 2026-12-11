//! Alert destinations added in the UI. The URL and the optional token are
//! sealed (see `auth::sealed`); only the host is stored in the clear, for display.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, now_ms};

/// One stored destination. `url_sealed` and `token_sealed` never leave the server.
#[derive(Clone)]
pub struct AlertDest {
    pub id: String,
    pub name: String,
    /// `json`, `discord`, `slack`, `ntfy` or `gotify`.
    pub format: String,
    pub host: String,
    pub url_sealed: String,
    pub token_sealed: Option<String>,
    pub send_scans: bool,
    pub send_clean: bool,
    pub send_intrusion: bool,
    pub send_health: bool,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub updated_by: Option<String>,
}

impl std::fmt::Debug for AlertDest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertDest")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("format", &self.format)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// The sealed context of a destination's URL; binds the value to its row.
pub fn url_context(id: &str) -> String {
    format!("alert-url:{id}")
}

/// The sealed context of a destination's token.
pub fn token_context(id: &str) -> String {
    format!("alert-token:{id}")
}

fn from_row(r: &AnyRow) -> Result<AlertDest, DbError> {
    let b = |c: &str| -> Result<bool, DbError> { Ok(r.try_get::<i64, _>(c)? != 0) };
    Ok(AlertDest {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        format: r.try_get("format")?,
        host: r.try_get("host")?,
        url_sealed: r.try_get("url_sealed")?,
        token_sealed: r.try_get("token_sealed")?,
        send_scans: b("send_scans")?,
        send_clean: b("send_clean")?,
        send_intrusion: b("send_intrusion")?,
        send_health: b("send_health")?,
        enabled: b("enabled")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
        updated_by: r.try_get("updated_by")?,
    })
}

impl Db {
    pub async fn list_alert_dests(&self) -> Result<Vec<AlertDest>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT id, name, format, host, url_sealed, token_sealed, send_scans, send_clean, \
             send_intrusion, send_health, enabled, created_at, updated_at, updated_by \
             FROM alert_destinations ORDER BY created_at, id",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn alert_dest(&self, id: &str) -> Result<Option<AlertDest>, DbError> {
        let row = sqlx::query(self.sql(
            "SELECT id, name, format, host, url_sealed, token_sealed, send_scans, send_clean, \
             send_intrusion, send_health, enabled, created_at, updated_at, updated_by \
             FROM alert_destinations WHERE id = ?",
        ))
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn count_alert_dests(&self) -> Result<i64, DbError> {
        let n = sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM alert_destinations"))
            .fetch_one(self.pool())
            .await?;
        Ok(n)
    }

    /// Insert `d` as given (the caller picks the id, since the seals are bound to it).
    pub async fn create_alert_dest(&self, d: &AlertDest) -> Result<(), DbError> {
        let now = now_ms();
        sqlx::query(self.sql(
            "INSERT INTO alert_destinations (id, name, format, host, url_sealed, token_sealed, \
             send_scans, send_clean, send_intrusion, send_health, enabled, created_at, updated_at, updated_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&d.id)
        .bind(&d.name)
        .bind(&d.format)
        .bind(&d.host)
        .bind(&d.url_sealed)
        .bind(d.token_sealed.as_deref())
        .bind(i64::from(d.send_scans))
        .bind(i64::from(d.send_clean))
        .bind(i64::from(d.send_intrusion))
        .bind(i64::from(d.send_health))
        .bind(i64::from(d.enabled))
        .bind(now)
        .bind(now)
        .bind(d.updated_by.as_deref())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Replace every field but the id and creation time. False when the row is gone.
    pub async fn update_alert_dest(&self, d: &AlertDest) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE alert_destinations SET name = ?, format = ?, host = ?, url_sealed = ?, \
             token_sealed = ?, send_scans = ?, send_clean = ?, send_intrusion = ?, send_health = ?, \
             enabled = ?, updated_at = ?, updated_by = ? WHERE id = ?",
        ))
        .bind(&d.name)
        .bind(&d.format)
        .bind(&d.host)
        .bind(&d.url_sealed)
        .bind(d.token_sealed.as_deref())
        .bind(i64::from(d.send_scans))
        .bind(i64::from(d.send_clean))
        .bind(i64::from(d.send_intrusion))
        .bind(i64::from(d.send_health))
        .bind(i64::from(d.enabled))
        .bind(now_ms())
        .bind(d.updated_by.as_deref())
        .bind(&d.id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn delete_alert_dest(&self, id: &str) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM alert_destinations WHERE id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() > 0)
    }
}
