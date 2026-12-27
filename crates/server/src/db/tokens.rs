//! API tokens. Only the SHA-256 of the secret is stored; the secret is shown once.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, now_ms};
use crate::auth::token::{hash_secret, random_secret};

pub const SCOPES: [&str; 10] = [
    "scan:upload",
    "scan:path",
    "jobs:read",
    "endpoints:read",
    "health:read",
    "audit:read",
    "schedules:read",
    "schedules:write",
    "agents:enroll",
    INCIDENTS,
];

/// The "read-only / assistant" preset: reads jobs, health, endpoints and the audit log;
/// it can't scan, upload, quarantine, ban or change anything.
pub const ASSISTANT_SCOPES: [&str; 4] =
    ["jobs:read", "health:read", "endpoints:read", "audit:read"];

/// Reads stored cases, for a service that explains alarms. A token with it has no other
/// scope, always expires and is refused everywhere else.
pub const INCIDENTS: &str = "incidents:read";
/// The longest such a token may last, and how long one lasts when nothing was said.
pub const INCIDENTS_MAX_DAYS: i64 = 365;
pub const INCIDENTS_DAYS: i64 = 90;
/// Hosts and addresses one token may be limited to.
pub const MAX_LIMITS: usize = 100;

/// Every secret starts with this, so leaked tokens are easy to spot and grep.
pub const SECRET_PREFIX: &str = "pal_";

#[derive(Debug, Clone)]
pub struct ApiToken {
    pub id: i64,
    pub label: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    /// None: every endpoint.
    pub endpoint_ids: Option<Vec<i64>>,
    /// None: every SCAN_ROOT.
    pub path_roots: Option<Vec<String>>,
    /// The hosts whose cases it reads, by the id this server gave them. None: every host.
    pub host_ids: Option<Vec<String>>,
    /// The addresses it may be used from. None: any.
    pub allow_from: Option<Vec<String>>,
    pub created_by: Option<String>,
    /// The creator's user id; None for an old token whose creator could not be tied to a user (refused).
    pub created_by_user_id: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

impl ApiToken {
    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| e > now)
    }

    /// It reads cases and nothing else.
    pub fn cases_only(&self) -> bool {
        self.has(INCIDENTS)
    }

    /// Whether it may be used from `ip`. An entry that can't be read allows nothing.
    pub fn from_ok(&self, ip: std::net::IpAddr) -> bool {
        self.allow_from.as_ref().is_none_or(|l| {
            l.iter()
                .any(|c| crate::webhook::Cidr::parse(c).is_ok_and(|c| c.contains(ip)))
        })
    }
}

#[derive(Default)]
pub struct NewToken<'a> {
    pub label: &'a str,
    pub scopes: &'a [String],
    pub endpoint_ids: Option<&'a [i64]>,
    pub path_roots: Option<&'a [String]>,
    pub host_ids: Option<&'a [String]>,
    pub allow_from: Option<&'a [String]>,
    /// The creating user's name; the token also stores that user's id, looked up now.
    pub created_by: &'a str,
    pub expires_at: Option<i64>,
}

fn from_row(r: &AnyRow) -> Result<ApiToken, DbError> {
    let scopes: String = r.try_get("scopes")?;
    let eps: Option<String> = r.try_get("endpoint_ids")?;
    let roots: Option<String> = r.try_get("path_roots")?;
    let hosts: Option<String> = r.try_get("host_ids")?;
    let from: Option<String> = r.try_get("allow_from")?;
    Ok(ApiToken {
        id: r.try_get("id")?,
        label: r.try_get("label")?,
        prefix: r.try_get("prefix")?,
        // Unknown scopes in the database grant nothing.
        scopes: scopes
            .split_whitespace()
            .filter(|s| SCOPES.contains(s))
            .map(str::to_owned)
            .collect(),
        // Unreadable restrictions fail closed: an empty list allows nothing.
        endpoint_ids: eps.map(|s| serde_json::from_str(&s).unwrap_or_default()),
        path_roots: roots.map(|s| serde_json::from_str(&s).unwrap_or_default()),
        host_ids: hosts.map(|s| serde_json::from_str(&s).unwrap_or_default()),
        allow_from: from.map(|s| serde_json::from_str(&s).unwrap_or_default()),
        created_by: r.try_get("created_by")?,
        created_by_user_id: r.try_get("created_by_user_id")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
        revoked_at: r.try_get("revoked_at")?,
        last_used_at: r.try_get("last_used_at")?,
    })
}

impl Db {
    /// Returns the one-time secret and the stored token.
    pub async fn create_token(&self, t: NewToken<'_>) -> Result<(String, ApiToken), DbError> {
        let secret = format!("{SECRET_PREFIX}{}", random_secret());
        let hash = hash_secret(&secret);
        let prefix: String = secret.chars().take(12).collect();
        let eps = t
            .endpoint_ids
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()));
        let list = |l: Option<&[String]>| {
            l.map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
        };
        sqlx::query(self.sql(
            "INSERT INTO api_tokens (label, token_hash, prefix, scopes, endpoint_ids, path_roots, host_ids, allow_from, created_by, \
             created_by_user_id, created_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT id FROM users WHERE username = ?), ?, ?)",
        ))
        .bind(t.label)
        .bind(&hash)
        .bind(&prefix)
        .bind(t.scopes.join(" "))
        .bind(eps)
        .bind(list(t.path_roots))
        .bind(list(t.host_ids))
        .bind(list(t.allow_from))
        .bind(t.created_by)
        .bind(t.created_by)
        .bind(now_ms())
        .bind(t.expires_at)
        .execute(self.pool())
        .await?;
        let row = sqlx::query(self.sql(
            "SELECT id, label, prefix, scopes, endpoint_ids, path_roots, host_ids, allow_from, created_by, created_by_user_id, \
             created_at, expires_at, revoked_at, last_used_at FROM api_tokens WHERE token_hash = ?",
        ))
        .bind(&hash)
        .fetch_one(self.pool())
        .await?;
        Ok((secret, from_row(&row)?))
    }

    /// The active token for `secret`, touching last_used_at at most once a minute.
    pub async fn token_by_secret(&self, secret: &str) -> Result<Option<ApiToken>, DbError> {
        if !secret.starts_with(SECRET_PREFIX) || secret.len() > 128 {
            return Ok(None);
        }
        let row = sqlx::query(self.sql(
            "SELECT id, label, prefix, scopes, endpoint_ids, path_roots, host_ids, allow_from, created_by, created_by_user_id, \
             created_at, expires_at, revoked_at, last_used_at FROM api_tokens WHERE token_hash = ?",
        ))
        .bind(hash_secret(secret))
        .fetch_optional(self.pool())
        .await?;
        let Some(t) = row.as_ref().map(from_row).transpose()? else {
            return Ok(None);
        };
        let now = now_ms();
        if !t.active(now) {
            return Ok(None);
        }
        if t.last_used_at.is_none_or(|u| now - u > 60_000) {
            sqlx::query(self.sql("UPDATE api_tokens SET last_used_at = ? WHERE id = ?"))
                .bind(now)
                .bind(t.id)
                .execute(self.pool())
                .await?;
        }
        Ok(Some(t))
    }

    pub async fn list_tokens(&self) -> Result<Vec<ApiToken>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT id, label, prefix, scopes, endpoint_ids, path_roots, host_ids, allow_from, created_by, created_by_user_id, \
             created_at, expires_at, revoked_at, last_used_at FROM api_tokens ORDER BY id DESC",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    /// True if an active token was revoked.
    pub async fn revoke_token(&self, id: i64) -> Result<bool, DbError> {
        let r = sqlx::query(
            self.sql("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL"),
        )
        .bind(now_ms())
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }
}
