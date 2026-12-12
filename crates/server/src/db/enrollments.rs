//! Agent enrollment codes: short-lived, N-use, stored only as a hash.
//!
//! A code is `pal_enroll_<secret>` plus, when the server has its own TLS
//! certificate, `.<sha256 hex>` of that certificate. Only the part before the
//! dot is secret and hashed; the fingerprint lets the agent pin the server
//! before it sends the code.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, now_ms};
use crate::auth::token::{constant_time_eq, hash_secret, random_secret};

/// Enrollment codes start with this, so they are easy to spot in a leak scan.
pub const CODE_PREFIX: &str = "pal_enroll_";
/// Codes are good for this long unless the admin picks another time.
pub const DEFAULT_TTL_MIN: i64 = 60;
/// Longest a code may live.
pub const MAX_TTL_MIN: i64 = 24 * 60;
/// Most agents one code may enroll.
pub const MAX_USES: i64 = 100;
/// Most codes that may be live at once.
pub const MAX_ACTIVE: usize = 50;
/// Expired or used-up codes stay listed this long, then go.
const KEEP_MS: i64 = 7 * 24 * 3_600_000;

#[derive(Debug, Clone)]
pub struct Enrollment {
    pub id: i64,
    pub code_hash: String,
    /// The first characters of the code, for the list; not enough to use it.
    pub prefix: String,
    pub uses_total: i64,
    pub uses_left: i64,
    pub expires_at: i64,
    /// Name the enrolled agent gets (a number is added when it is taken).
    pub name: Option<String>,
    /// AGENT_ALLOW suggested to the agent host; the host decides.
    pub allow_hint: Option<String>,
    pub created_by: String,
    pub created_by_id: Option<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    /// Made from an agent's row: only re-enrolls that agent, never makes a new one.
    pub agent_id: Option<i64>,
}

impl Enrollment {
    /// True while it can still enroll an agent.
    pub fn usable(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.uses_left > 0 && self.expires_at > now
    }

    /// "active", "used", "expired" or "revoked".
    pub fn state(&self, now: i64) -> &'static str {
        if self.revoked_at.is_some() {
            "revoked"
        } else if self.uses_left <= 0 {
            "used"
        } else if self.expires_at <= now {
            "expired"
        } else {
            "active"
        }
    }
}

pub struct NewEnrollment<'a> {
    pub uses: i64,
    pub ttl_minutes: i64,
    pub name: Option<&'a str>,
    pub allow_hint: Option<&'a str>,
    pub created_by: &'a str,
    pub created_by_id: Option<&'a str>,
    /// Bind the code to this agent (re-enrollment only).
    pub agent_id: Option<i64>,
}

/// The secret part of a code (`pal_enroll_...`), without any `.fingerprint`.
pub fn secret_part(code: &str) -> &str {
    let code = code.trim();
    code.split_once('.').map_or(code, |(s, _)| s)
}

/// The whole code to hand out: the secret, then the pinned fingerprint if there is one.
pub fn full_code(secret: &str, fingerprint: Option<&str>) -> String {
    match fingerprint {
        Some(fp) => format!("{secret}.{}", normalise_fingerprint(fp).unwrap_or_default()),
        None => secret.to_owned(),
    }
}

/// A SHA-256 fingerprint as 64 lowercase hex digits, from hex with or without colons.
pub fn normalise_fingerprint(fp: &str) -> Option<String> {
    let hex: String = fp
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

fn from_row(r: &AnyRow) -> Result<Enrollment, DbError> {
    Ok(Enrollment {
        id: r.try_get("id")?,
        code_hash: r.try_get("code_hash")?,
        prefix: r.try_get("prefix")?,
        uses_total: r.try_get("uses_total")?,
        uses_left: r.try_get("uses_left")?,
        expires_at: r.try_get("expires_at")?,
        name: r.try_get("name")?,
        allow_hint: r.try_get("allow_hint")?,
        created_by: r.try_get("created_by")?,
        created_by_id: r.try_get("created_by_id")?,
        created_at: r.try_get("created_at")?,
        last_used_at: r.try_get("last_used_at")?,
        revoked_at: r.try_get("revoked_at")?,
        agent_id: r.try_get("agent_id")?,
    })
}

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT id, code_hash, prefix, uses_total, uses_left, expires_at, name, allow_hint, ",
            "created_by, created_by_id, created_at, last_used_at, revoked_at, agent_id FROM agent_enrollments ",
            $tail
        )
    };
}

impl Db {
    /// Make a code. The secret is returned once; only its hash is kept.
    pub async fn create_enrollment(
        &self,
        e: NewEnrollment<'_>,
    ) -> Result<(String, Enrollment), DbError> {
        let now = now_ms();
        // Old codes that can no longer be used are not worth keeping.
        sqlx::query(self.sql("DELETE FROM agent_enrollments WHERE expires_at < ?"))
            .bind(now - KEEP_MS)
            .execute(self.pool())
            .await?;
        let secret = format!("{CODE_PREFIX}{}", random_secret());
        let prefix: String = secret.chars().take(CODE_PREFIX.len() + 4).collect();
        let hash = hash_secret(&secret);
        sqlx::query(self.sql(
            "INSERT INTO agent_enrollments (code_hash, prefix, uses_total, uses_left, expires_at, name, \
             allow_hint, created_by, created_by_id, created_at, agent_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&hash)
        .bind(&prefix)
        .bind(e.uses)
        .bind(e.uses)
        .bind(now + e.ttl_minutes * 60_000)
        .bind(e.name)
        .bind(e.allow_hint)
        .bind(e.created_by)
        .bind(e.created_by_id)
        .bind(now)
        .bind(e.agent_id)
        .execute(self.pool())
        .await?;
        let row = sqlx::query(self.sql(select!("WHERE code_hash = ?")))
            .bind(&hash)
            .fetch_one(self.pool())
            .await?;
        Ok((secret, from_row(&row)?))
    }

    /// Newest first, including used, expired and revoked codes from the last week.
    pub async fn list_enrollments(&self) -> Result<Vec<Enrollment>, DbError> {
        let rows = sqlx::query(self.sql(select!("WHERE expires_at >= ? ORDER BY id DESC")))
            .bind(now_ms() - KEEP_MS)
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn enrollment(&self, id: i64) -> Result<Option<Enrollment>, DbError> {
        let row = sqlx::query(self.sql(select!("WHERE id = ?")))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    /// The code this secret belongs to, usable or not. The stored hash is compared in constant time.
    pub async fn enrollment_by_code(&self, code: &str) -> Result<Option<Enrollment>, DbError> {
        let secret = secret_part(code);
        if !secret.starts_with(CODE_PREFIX) || secret.len() > 128 {
            return Ok(None);
        }
        let hash = hash_secret(secret);
        let row = sqlx::query(self.sql(select!("WHERE code_hash = ?")))
            .bind(&hash)
            .fetch_optional(self.pool())
            .await?;
        let found = row.as_ref().map(from_row).transpose()?;
        Ok(found.filter(|e| constant_time_eq(&e.code_hash, &hash)))
    }

    /// Spend one use. A single conditional UPDATE, so two agents can never share the last use.
    pub async fn take_enrollment_use(&self, id: i64) -> Result<bool, DbError> {
        let now = now_ms();
        let r = sqlx::query(self.sql(
            "UPDATE agent_enrollments SET uses_left = uses_left - 1, last_used_at = ? \
             WHERE id = ? AND uses_left > 0 AND revoked_at IS NULL AND expires_at > ?",
        ))
        .bind(now)
        .bind(id)
        .bind(now)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Give a use back when the agent could not be made after all.
    pub async fn refund_enrollment_use(&self, id: i64) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE agent_enrollments SET uses_left = uses_left + 1 WHERE id = ? AND uses_left < uses_total",
        ))
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Stop a code working at once. False if there is no such live code.
    pub async fn revoke_enrollment(&self, id: i64) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE agent_enrollments SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        ))
        .bind(now_ms())
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_normalise_with_or_without_colons() {
        let colons = ["AB"; 32].join(":");
        let plain = "ab".repeat(32);
        assert_eq!(
            normalise_fingerprint(&colons).as_deref(),
            Some(plain.as_str())
        );
        assert_eq!(
            normalise_fingerprint(&plain).as_deref(),
            Some(plain.as_str())
        );
        assert!(normalise_fingerprint("abcd").is_none());
        assert!(normalise_fingerprint(&"zz".repeat(32)).is_none());
        let code = full_code("pal_enroll_x", Some(&colons));
        assert_eq!(code, format!("pal_enroll_x.{plain}"));
        assert_eq!(secret_part(&code), "pal_enroll_x");
        assert_eq!(secret_part(" pal_enroll_x \n"), "pal_enroll_x");
        assert_eq!(full_code("pal_enroll_x", None), "pal_enroll_x");
    }
}
