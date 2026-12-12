//! Extra signature sets, rules switched off locally (`.ign2`), and false-positive
//! marks on detections with the counts per rule.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, Kind, now_ms};

/// The triage value for a detection someone marked as a false positive.
pub const FALSE_POSITIVE: &str = "false_positive";

/// One extra signature set. Its content lives in DATA_DIR, not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigSet {
    pub id: i64,
    pub name: String,
    /// File type (`ndb`, `hsb`, `ldb`, `yara`, ...).
    pub kind: String,
    /// `url` or `upload`.
    pub source: String,
    pub url: Option<String>,
    pub pin_sha256: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub created_by: Option<String>,
    /// SHA-256 of the checked content kept in DATA_DIR; None until a first good download.
    pub content_sha256: Option<String>,
    pub content_bytes: Option<i64>,
    pub rules: Option<i64>,
    /// The last good download or upload.
    pub fetched_at: Option<i64>,
    /// The last attempt.
    pub checked_at: Option<i64>,
    /// What went wrong with the last attempt; None after a good one.
    pub error: Option<String>,
    /// When the current run of failures began.
    pub error_since: Option<i64>,
}

/// What an admin enters for a new set.
#[derive(Debug, Clone)]
pub struct NewSigSet<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub source: &'a str,
    pub url: Option<&'a str>,
    pub pin_sha256: Option<&'a str>,
    pub enabled: bool,
}

/// A rule switched off by an admin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ignore {
    pub signature: String,
    pub reason: Option<String>,
    pub created_at: i64,
    pub created_by: Option<String>,
}

/// Detections of one signature, and how many were marked false positives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCount {
    pub signature: String,
    pub hits: i64,
    pub false_positives: i64,
    pub last_at: i64,
}

fn from_row(r: &AnyRow) -> Result<SigSet, DbError> {
    Ok(SigSet {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        kind: r.try_get("kind")?,
        source: r.try_get("source")?,
        url: r.try_get("url")?,
        pin_sha256: r.try_get("pin_sha256")?,
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        content_sha256: r.try_get("content_sha256")?,
        content_bytes: r.try_get("content_bytes")?,
        rules: r.try_get("rules")?,
        fetched_at: r.try_get("fetched_at")?,
        checked_at: r.try_get("checked_at")?,
        error: r.try_get("error")?,
        error_since: r.try_get("error_since")?,
    })
}

macro_rules! select_set {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, kind, source, url, pin_sha256, enabled, created_at, created_by, \
             content_sha256, content_bytes, rules, fetched_at, checked_at, error, error_since \
             FROM signature_sets ",
            $tail
        )
    };
}

impl Db {
    pub async fn list_sigsets(&self) -> Result<Vec<SigSet>, DbError> {
        let rows = sqlx::query(self.sql(select_set!("ORDER BY name, id")))
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(from_row).collect()
    }

    pub async fn sigset(&self, id: i64) -> Result<Option<SigSet>, DbError> {
        let row = sqlx::query(self.sql(select_set!("WHERE id = ?")))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    pub async fn count_sigsets(&self) -> Result<i64, DbError> {
        Ok(
            sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM signature_sets"))
                .fetch_one(self.pool())
                .await?,
        )
    }

    /// Add a set; fails if the name is taken.
    pub async fn create_sigset(&self, s: &NewSigSet<'_>, by: &str) -> Result<SigSet, DbError> {
        sqlx::query(self.sql(
            "INSERT INTO signature_sets (name, kind, source, url, pin_sha256, enabled, created_at, created_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(s.name)
        .bind(s.kind)
        .bind(s.source)
        .bind(s.url)
        .bind(s.pin_sha256)
        .bind(i64::from(s.enabled))
        .bind(now_ms())
        .bind(by)
        .execute(self.pool())
        .await?;
        let row = sqlx::query(self.sql(select_set!("WHERE name = ?")))
            .bind(s.name)
            .fetch_one(self.pool())
            .await?;
        from_row(&row)
    }

    pub async fn set_sigset_enabled(&self, id: i64, enabled: bool) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql("UPDATE signature_sets SET enabled = ? WHERE id = ?"))
            .bind(i64::from(enabled))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn delete_sigset(&self, id: i64) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM signature_sets WHERE id = ?"))
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() == 1)
    }

    /// A good download or upload: new content, the error cleared.
    pub async fn sigset_stored(
        &self,
        id: i64,
        sha256: &str,
        bytes: i64,
        rules: i64,
        at: i64,
    ) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "UPDATE signature_sets SET content_sha256 = ?, content_bytes = ?, rules = ?, fetched_at = ?, \
             checked_at = ?, error = NULL, error_since = NULL WHERE id = ?",
        ))
        .bind(sha256)
        .bind(bytes)
        .bind(rules)
        .bind(at)
        .bind(at)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// A failed attempt: the old content stays; the failure run starts now unless it already had.
    pub async fn sigset_failed(&self, id: i64, error: &str, at: i64) -> Result<(), DbError> {
        let error: String = error.chars().take(500).collect();
        sqlx::query(self.sql(
            "UPDATE signature_sets SET checked_at = ?, error = ?, error_since = COALESCE(error_since, ?) WHERE id = ?",
        ))
        .bind(at)
        .bind(error)
        .bind(at)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn list_signature_ignores(&self) -> Result<Vec<Ignore>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT signature, reason, created_at, created_by FROM signature_ignores ORDER BY signature",
        ))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(Ignore {
                    signature: r.try_get("signature")?,
                    reason: r.try_get("reason")?,
                    created_at: r.try_get("created_at")?,
                    created_by: r.try_get("created_by")?,
                })
            })
            .collect()
    }

    /// Switch a rule off; false when it already was.
    pub async fn add_signature_ignore(
        &self,
        signature: &str,
        reason: Option<&str>,
        by: &str,
    ) -> Result<bool, DbError> {
        let exists: i64 = sqlx::query_scalar(
            self.sql("SELECT COUNT(*) FROM signature_ignores WHERE signature = ?"),
        )
        .bind(signature)
        .fetch_one(self.pool())
        .await?;
        if exists > 0 {
            return Ok(false);
        }
        sqlx::query(self.sql(
            "INSERT INTO signature_ignores (signature, reason, created_at, created_by) VALUES (?, ?, ?, ?)",
        ))
        .bind(signature)
        .bind(reason)
        .bind(now_ms())
        .bind(by)
        .execute(self.pool())
        .await?;
        Ok(true)
    }

    pub async fn remove_signature_ignore(&self, signature: &str) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql("DELETE FROM signature_ignores WHERE signature = ?"))
            .bind(signature)
            .execute(self.pool())
            .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Mark a detection as a false positive (`Some(FALSE_POSITIVE)`) or open it again (`None`).
    pub async fn set_detection_triage(
        &self,
        id: i64,
        triage: Option<&str>,
        by: &str,
    ) -> Result<bool, DbError> {
        let (by, at) = match triage {
            Some(_) => (Some(by), Some(now_ms())),
            None => (None, None),
        };
        let r = sqlx::query(
            self.sql("UPDATE detections SET triage = ?, triage_by = ?, triage_at = ? WHERE id = ?"),
        )
        .bind(triage)
        .bind(by)
        .bind(at)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// The signature and triage of one detection.
    pub async fn detection_signature(
        &self,
        id: i64,
    ) -> Result<Option<(String, Option<String>)>, DbError> {
        let row = sqlx::query(self.sql("SELECT signature, triage FROM detections WHERE id = ?"))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        row.map(|r| Ok((r.try_get("signature")?, r.try_get("triage")?)))
            .transpose()
    }

    /// Hits and false positives per signature from extra sets (`.UNOFFICIAL` and
    /// `YARA.` names), most hits first.
    pub async fn extra_signature_counts(&self, limit: i64) -> Result<Vec<RuleCount>, DbError> {
        let q = match self.kind() {
            Kind::MySql => {
                "SELECT signature, COUNT(*) AS hits, \
                 CAST(SUM(CASE WHEN triage = 'false_positive' THEN 1 ELSE 0 END) AS SIGNED) AS fps, \
                 MAX(found_at) AS last_at FROM detections \
                 WHERE signature LIKE '%.UNOFFICIAL' OR signature LIKE 'YARA.%' \
                 GROUP BY signature ORDER BY hits DESC, signature LIMIT ?"
            }
            Kind::Postgres => {
                "SELECT signature, COUNT(*) AS hits, \
                 CAST(SUM(CASE WHEN triage = 'false_positive' THEN 1 ELSE 0 END) AS BIGINT) AS fps, \
                 MAX(found_at) AS last_at FROM detections \
                 WHERE signature LIKE '%.UNOFFICIAL' OR signature LIKE 'YARA.%' \
                 GROUP BY signature ORDER BY hits DESC, signature LIMIT ?"
            }
            Kind::Sqlite => {
                "SELECT signature, COUNT(*) AS hits, \
                 SUM(CASE WHEN triage = 'false_positive' THEN 1 ELSE 0 END) AS fps, \
                 MAX(found_at) AS last_at FROM detections \
                 WHERE signature LIKE '%.UNOFFICIAL' OR signature LIKE 'YARA.%' \
                 GROUP BY signature ORDER BY hits DESC, signature LIMIT ?"
            }
        };
        let rows = sqlx::query(self.sql(q))
            .bind(limit)
            .fetch_all(self.pool())
            .await?;
        rows.iter()
            .map(|r| {
                Ok(RuleCount {
                    signature: r.try_get("signature")?,
                    hits: r.try_get("hits")?,
                    false_positives: r.try_get("fps")?,
                    last_at: r.try_get("last_at")?,
                })
            })
            .collect()
    }
}
