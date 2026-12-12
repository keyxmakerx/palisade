//! Audit trail. Every entry is also written as a log line, so LogTide sees it.
//!
//! Rows are hash-chained (migration 0012): each stores its sequence number, the
//! hash of the row before it and its own hash, a SHA-256 over an unambiguous
//! encoding of its fields and that previous hash ([`ChainedRow::expected_hash`]).
//! The single row of `audit_chain` holds the head; every insert updates it in the
//! same transaction, which serializes writers across instances. Rows from before
//! the migration (ids up to `genesis_after`) are pre-chain and never rewritten.
//! Retention deletes only a verified prefix and records the last deleted row's
//! sequence and hash as the anchor that verification starts from.

use std::sync::{Arc, OnceLock};

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Row;

use super::{Db, DbError, now_ms};

#[derive(Debug, Clone, Default)]
pub struct AuditEntry {
    pub username: Option<String>,
    pub action: &'static str,
    pub outcome: &'static str,
    pub details: Option<String>,
    pub job_id: Option<String>,
    pub transport: Option<&'static str>,
    pub endpoint_id: Option<i64>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditRow {
    pub at: i64,
    pub username: Option<String>,
    pub action: String,
    pub outcome: Option<String>,
    pub details: Option<String>,
    pub job_id: Option<String>,
    pub ip: Option<String>,
}

macro_rules! audit_where {
    () => {
        "WHERE (? IS NULL OR username LIKE ? ESCAPE '!' OR action LIKE ? ESCAPE '!' \
         OR details LIKE ? ESCAPE '!' OR ip LIKE ? ESCAPE '!' OR job_id LIKE ? ESCAPE '!') \
         AND (? IS NULL OR username = ?) AND (? IS NULL OR action = ?) AND (? IS NULL OR outcome = ?) \
         AND (? IS NULL OR at >= ?)"
    };
}

/// Audit log search; `None` fields match everything.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Contained in the user, action, details, address or job id.
    pub text: Option<String>,
    pub user: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub since: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct AuditApiRow {
    pub id: i64,
    pub at: i64,
    pub username: Option<String>,
    pub action: String,
    pub outcome: Option<String>,
    pub transport: Option<String>,
    pub endpoint_id: Option<i64>,
    pub job_id: Option<String>,
}

impl Db {
    /// Record an event, chained to the one before it. A failed insert is logged, never
    /// fatal to the caller. If the chain cannot take it, the event is still stored,
    /// unchained, so verification reports it instead of the event being lost.
    pub async fn audit(&self, e: AuditEntry) {
        tracing::info!(
            event = "audit",
            action = e.action,
            outcome = e.outcome,
            user = e.username.as_deref().unwrap_or("-"),
            ip = e.ip.as_deref().unwrap_or("-"),
            job = e.job_id.as_deref().unwrap_or("-"),
            details = e.details.as_deref().unwrap_or(""),
            "audit"
        );
        let row = ChainedRow::from_entry(&e);
        let mut failure = None;
        for attempt in 0..2 {
            match self.insert_chained(&row).await {
                Ok(Some(r)) => {
                    if let Some(s) = self.audit_sink.0.get() {
                        s.offer(&r);
                    }
                    return;
                }
                Ok(None) => {
                    failure = Some("the chain head row is missing".to_owned());
                    break;
                }
                Err(err) => {
                    let pool = matches!(
                        &err,
                        DbError::Sqlx(sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed)
                    );
                    failure = Some(err.to_string());
                    if pool {
                        tracing::error!(error = %err, action = e.action, "audit insert failed");
                        return;
                    }
                    if attempt == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }
        tracing::error!(
            event = "audit.unchained",
            error = failure.as_deref().unwrap_or("-"),
            action = e.action,
            "could not add the audit event to the hash chain; storing it unchained, so verification will report it"
        );
        let r = sqlx::query(self.sql(
            "INSERT INTO audit_events (at, username, action, outcome, details, job_id, transport, endpoint_id, ip, user_agent) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(now_ms())
        .bind(row.user)
        .bind(row.action)
        .bind(row.outcome)
        .bind(row.details)
        .bind(row.job_id)
        .bind(row.transport)
        .bind(row.endpoint_id)
        .bind(row.ip)
        .bind(row.user_agent)
        .execute(self.pool())
        .await;
        if let Err(err) = r {
            tracing::error!(error = %err, action = e.action, "audit insert failed");
        }
    }

    /// Insert `row` at the head of the chain, in one transaction that holds the chain
    /// head's row lock (the write lock on SQLite), so instances sharing a database never
    /// fork it. None when the chain head row is missing.
    async fn insert_chained(&self, row: &ChainedRow) -> Result<Option<ChainedRow>, DbError> {
        let mut tx = self.pool().begin().await?;
        // Writing first takes the lock before anything is read.
        let n = sqlx::query(
            self.sql("UPDATE audit_chain SET seq = seq + 1, updated_at = ? WHERE id = 1"),
        )
        .bind(now_ms())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n != 1 {
            return Ok(None);
        }
        let head = sqlx::query(
            self.sql("SELECT seq, head_hash, genesis_after FROM audit_chain WHERE id = 1"),
        )
        .fetch_one(&mut *tx)
        .await?;
        let mut r = row.clone();
        r.seq = head.try_get("seq")?;
        r.prev_hash = match head.try_get::<Option<String>, _>("head_hash")? {
            Some(h) => h,
            None => genesis_hash(head.try_get("genesis_after")?),
        };
        // Taken under the lock, so times follow the chain order on one clock.
        r.at = now_ms();
        r.hash = r.expected_hash();
        sqlx::query(self.sql(
            "INSERT INTO audit_events (at, username, action, outcome, details, job_id, transport, endpoint_id, ip, user_agent, \
             chain_seq, prev_hash, row_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(r.at)
        .bind(r.user.as_deref())
        .bind(r.action.as_str())
        .bind(r.outcome.as_deref())
        .bind(r.details.as_deref())
        .bind(r.job_id.as_deref())
        .bind(r.transport.as_deref())
        .bind(r.endpoint_id)
        .bind(r.ip.as_deref())
        .bind(r.user_agent.as_deref())
        .bind(r.seq)
        .bind(r.prev_hash.as_str())
        .bind(r.hash.as_str())
        .execute(&mut *tx)
        .await?;
        r.id = sqlx::query_scalar(self.sql("SELECT id FROM audit_events WHERE chain_seq = ?"))
            .bind(r.seq)
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(self.sql("UPDATE audit_chain SET head_hash = ? WHERE id = 1"))
            .bind(r.hash.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(r))
    }

    pub async fn recent_audit(&self, limit: i64) -> Result<Vec<AuditRow>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT at, username, action, outcome, details, job_id, ip FROM audit_events ORDER BY id DESC LIMIT ?",
        ))
        .bind(limit.clamp(1, 1000))
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(AuditRow {
                    at: r.try_get("at")?,
                    username: r.try_get("username")?,
                    action: r.try_get("action")?,
                    outcome: r.try_get("outcome")?,
                    details: r.try_get("details")?,
                    job_id: r.try_get("job_id")?,
                    ip: r.try_get("ip")?,
                })
            })
            .collect()
    }

    /// A page of events without IPs or details, newest first (for `/api/v1/audit`).
    /// Matching events, newest first, and how many match in all.
    pub async fn search_audit(
        &self,
        f: &AuditFilter,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<AuditRow>, i64), DbError> {
        let text = f.text.as_deref().map(super::jobs::like_pattern);
        macro_rules! binds {
            ($q:expr) => {
                $q.bind(text.as_deref())
                    .bind(text.as_deref())
                    .bind(text.as_deref())
                    .bind(text.as_deref())
                    .bind(text.as_deref())
                    .bind(text.as_deref())
                    .bind(f.user.as_deref())
                    .bind(f.user.as_deref())
                    .bind(f.action.as_deref())
                    .bind(f.action.as_deref())
                    .bind(f.outcome.as_deref())
                    .bind(f.outcome.as_deref())
                    .bind(f.since)
                    .bind(f.since)
            };
        }
        let total: i64 = binds!(sqlx::query_scalar(self.sql(concat!(
            "SELECT COUNT(*) FROM audit_events ",
            audit_where!()
        ))))
        .fetch_one(self.pool())
        .await?;
        let rows = binds!(sqlx::query(self.sql(concat!(
            "SELECT at, username, action, outcome, details, job_id, ip FROM audit_events ",
            audit_where!(),
            " ORDER BY id DESC LIMIT ? OFFSET ?"
        ))))
        .bind(limit.clamp(1, 10_000))
        .bind(offset.max(0))
        .fetch_all(self.pool())
        .await?;
        let items = rows
            .iter()
            .map(|r| {
                Ok(AuditRow {
                    at: r.try_get("at")?,
                    username: r.try_get("username")?,
                    action: r.try_get("action")?,
                    outcome: r.try_get("outcome")?,
                    details: r.try_get("details")?,
                    job_id: r.try_get("job_id")?,
                    ip: r.try_get("ip")?,
                })
            })
            .collect::<Result<_, DbError>>()?;
        Ok((items, total))
    }

    /// Distinct action names, for the filter list.
    pub async fn audit_actions(&self) -> Result<Vec<String>, DbError> {
        let rows: Vec<String> = sqlx::query_scalar(
            self.sql("SELECT DISTINCT action FROM audit_events ORDER BY action LIMIT 500"),
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows)
    }

    pub async fn audit_page(
        &self,
        page: i64,
        size: i64,
    ) -> Result<(Vec<AuditApiRow>, i64), DbError> {
        let total: i64 = sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM audit_events"))
            .fetch_one(self.pool())
            .await?;
        let rows = sqlx::query(self.sql(
            "SELECT id, at, username, action, outcome, transport, endpoint_id, job_id FROM audit_events \
             ORDER BY id DESC LIMIT ? OFFSET ?",
        ))
        .bind(size)
        .bind(page.saturating_mul(size))
        .fetch_all(self.pool())
        .await?;
        let items = rows
            .iter()
            .map(|r| {
                Ok(AuditApiRow {
                    id: r.try_get("id")?,
                    at: r.try_get("at")?,
                    username: r.try_get("username")?,
                    action: r.try_get("action")?,
                    outcome: r.try_get("outcome")?,
                    transport: r.try_get("transport")?,
                    endpoint_id: r.try_get("endpoint_id")?,
                    job_id: r.try_get("job_id")?,
                })
            })
            .collect::<Result<_, DbError>>()?;
        Ok((items, total))
    }

    /// (time, details) of one action since `since`, oldest first.
    pub async fn audit_by_action(
        &self,
        action: &str,
        since: i64,
    ) -> Result<Vec<(i64, String)>, DbError> {
        let rows = sqlx::query(self.sql(
            "SELECT at, details FROM audit_events WHERE action = ? AND at >= ? ORDER BY at LIMIT 5000",
        ))
        .bind(action)
        .bind(since)
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get("at")?,
                    r.try_get::<Option<String>, _>("details")?
                        .unwrap_or_default(),
                ))
            })
            .collect()
    }
}

// ---- hash chain ----

/// Domain tag of the row encoding; a different encoding would get a new tag.
const DOMAIN: &[u8] = b"palisade-audit-chain-v1\n";
/// Rows read per query while verifying.
const PAGE: i64 = 500;

/// One audit row with its place in the chain, as stored and as forwarded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainedRow {
    pub id: i64,
    pub seq: i64,
    /// Unix milliseconds.
    pub at: i64,
    pub user: Option<String>,
    pub action: String,
    pub outcome: Option<String>,
    pub details: Option<String>,
    pub job_id: Option<String>,
    pub transport: Option<String>,
    pub endpoint_id: Option<i64>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

fn clip(s: Option<&str>, n: usize) -> Option<String> {
    s.map(|s| s.chars().take(n).collect())
}

impl ChainedRow {
    /// The entry cut to the column sizes, so every backend stores exactly what is hashed.
    fn from_entry(e: &AuditEntry) -> Self {
        Self {
            user: clip(e.username.as_deref(), 64),
            action: e.action.chars().take(64).collect(),
            outcome: clip(Some(e.outcome), 64),
            details: clip(e.details.as_deref(), 2000),
            job_id: clip(e.job_id.as_deref(), 36),
            transport: clip(e.transport, 32),
            endpoint_id: e.endpoint_id,
            ip: clip(e.ip.as_deref(), 64),
            user_agent: clip(e.user_agent.as_deref(), 255),
            ..Self::default()
        }
    }

    /// Lowercase hex SHA-256 of: the domain tag, then `prev_hash`, `seq`, `at`, user,
    /// action, outcome, details, job id, transport, endpoint id, address and user agent.
    /// A text is `0x00` when absent, else `0x01`, its UTF-8 length as 8 bytes big-endian
    /// and its bytes; a number is `0x00` when absent, else `0x01` and 8 bytes big-endian
    /// two's complement. The row id is not covered (it is assigned by the database);
    /// `seq` orders the chain.
    pub fn expected_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        let text = |h: &mut Sha256, v: Option<&str>| match v {
            None => h.update([0u8]),
            Some(s) => {
                h.update([1u8]);
                h.update((s.len() as u64).to_be_bytes());
                h.update(s.as_bytes());
            }
        };
        let num = |h: &mut Sha256, v: Option<i64>| match v {
            None => h.update([0u8]),
            Some(n) => {
                h.update([1u8]);
                h.update(n.to_be_bytes());
            }
        };
        text(&mut h, Some(&self.prev_hash));
        num(&mut h, Some(self.seq));
        num(&mut h, Some(self.at));
        text(&mut h, self.user.as_deref());
        text(&mut h, Some(&self.action));
        text(&mut h, self.outcome.as_deref());
        text(&mut h, self.details.as_deref());
        text(&mut h, self.job_id.as_deref());
        text(&mut h, self.transport.as_deref());
        num(&mut h, self.endpoint_id);
        text(&mut h, self.ip.as_deref());
        text(&mut h, self.user_agent.as_deref());
        hex(&h.finalize())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `prev_hash` of the first chained row: SHA-256 of the domain tag, `genesis\n`
/// and the last pre-chain row id (8 bytes big-endian), so the chain is tied to the
/// point where migration 0012 started it.
pub fn genesis_hash(genesis_after: i64) -> String {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(b"genesis\n");
    h.update(genesis_after.to_be_bytes());
    hex(&h.finalize())
}

/// A chain head or checkpoint, for external anchoring (syslog, OTLP, the digest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    /// `head` (after a verification) or `checkpoint` (after retention deleted rows).
    pub kind: &'static str,
    pub seq: i64,
    pub hash: String,
    /// `ok`, `broken`, or `unknown` when not verified with it.
    pub status: &'static str,
    pub first_broken: Option<i64>,
    pub at: i64,
}

/// Where chained rows and anchors go after they are stored (the forwarders).
/// Implementations must never block.
pub trait AuditSink: Send + Sync {
    fn offer(&self, row: &ChainedRow);
    fn anchor(&self, a: &Anchor);
}

/// The sink, set once at start; shared by every clone of the `Db`.
#[derive(Clone, Default)]
pub struct SinkSlot(Arc<OnceLock<Arc<dyn AuditSink>>>);

impl std::fmt::Debug for SinkSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() {
            "SinkSlot(set)"
        } else {
            "SinkSlot(empty)"
        })
    }
}

/// The result of checking the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub ok: bool,
    /// Chained rows whose hash and link were checked.
    pub checked: i64,
    /// Rows from before the chain (or before its anchor) that cannot be checked.
    pub unchecked: i64,
    /// The first row that fails, when one does.
    pub first_broken: Option<i64>,
    pub reason: Option<String>,
    pub head_seq: i64,
    pub head_hash: String,
    /// When it ran (unix ms).
    pub at: i64,
}

/// The `audit_chain` row.
#[derive(Debug, Clone)]
struct ChainState {
    genesis_after: i64,
    seq: i64,
    head_hash: Option<String>,
    anchor_id: Option<i64>,
    anchor_seq: Option<i64>,
    anchor_hash: Option<String>,
}

impl ChainState {
    /// (rows up to this id are not checked, next expected seq, next expected prev hash).
    fn start(&self) -> (i64, i64, String) {
        match (self.anchor_id, self.anchor_seq, &self.anchor_hash) {
            (Some(id), Some(seq), Some(h)) => (id, seq + 1, h.clone()),
            _ => (self.genesis_after, 1, genesis_hash(self.genesis_after)),
        }
    }

    fn head(&self) -> (i64, String) {
        let h = self
            .head_hash
            .clone()
            .unwrap_or_else(|| genesis_hash(self.genesis_after));
        (self.seq, h)
    }
}

/// How a walk over the rows ended.
enum Walked {
    /// Every row checked; the last one as (id, seq, hash), if any, and the row at
    /// the sequence asked for as (id, hash).
    Ok {
        checked: i64,
        last: Option<(i64, i64, String)>,
        at_seq: Option<(i64, String)>,
    },
    Broken {
        checked: i64,
        id: i64,
        reason: String,
        /// The last good row before it, as (id, seq, hash).
        last: Option<(i64, i64, String)>,
    },
}

fn stored(r: &sqlx::any::AnyRow) -> Result<(ChainedRow, bool), DbError> {
    let seq: Option<i64> = r.try_get("chain_seq")?;
    let prev: Option<String> = r.try_get("prev_hash")?;
    let hash: Option<String> = r.try_get("row_hash")?;
    let chained = seq.is_some() && prev.is_some() && hash.is_some();
    Ok((
        ChainedRow {
            id: r.try_get("id")?,
            seq: seq.unwrap_or_default(),
            at: r.try_get("at")?,
            user: r.try_get("username")?,
            action: r.try_get("action")?,
            outcome: r.try_get("outcome")?,
            details: r.try_get("details")?,
            job_id: r.try_get("job_id")?,
            transport: r.try_get("transport")?,
            endpoint_id: r.try_get("endpoint_id")?,
            ip: r.try_get("ip")?,
            user_agent: r.try_get("user_agent")?,
            prev_hash: prev.unwrap_or_default(),
            hash: hash.unwrap_or_default(),
        },
        chained,
    ))
}

impl Db {
    pub fn set_audit_sink(&self, sink: Arc<dyn AuditSink>) -> bool {
        self.audit_sink.0.set(sink).is_ok()
    }

    fn audit_anchor_out(&self, a: &Anchor) {
        if let Some(s) = self.audit_sink.0.get() {
            s.anchor(a);
        }
    }

    async fn chain_state(&self) -> Result<Option<ChainState>, DbError> {
        let Some(r) = sqlx::query(self.sql(
            "SELECT genesis_after, seq, head_hash, anchor_id, anchor_seq, anchor_hash FROM audit_chain WHERE id = 1",
        ))
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(ChainState {
            genesis_after: r.try_get("genesis_after")?,
            seq: r.try_get("seq")?,
            head_hash: r.try_get("head_hash")?,
            anchor_id: r.try_get("anchor_id")?,
            anchor_seq: r.try_get("anchor_seq")?,
            anchor_hash: r.try_get("anchor_hash")?,
        }))
    }

    /// The chain head as (seq, hash); seq 0 and the genesis hash before the first row.
    pub async fn audit_chain_head(&self) -> Result<Option<(i64, String)>, DbError> {
        Ok(self.chain_state().await?.map(|s| s.head()))
    }

    /// Check rows after `after` in id order, starting from `seq` and `prev`, to the end
    /// or through row id `through`. Rows added meanwhile continue the chain and are
    /// checked too. Also returns the row at sequence `mark` (the head when the check began).
    async fn walk(
        &self,
        after: i64,
        mut seq: i64,
        mut prev: String,
        mark: Option<i64>,
        through: Option<i64>,
    ) -> Result<Walked, DbError> {
        let mut checked = 0;
        let mut last: Option<(i64, i64, String)> = None;
        let mut at_seq = mark
            .filter(|m| *m == seq - 1)
            .map(|_| (after, prev.clone()));
        let mut cursor = after;
        loop {
            let rows = sqlx::query(self.sql(
                "SELECT id, at, username, action, outcome, details, job_id, transport, endpoint_id, ip, user_agent, \
                 chain_seq, prev_hash, row_hash FROM audit_events WHERE id > ? AND id <= ? ORDER BY id LIMIT ?",
            ))
            .bind(cursor)
            .bind(through.unwrap_or(i64::MAX))
            .bind(PAGE)
            .fetch_all(self.pool())
            .await?;
            let n = rows.len();
            for r in &rows {
                let (row, chained) = stored(r)?;
                cursor = row.id;
                let broken = |reason: String| Walked::Broken {
                    checked,
                    id: row.id,
                    reason,
                    last: last.clone(),
                };
                if !chained {
                    return Ok(broken("the row is not chained".into()));
                }
                if row.seq != seq {
                    return Ok(broken(format!(
                        "expected sequence {seq}, found {}: a row before it is missing or rows were reordered",
                        row.seq
                    )));
                }
                if row.prev_hash != prev {
                    return Ok(broken(
                        "it does not link to the row before it (that row was removed or changed)"
                            .into(),
                    ));
                }
                if row.expected_hash() != row.hash {
                    return Ok(broken(
                        "its content does not match its hash (the row was changed)".into(),
                    ));
                }
                checked += 1;
                seq += 1;
                prev = row.hash.clone();
                if mark == Some(row.seq) {
                    at_seq = Some((row.id, row.hash.clone()));
                }
                last = Some((row.id, row.seq, row.hash));
            }
            if n < PAGE as usize {
                return Ok(Walked::Ok {
                    checked,
                    last,
                    at_seq,
                });
            }
        }
    }

    /// Verify the whole chain: every row after the genesis or anchor, in order, up to
    /// the head as it was when the check started.
    pub async fn verify_audit_chain(&self) -> Result<Verification, DbError> {
        let first = self.verify_once().await?;
        if first.0.ok {
            return Ok(first.0);
        }
        // Retention or a re-anchor moved the start during the walk: check once more.
        let moved = self.chain_state().await?.map(|s| s.anchor_id) != Some(first.1);
        if moved {
            return Ok(self.verify_once().await?.0);
        }
        Ok(first.0)
    }

    async fn verify_once(&self) -> Result<(Verification, Option<i64>), DbError> {
        let at = now_ms();
        let Some(st) = self.chain_state().await? else {
            return Ok((
                Verification {
                    ok: false,
                    checked: 0,
                    unchecked: 0,
                    first_broken: None,
                    reason: Some("the chain head row (audit_chain) is missing".into()),
                    head_seq: 0,
                    head_hash: String::new(),
                    at,
                },
                None,
            ));
        };
        let (start, seq, prev) = st.start();
        let (head_seq, head_hash) = st.head();
        let unchecked: i64 =
            sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM audit_events WHERE id <= ?"))
                .bind(start)
                .fetch_one(self.pool())
                .await?;
        let mut v = Verification {
            ok: true,
            checked: 0,
            unchecked,
            first_broken: None,
            reason: None,
            head_seq,
            head_hash: head_hash.clone(),
            at,
        };
        match self
            .walk(start, seq, prev.clone(), Some(head_seq), None)
            .await?
        {
            Walked::Broken {
                checked,
                id,
                reason,
                ..
            } => {
                v.ok = false;
                v.checked = checked;
                v.first_broken = Some(id);
                v.reason = Some(reason);
            }
            Walked::Ok {
                checked,
                last,
                at_seq,
            } => {
                v.checked = checked;
                let (last_id, last_seq, _) = last.unwrap_or((start, seq - 1, prev));
                match at_seq {
                    _ if last_seq < head_seq => {
                        v.ok = false;
                        v.first_broken = (last_id > start).then_some(last_id);
                        v.reason = Some(format!(
                            "the head is at sequence {head_seq} but the log ends at {last_seq}: rows at the end were removed"
                        ));
                    }
                    Some((_, h)) if h == head_hash => {}
                    other => {
                        v.ok = false;
                        let id = other.map_or(last_id, |(id, _)| id);
                        v.first_broken = (id > start).then_some(id);
                        v.reason =
                            Some("the row at the head does not match the stored chain head".into());
                    }
                }
            }
        }
        Ok((v, st.anchor_id))
    }

    /// Retention: delete entries older than `before_ms`, as a prefix of the log. Chained
    /// rows are verified before they go, and the last deleted one becomes the anchor
    /// that verification starts from. A broken row and everything after it is kept.
    pub async fn prune_audit(&self, before_ms: i64) -> Result<u64, DbError> {
        let p: Option<i64> =
            sqlx::query_scalar(self.sql("SELECT MAX(id) FROM audit_events WHERE at < ?"))
                .bind(before_ms)
                .fetch_one(self.pool())
                .await?;
        let Some(p) = p else { return Ok(0) };
        let Some(st) = self.chain_state().await? else {
            tracing::error!(
                event = "audit.prune_held",
                "the audit chain head row is missing; old audit events are kept"
            );
            return Ok(0);
        };
        let (start, seq, prev) = st.start();
        let mut limit = p;
        let mut anchor = None;
        if p > start {
            match self.walk(start, seq, prev, None, Some(p)).await? {
                Walked::Ok { last, .. } => anchor = last,
                Walked::Broken {
                    id, reason, last, ..
                } => {
                    tracing::error!(
                        event = "audit.prune_held",
                        row = id,
                        reason = %reason,
                        "the audit hash chain is broken; events from this row on are kept as evidence"
                    );
                    limit = id - 1;
                    anchor = last;
                }
            }
        }
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql("UPDATE audit_chain SET updated_at = ? WHERE id = 1"))
            .bind(now_ms())
            .execute(&mut *tx)
            .await?;
        let current: Option<i64> =
            sqlx::query_scalar(self.sql("SELECT anchor_id FROM audit_chain WHERE id = 1"))
                .fetch_one(&mut *tx)
                .await?;
        // Another instance pruned at least this far, or nothing old is left to delete.
        if current.is_some_and(|a| a >= limit) || limit <= 0 {
            tx.commit().await?;
            return Ok(0);
        }
        let moved = match &anchor {
            Some((id, seq, hash)) if *id > start => {
                let now: Option<Option<String>> =
                    sqlx::query_scalar(self.sql("SELECT row_hash FROM audit_events WHERE id = ?"))
                        .bind(*id)
                        .fetch_optional(&mut *tx)
                        .await?;
                if now.flatten().as_deref() != Some(hash.as_str()) {
                    tracing::error!(
                        event = "audit.prune_held",
                        row = *id,
                        "an audit row changed while retention checked it; nothing was deleted"
                    );
                    return Ok(0);
                }
                Some((*id, *seq, hash.clone()))
            }
            _ => None,
        };
        let deleted = sqlx::query(self.sql("DELETE FROM audit_events WHERE id <= ?"))
            .bind(limit)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let at = now_ms();
        if let Some((id, seq, hash)) = &moved {
            sqlx::query(self.sql(
                "UPDATE audit_chain SET anchor_id = ?, anchor_seq = ?, anchor_hash = ?, anchor_at = ? WHERE id = 1",
            ))
            .bind(*id)
            .bind(*seq)
            .bind(hash.as_str())
            .bind(at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        if let Some((id, seq, hash)) = moved {
            tracing::info!(
                event = "audit.checkpoint",
                row = id,
                seq,
                hash = %hash,
                "audit retention: verification now starts after this row"
            );
            self.audit_anchor_out(&Anchor {
                kind: "checkpoint",
                seq,
                hash,
                status: "ok",
                first_broken: None,
                at,
            });
        }
        Ok(deleted)
    }

    /// Accept the log as it is now: verification starts after the newest row, from the
    /// newest chained row's sequence and hash. For a chain that is known to be broken
    /// (`palisade audit reanchor`); the rows stay, unverified. Returns the new anchor.
    pub async fn reanchor_audit_chain(&self) -> Result<Anchor, DbError> {
        let mut tx = self.pool().begin().await?;
        let n = sqlx::query(self.sql("UPDATE audit_chain SET updated_at = ? WHERE id = 1"))
            .bind(now_ms())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            let max: Option<i64> = sqlx::query_scalar(self.sql("SELECT MAX(id) FROM audit_events"))
                .fetch_one(&mut *tx)
                .await?;
            sqlx::query(self.sql(
                "INSERT INTO audit_chain (id, genesis_after, seq, updated_at) VALUES (1, ?, 0, ?)",
            ))
            .bind(max.unwrap_or(0))
            .bind(now_ms())
            .execute(&mut *tx)
            .await?;
        }
        let r = sqlx::query(
            self.sql("SELECT seq, head_hash, genesis_after FROM audit_chain WHERE id = 1"),
        )
        .fetch_one(&mut *tx)
        .await?;
        let (mut seq, genesis_after): (i64, i64) = (r.try_get("seq")?, r.try_get("genesis_after")?);
        let mut hash = r
            .try_get::<Option<String>, _>("head_hash")?
            .unwrap_or_else(|| genesis_hash(genesis_after));
        if let Some(last) = sqlx::query(self.sql(
            "SELECT chain_seq, row_hash FROM audit_events WHERE chain_seq IS NOT NULL AND row_hash IS NOT NULL \
             ORDER BY chain_seq DESC LIMIT 1",
        ))
        .fetch_optional(&mut *tx)
        .await?
        {
            seq = last.try_get("chain_seq")?;
            hash = last.try_get("row_hash")?;
        }
        let max: Option<i64> = sqlx::query_scalar(self.sql("SELECT MAX(id) FROM audit_events"))
            .fetch_one(&mut *tx)
            .await?;
        let at = now_ms();
        sqlx::query(self.sql(
            "UPDATE audit_chain SET seq = ?, head_hash = ?, anchor_id = ?, anchor_seq = ?, anchor_hash = ?, anchor_at = ? WHERE id = 1",
        ))
        .bind(seq)
        .bind(hash.as_str())
        .bind(max.unwrap_or(genesis_after).max(genesis_after))
        .bind(seq)
        .bind(hash.as_str())
        .bind(at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let a = Anchor {
            kind: "checkpoint",
            seq,
            hash,
            status: "unknown",
            first_broken: None,
            at,
        };
        self.audit_anchor_out(&a);
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> ChainedRow {
        ChainedRow {
            id: 7,
            seq: 3,
            at: 1_700_000_000_000,
            user: Some("admin".into()),
            action: "LOGIN".into(),
            outcome: Some("OK".into()),
            prev_hash: genesis_hash(0),
            ..ChainedRow::default()
        }
    }

    #[test]
    fn hash_is_stable_and_covers_every_field() {
        let base = row();
        let h = base.expected_hash();
        assert_eq!(h.len(), 64);
        assert_eq!(h, row().expected_hash());
        // The id is assigned by the database and is not covered.
        assert_eq!(h, ChainedRow { id: 99, ..row() }.expected_hash());
        let variants = [
            ChainedRow { seq: 4, ..row() },
            ChainedRow { at: 1, ..row() },
            ChainedRow {
                user: None,
                ..row()
            },
            ChainedRow {
                user: Some(String::new()),
                ..row()
            },
            ChainedRow {
                action: "LOGOUT".into(),
                ..row()
            },
            ChainedRow {
                outcome: None,
                ..row()
            },
            ChainedRow {
                details: Some("x".into()),
                ..row()
            },
            ChainedRow {
                job_id: Some("j".into()),
                ..row()
            },
            ChainedRow {
                transport: Some("UI".into()),
                ..row()
            },
            ChainedRow {
                endpoint_id: Some(0),
                ..row()
            },
            ChainedRow {
                ip: Some("::1".into()),
                ..row()
            },
            ChainedRow {
                user_agent: Some("ua".into()),
                ..row()
            },
            ChainedRow {
                prev_hash: genesis_hash(1),
                ..row()
            },
        ];
        for v in variants {
            assert_ne!(v.expected_hash(), h, "{v:?}");
        }
    }

    #[test]
    fn encoding_is_unambiguous() {
        // Moving text between neighbouring fields changes the hash.
        let a = ChainedRow {
            user: Some("ab".into()),
            action: "c".into(),
            ..row()
        };
        let b = ChainedRow {
            user: Some("a".into()),
            action: "bc".into(),
            ..row()
        };
        assert_ne!(a.expected_hash(), b.expected_hash());
        let c = ChainedRow {
            details: Some(String::new()),
            job_id: None,
            ..row()
        };
        let d = ChainedRow {
            details: None,
            job_id: Some(String::new()),
            ..row()
        };
        assert_ne!(c.expected_hash(), d.expected_hash());
    }

    #[test]
    fn entries_are_cut_to_the_columns() {
        let e = AuditEntry {
            username: Some("u".repeat(100)),
            action: "A",
            outcome: "OK",
            details: Some("é".repeat(3000)),
            user_agent: Some("x".repeat(300)),
            ..Default::default()
        };
        let r = ChainedRow::from_entry(&e);
        assert_eq!(r.user.as_deref().map(|s| s.chars().count()), Some(64));
        assert_eq!(r.details.as_deref().map(|s| s.chars().count()), Some(2000));
        assert_eq!(r.user_agent.as_deref().map(str::len), Some(255));
    }

    #[test]
    fn genesis_depends_on_the_boundary() {
        assert_ne!(genesis_hash(0), genesis_hash(1));
        assert_eq!(genesis_hash(5), genesis_hash(5));
    }
}
