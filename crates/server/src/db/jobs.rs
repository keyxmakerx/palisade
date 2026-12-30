//! Scan jobs. Claiming is an atomic `UPDATE ... WHERE status = 'QUEUED'`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, new_id, now_ms, triage};

pub const QUEUED: &str = "QUEUED";
pub const RUNNING: &str = "RUNNING";
pub const FINISHED: &str = "FINISHED";

pub const OK: &str = "OK";
pub const VIRUS_FOUND: &str = "VIRUS_FOUND";
pub const ERROR: &str = "ERROR";

/// Per job, at most this many detection lines and this many error lines are
/// stored; the rest are counted in `results_omitted` (every line is still logged).
pub const MAX_STORED_LINES: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobFileError {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub verdict: Option<String>,
    pub target: String,
    pub sha256: Option<String>,
    pub size_bytes: Option<i64>,
    pub endpoint_id: Option<i64>,
    pub schedule_id: Option<String>,
    /// Set when a remote agent runs the job instead of this server.
    pub agent_id: Option<i64>,
    pub submitted_by: Option<String>,
    pub transport: Option<String>,
    pub submitted_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub files_scanned: i64,
    /// `{path: [signature, ...]}`, the Java format.
    pub detections: BTreeMap<String, Vec<String>>,
    pub errors: Vec<JobFileError>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    /// Result lines left out of `detections` and `errors` by the storage cap.
    pub results_omitted: i64,
    /// A signed approval (JSON) for an agent that runs this kind only with one.
    pub approval: Option<String>,
    /// The full scan this job belongs to, when its schedule skips unchanged files.
    pub skip_cycle: Option<i64>,
    /// Part of the full scan itself, not a run for changes.
    pub full_scan: bool,
    /// Files left out because this full scan already found them clean.
    pub files_skipped: Option<i64>,
    /// The scan stopped before it had been through the whole folder.
    pub incomplete: bool,
    pub always_scanned: Option<String>,
    /// clamd there reports files over its size limits; `None` when that can't be seen.
    pub limits_alert: Option<bool>,
}

impl Job {
    pub fn signatures(&self) -> Vec<String> {
        let mut v: Vec<String> = self.detections.values().flatten().cloned().collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn duration_ms(&self) -> Option<i64> {
        Some(self.finished_at? - self.started_at?)
    }
}

/// What a caller supplies to create a job.
pub struct NewJob<'a> {
    pub kind: &'a str,
    pub target: &'a str,
    pub endpoint_id: Option<i64>,
    pub schedule_id: Option<&'a str>,
    pub agent_id: Option<i64>,
    pub submitted_by: Option<&'a str>,
    pub transport: &'a str,
    /// Start as RUNNING (uploads scan inside the request).
    pub running: bool,
    /// Leave out files known clean: the full scan's number, and whether this is a full run.
    pub skip: Option<(i64, bool)>,
}

/// The result written when a job finishes.
#[derive(Debug, Default)]
pub struct Outcome {
    pub verdict: &'static str,
    pub files_scanned: i64,
    pub detections: BTreeMap<String, Vec<String>>,
    pub errors: Vec<JobFileError>,
    pub error_code: Option<&'static str>,
    pub error_message: Option<String>,
    pub sha256: Option<String>,
    pub size_bytes: Option<i64>,
    /// SHA-256 of detected files whose bytes Palisade streamed itself, by path.
    pub hashes: BTreeMap<String, String>,
    /// When the scan ended, as its agent claims; `None` is now.
    pub happened_at: Option<i64>,
    /// Files left out as unchanged; `None` when everything was scanned.
    pub files_skipped: Option<i64>,
    pub incomplete: bool,
    /// File systems whose files are scanned every time, comma-separated.
    pub always_scanned: Option<String>,
    /// clamd there reports files over its size limits; `None` when that can't be seen.
    pub limits_alert: Option<bool>,
}

impl Outcome {
    /// Whether part of the folder may not have been looked at. A folder that is missing or
    /// refused is not "part of" anything: it fails loudly on its own.
    fn stopped_early(&self) -> bool {
        self.incomplete
            || (self.errors.is_empty()
                && self.error_code.is_some_and(|c| {
                    !matches!(c, crate::scan::PATH_MISSING | crate::scan::POLICY_REJECTED)
                }))
    }
}

/// The stored view of an outcome: at most `MAX_STORED_LINES` detection and
/// error lines each, plus how many were left out.
pub fn capped(o: &Outcome) -> (BTreeMap<String, Vec<String>>, Vec<JobFileError>, i64) {
    let mut omitted = 0usize;
    let mut kept = 0usize;
    let mut det: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, sigs) in &o.detections {
        for sig in sigs {
            if kept < MAX_STORED_LINES {
                det.entry(path.clone()).or_default().push(sig.clone());
                kept += 1;
            } else {
                omitted += 1;
            }
        }
    }
    let errs: Vec<JobFileError> = o.errors.iter().take(MAX_STORED_LINES).cloned().collect();
    omitted += o.errors.len() - errs.len();
    (det, errs, i64::try_from(omitted).unwrap_or(i64::MAX))
}

#[derive(Debug, Default)]
pub struct JobFilter {
    pub status: Option<String>,
    pub verdict: Option<String>,
    pub endpoint_id: Option<i64>,
    pub kind: Option<String>,
    pub agent_id: Option<i64>,
    /// Substring of the target or submitter.
    pub text: Option<String>,
    pub not_text: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
}

/// LIKE pattern for a substring; `!` escapes wildcards on every backend.
pub fn like_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('%');
    for c in s.chars() {
        if matches!(c, '%' | '_' | '!') {
            out.push('!');
        }
        out.push(c);
    }
    out.push('%');
    out
}

macro_rules! job_where {
    ($tail:literal) => {
        concat!(
            "WHERE (? IS NULL OR status = ?) AND (? IS NULL OR verdict = ?) AND (? IS NULL OR endpoint_id = ?) \
             AND (? IS NULL OR kind = ?) AND (? IS NULL OR agent_id = ?) \
             AND (? IS NULL OR target LIKE ? ESCAPE '!' OR submitted_by LIKE ? ESCAPE '!') \
             AND (? IS NULL OR (target NOT LIKE ? ESCAPE '!' AND (submitted_by IS NULL OR submitted_by NOT LIKE ? ESCAPE '!'))) \
             AND (? IS NULL OR submitted_at >= ?) AND (? IS NULL OR submitted_at < ?) ",
            $tail
        )
    };
}

macro_rules! bind_jobs {
    ($q:expr, $f:expr) => {{
        let f = $f;
        let t = f.text.as_deref().map(like_pattern);
        let n = f.not_text.as_deref().map(like_pattern);
        $q.bind(f.status.clone())
            .bind(f.status.clone())
            .bind(f.verdict.clone())
            .bind(f.verdict.clone())
            .bind(f.endpoint_id)
            .bind(f.endpoint_id)
            .bind(f.kind.clone())
            .bind(f.kind.clone())
            .bind(f.agent_id)
            .bind(f.agent_id)
            .bind(t.clone())
            .bind(t.clone())
            .bind(t)
            .bind(n.clone())
            .bind(n.clone())
            .bind(n)
            .bind(f.since)
            .bind(f.since)
            .bind(f.until)
            .bind(f.until)
    }};
}

fn from_row(r: &AnyRow) -> Result<Job, DbError> {
    let det: Option<String> = r.try_get("detections_json")?;
    let err: Option<String> = r.try_get("errors_json")?;
    Ok(Job {
        id: r.try_get("id")?,
        kind: r.try_get("kind")?,
        status: r.try_get("status")?,
        verdict: r.try_get("verdict")?,
        target: r.try_get("target")?,
        sha256: r.try_get("sha256")?,
        size_bytes: r.try_get("size_bytes")?,
        endpoint_id: r.try_get("endpoint_id")?,
        schedule_id: r.try_get("schedule_id")?,
        agent_id: r.try_get("agent_id")?,
        submitted_by: r.try_get("submitted_by")?,
        transport: r.try_get("transport")?,
        submitted_at: r.try_get("submitted_at")?,
        started_at: r.try_get("started_at")?,
        finished_at: r.try_get("finished_at")?,
        files_scanned: r.try_get("files_scanned")?,
        // Unreadable JSON shows as empty rather than failing the page.
        detections: det
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        errors: err
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        error_code: r.try_get("error_code")?,
        error_message: r.try_get("error_message")?,
        results_omitted: r.try_get("results_omitted")?,
        approval: r.try_get("approval")?,
        skip_cycle: r.try_get("skip_cycle")?,
        full_scan: r.try_get::<i64, _>("full_scan")? != 0,
        files_skipped: r.try_get("files_skipped")?,
        incomplete: r.try_get::<i64, _>("incomplete")? != 0,
        always_scanned: r.try_get("always_scanned")?,
        limits_alert: r.try_get::<Option<i64>, _>("limits_alert")?.map(|v| v != 0),
    })
}

macro_rules! select {
    ($($tail:tt)+) => {
        concat!(
            "SELECT id, kind, status, verdict, target, sha256, size_bytes, endpoint_id, schedule_id, agent_id, ",
            "submitted_by, transport, submitted_at, started_at, finished_at, files_scanned, detections_json, ",
            "errors_json, error_code, error_message, results_omitted, approval, skip_cycle, full_scan, files_skipped, ",
            "incomplete, always_scanned, limits_alert FROM scan_jobs ",
            $($tail)+
        )
    };
}

impl Db {
    pub async fn create_job(&self, j: NewJob<'_>) -> Result<Job, DbError> {
        let id = new_id();
        let now = now_ms();
        let (status, started) = if j.running {
            (RUNNING, Some(now))
        } else {
            (QUEUED, None)
        };
        sqlx::query(self.sql(
            "INSERT INTO scan_jobs (id, kind, status, target, endpoint_id, schedule_id, agent_id, submitted_by, \
             transport, submitted_at, started_at, files_scanned, skip_cycle, full_scan) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
        ))
        .bind(&id)
        .bind(j.kind)
        .bind(status)
        .bind(j.target)
        .bind(j.endpoint_id)
        .bind(j.schedule_id)
        .bind(j.agent_id)
        .bind(j.submitted_by)
        .bind(j.transport)
        .bind(now)
        .bind(started)
        .bind(j.skip.map(|s| s.0))
        .bind(i64::from(j.skip.is_some_and(|s| s.1)))
        .execute(self.pool())
        .await?;
        self.job(&id).await?.ok_or(DbError::Missing)
    }

    pub async fn job(&self, id: &str) -> Result<Option<Job>, DbError> {
        let row = sqlx::query(self.sql(select!("WHERE id = ?")))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    /// Oldest queued job ids first, for this server (not agents).
    pub async fn queued_jobs(&self, limit: i64) -> Result<Vec<String>, DbError> {
        Ok(sqlx::query_scalar(self.sql(
            "SELECT id FROM scan_jobs WHERE status = 'QUEUED' AND agent_id IS NULL ORDER BY submitted_at, id LIMIT ?",
        ))
        .bind(limit)
        .fetch_all(self.pool())
        .await?)
    }

    /// Oldest queued (id, endpoint id) pairs for this server, leaving out jobs
    /// for `paused` endpoints; a job without an endpoint runs on `default_id`.
    pub async fn queued_jobs_except(
        &self,
        limit: i64,
        default_id: Option<i64>,
        paused: &[i64],
    ) -> Result<Vec<(String, Option<i64>)>, DbError> {
        // A fixed list keeps the SQL static; more paused endpoints than slots are filtered below.
        const SLOTS: usize = 8;
        let mut q = sqlx::query(self.sql(
            "SELECT id, endpoint_id FROM scan_jobs WHERE status = 'QUEUED' AND agent_id IS NULL \
             AND COALESCE(endpoint_id, ?) NOT IN (?, ?, ?, ?, ?, ?, ?, ?) \
             ORDER BY submitted_at, id LIMIT ?",
        ))
        .bind(default_id.unwrap_or(0));
        for i in 0..SLOTS {
            q = q.bind(paused.get(i).copied().unwrap_or(-1));
        }
        let extra = paused.len().saturating_sub(SLOTS);
        let rows = q
            .bind(limit.saturating_add(i64::try_from(extra).unwrap_or(0) * limit))
            .fetch_all(self.pool())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let id: String = r.try_get("id")?;
            let ep: Option<i64> = r.try_get("endpoint_id")?;
            if ep.or(default_id).is_some_and(|e| paused.contains(&e)) {
                continue;
            }
            out.push((id, ep));
        }
        out.truncate(usize::try_from(limit).unwrap_or(0));
        Ok(out)
    }

    /// Queued jobs of this server that run on endpoint `id` (their own or, if
    /// none is set, the default) and were submitted before `before_ms`.
    pub async fn queued_jobs_for_endpoint(
        &self,
        id: i64,
        before_ms: i64,
        limit: i64,
    ) -> Result<Vec<Job>, DbError> {
        let rows = sqlx::query(self.sql(select!(
            "WHERE status = 'QUEUED' AND agent_id IS NULL AND submitted_at <= ? \
             AND (endpoint_id = ? OR (endpoint_id IS NULL AND EXISTS \
             (SELECT 1 FROM endpoints e WHERE e.id = ? AND e.is_default = 1 AND e.enabled = 1))) \
             ORDER BY submitted_at, id LIMIT ?"
        )))
        .bind(before_ms)
        .bind(id)
        .bind(id)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    /// How many queued jobs of this server wait for endpoint `id`.
    pub async fn queued_for_endpoint(&self, id: i64) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(self.sql(
            "SELECT COUNT(*) FROM scan_jobs WHERE status = 'QUEUED' AND agent_id IS NULL \
             AND (endpoint_id = ? OR (endpoint_id IS NULL AND EXISTS \
             (SELECT 1 FROM endpoints e WHERE e.id = ? AND e.is_default = 1 AND e.enabled = 1)))",
        ))
        .bind(id)
        .bind(id)
        .fetch_one(self.pool())
        .await?)
    }

    /// Put a RUNNING job back in the queue with the reason it could not run;
    /// false if it is no longer RUNNING (cancelled meanwhile).
    pub async fn requeue_job(&self, id: &str, code: &str, message: &str) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE scan_jobs SET status = 'QUEUED', started_at = NULL, error_code = ?, error_message = ? \
             WHERE id = ? AND status = 'RUNNING'",
        ))
        .bind(code)
        .bind(message)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// True if this caller won the job.
    pub async fn claim_job(&self, id: &str) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE scan_jobs SET status = 'RUNNING', started_at = ? WHERE id = ? AND status = 'QUEUED'",
        ))
        .bind(now_ms())
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn finish_job(&self, id: &str, o: &Outcome) -> Result<(), DbError> {
        self.write_outcome(id, o, None).await.map(|_| ())
    }

    async fn write_outcome(
        &self,
        id: &str,
        o: &Outcome,
        guard: Option<&str>,
    ) -> Result<u64, DbError> {
        let (detections, errors, omitted) = capped(o);
        let det = (!detections.is_empty())
            .then(|| serde_json::to_string(&detections))
            .transpose()
            .map_err(|e| DbError::Encode(e.to_string()))?;
        let err = (!errors.is_empty())
            .then(|| serde_json::to_string(&errors))
            .transpose()
            .map_err(|e| DbError::Encode(e.to_string()))?;
        let mut tx = self.pool().begin().await?;
        let now = now_ms();
        let r = sqlx::query(self.sql(
            "UPDATE scan_jobs SET status = 'FINISHED', verdict = ?, finished_at = ?, files_scanned = ?, \
             detections_json = ?, errors_json = ?, error_code = ?, error_message = ?, results_omitted = ?, \
             files_skipped = ?, incomplete = ?, always_scanned = ?, limits_alert = ?, sha256 = COALESCE(?, sha256), size_bytes = COALESCE(?, size_bytes) \
             WHERE id = ? AND (? IS NULL OR status = ?)",
        ))
        .bind(o.verdict)
        .bind(now)
        .bind(o.files_scanned)
        .bind(det)
        .bind(err)
        .bind(o.error_code)
        .bind(o.error_message.as_deref())
        .bind(omitted)
        .bind(o.files_skipped)
        .bind(i64::from(o.stopped_early()))
        .bind(o.always_scanned.as_deref())
        .bind(o.limits_alert.map(i64::from))
        .bind(o.sha256.as_deref())
        .bind(o.size_bytes)
        .bind(id)
        .bind(guard)
        .bind(guard)
        .execute(&mut *tx)
        .await?;
        // One row per hit, so the dashboard and Detections page need no JSON scans.
        if r.rows_affected() == 1 {
            // A whole upload is one file: its hash is the job's.
            let whole = (detections.len() == 1)
                .then_some(o.sha256.as_deref())
                .flatten();
            let (kind, agent): (String, Option<i64>) = {
                let r = sqlx::query(self.sql("SELECT kind, agent_id FROM scan_jobs WHERE id = ?"))
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
                (r.try_get("kind")?, r.try_get("agent_id")?)
            };
            for (path, sigs) in &detections {
                let sha = o
                    .hashes
                    .get(path)
                    .map(String::as_str)
                    .or(whole)
                    .filter(|h| crate::signature::is_sha256(h));
                for sig in sigs {
                    let sig: String = sig.chars().take(255).collect();
                    let key = triage::repeat_key(agent, path, &sig);
                    // The same file reported again keeps the state someone already gave it.
                    let last = sqlx::query(self.sql(triage::LAST_REPEAT))
                        .bind(&key)
                        .fetch_optional(&mut *tx)
                        .await?;
                    let c = match last {
                        Some(r) => triage::carry(&triage::Carried::read(&r)?, &kind, sha),
                        None => triage::Carried::default(),
                    };
                    sqlx::query(self.sql(
                        "INSERT INTO detections (job_id, found_at, path, signature, kind, endpoint_id, agent_id, sha256, \
                         triage, triage_by, triage_at, triage_note, repeat_key) \
                         SELECT id, ?, ?, ?, kind, endpoint_id, agent_id, ?, ?, ?, ?, ?, ? FROM scan_jobs WHERE id = ?",
                    ))
                    .bind(now)
                    .bind(path)
                    .bind(sig)
                    .bind(sha)
                    .bind(c.triage)
                    .bind(c.by)
                    .bind(c.at)
                    .bind(c.note)
                    .bind(key)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }
        tx.commit().await?;
        Ok(r.rows_affected())
    }

    /// Claim up to `n` of an agent's queued jobs, oldest first.
    pub async fn claim_agent_jobs(&self, agent_id: i64, n: i64) -> Result<Vec<Job>, DbError> {
        let ids: Vec<String> = sqlx::query_scalar(self.sql(
            "SELECT id FROM scan_jobs WHERE status = 'QUEUED' AND agent_id = ? ORDER BY submitted_at, id LIMIT ?",
        ))
        .bind(agent_id)
        .bind(n)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::new();
        for id in ids {
            if self.claim_job(&id).await?
                && let Some(j) = self.job(&id).await?
            {
                out.push(j);
            }
        }
        Ok(out)
    }

    /// Like [`Self::claim_agent_jobs`], leaving queued jobs for which `hold(kind, target,
    /// approved)` is true where they are (waiting for an approval). `held_kinds` are kinds
    /// held whatever their target until approved: the query skips those itself, so any
    /// number of them never hides a job behind them. The rest is read page by page.
    pub async fn claim_agent_jobs_where(
        &self,
        agent_id: i64,
        n: i64,
        held_kinds: &[&str],
        hold: impl Fn(&str, &str, bool) -> bool,
    ) -> Result<Vec<Job>, DbError> {
        /// Kinds the query itself can skip; more are left to `hold`.
        const SKIP: usize = 4;
        const PAGE: i64 = 200;
        let skip: Vec<&str> = (0..SKIP)
            .map(|i| {
                held_kinds
                    .get(i)
                    .or(held_kinds.first())
                    .copied()
                    .unwrap_or("")
            })
            .collect();
        let mut out = Vec::new();
        let mut after: (i64, String) = (i64::MIN, String::new());
        loop {
            let rows = sqlx::query(self.sql(
                "SELECT id, kind, target, approval, submitted_at FROM scan_jobs \
                 WHERE status = 'QUEUED' AND agent_id = ? \
                 AND (approval IS NOT NULL OR kind NOT IN (?, ?, ?, ?)) \
                 AND (submitted_at > ? OR (submitted_at = ? AND id > ?)) \
                 ORDER BY submitted_at, id LIMIT ?",
            ))
            .bind(agent_id)
            .bind(skip[0])
            .bind(skip[1])
            .bind(skip[2])
            .bind(skip[3])
            .bind(after.0)
            .bind(after.0)
            .bind(after.1.as_str())
            .bind(PAGE.max(n))
            .fetch_all(self.pool())
            .await?;
            let last = rows.len() < usize::try_from(PAGE.max(n)).unwrap_or(usize::MAX);
            for r in &rows {
                if i64::try_from(out.len()).unwrap_or(i64::MAX) >= n {
                    return Ok(out);
                }
                let (id, kind, target): (String, String, String) =
                    (r.try_get("id")?, r.try_get("kind")?, r.try_get("target")?);
                after = (r.try_get("submitted_at")?, id.clone());
                let approved = r.try_get::<Option<String>, _>("approval")?.is_some();
                if hold(&kind, &target, approved) {
                    continue;
                }
                if self.claim_job(&id).await?
                    && let Some(j) = self.job(&id).await?
                {
                    out.push(j);
                }
            }
            if last || i64::try_from(out.len()).unwrap_or(i64::MAX) >= n {
                return Ok(out);
            }
        }
    }

    /// Attach an approval to a queued job of this agent that has none yet; true if it did.
    pub async fn set_job_approval(
        &self,
        id: &str,
        agent_id: i64,
        approval: &str,
    ) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE scan_jobs SET approval = ? WHERE id = ? AND agent_id = ? AND status = 'QUEUED' AND approval IS NULL",
        ))
        .bind(approval)
        .bind(id)
        .bind(agent_id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// An agent's jobs in `status` (RUNNING or QUEUED).
    pub async fn agent_jobs(&self, agent_id: i64, status: &str) -> Result<Vec<Job>, DbError> {
        let rows = sqlx::query(self.sql(select!(
            "WHERE agent_id = ? AND status = ? ORDER BY submitted_at, id"
        )))
        .bind(agent_id)
        .bind(status)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(from_row).collect()
    }

    /// Finish a job only if it is still in `status`; true if this call did it.
    pub async fn finish_job_if(
        &self,
        id: &str,
        status: &str,
        o: &Outcome,
    ) -> Result<bool, DbError> {
        Ok(self.write_outcome(id, o, Some(status)).await? == 1)
    }

    /// Put a job given up on as lost back to RUNNING, so its agent's late result can finish it.
    pub async fn reopen_lost_job(&self, id: &str, agent_id: i64) -> Result<bool, DbError> {
        let r = sqlx::query(self.sql(
            "UPDATE scan_jobs SET status = 'RUNNING', verdict = NULL, finished_at = NULL, \
             error_code = NULL, error_message = NULL \
             WHERE id = ? AND agent_id = ? AND status = 'FINISHED' AND error_code = 'AGENT_LOST'",
        ))
        .bind(id)
        .bind(agent_id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// After a restart, this server's RUNNING jobs did not finish. Path and
    /// watched-file scans are queued again once, marked INTERRUPTED; one that
    /// was already interrupted, and every other kind (an upload is gone), is
    /// failed, so a scan that brings the server down cannot loop (N5).
    /// Returns (queued again, failed).
    pub async fn interrupt_running_jobs(&self) -> Result<(u64, u64), DbError> {
        let requeued = sqlx::query(self.sql(
            "UPDATE scan_jobs SET status = 'QUEUED', started_at = NULL, \
             error_code = 'INTERRUPTED', error_message = 'Interrupted by a restart; queued again.' \
             WHERE status = 'RUNNING' AND agent_id IS NULL AND kind IN ('PATH', 'WATCH') \
             AND (error_code IS NULL OR error_code <> 'INTERRUPTED')",
        ))
        .execute(self.pool())
        .await?;
        let failed = sqlx::query(self.sql(
            "UPDATE scan_jobs SET status = 'FINISHED', incomplete = 1, verdict = 'ERROR', finished_at = ?, \
             error_code = 'INTERRUPTED', error_message = 'Interrupted by a restart.' \
             WHERE status = 'RUNNING' AND agent_id IS NULL",
        ))
        .bind(now_ms())
        .execute(self.pool())
        .await?;
        Ok((requeued.rows_affected(), failed.rows_affected()))
    }

    /// Newest first, with the total count for paging.
    pub async fn list_jobs(
        &self,
        f: &JobFilter,
        page: i64,
        size: i64,
    ) -> Result<(Vec<Job>, i64), DbError> {
        let total: i64 = bind_jobs!(
            sqlx::query_scalar(
                self.sql(concat!("SELECT COUNT(*) FROM scan_jobs ", job_where!("")))
            ),
            f
        )
        .fetch_one(self.pool())
        .await?;
        let rows = bind_jobs!(
            sqlx::query(self.sql(select!(job_where!(
                "ORDER BY submitted_at DESC, id DESC LIMIT ? OFFSET ?"
            )))),
            f
        )
        .bind(size)
        .bind(page.saturating_mul(size))
        .fetch_all(self.pool())
        .await?;
        Ok((rows.iter().map(from_row).collect::<Result<_, _>>()?, total))
    }

    pub async fn count_active_jobs(&self) -> Result<(i64, i64), DbError> {
        let q: i64 =
            sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM scan_jobs WHERE status = 'QUEUED'"))
                .fetch_one(self.pool())
                .await?;
        let r: i64 =
            sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM scan_jobs WHERE status = 'RUNNING'"))
                .fetch_one(self.pool())
                .await?;
        Ok((q, r))
    }

    /// Finished jobs since `since_ms`: (total, virus found, error).
    pub async fn job_counts_since(&self, since_ms: i64) -> Result<(i64, i64, i64), DbError> {
        let count = |verdict: Option<&'static str>| async move {
            let q = match verdict {
                Some(_) => {
                    "SELECT COUNT(*) FROM scan_jobs WHERE status = 'FINISHED' AND submitted_at >= ? AND verdict = ?"
                }
                None => {
                    "SELECT COUNT(*) FROM scan_jobs WHERE status = 'FINISHED' AND submitted_at >= ?"
                }
            };
            let mut s = sqlx::query_scalar::<_, i64>(self.sql(q)).bind(since_ms);
            if let Some(v) = verdict {
                s = s.bind(v);
            }
            s.fetch_one(self.pool()).await
        };
        Ok((
            count(None).await?,
            count(Some(VIRUS_FOUND)).await?,
            count(Some(ERROR)).await?,
        ))
    }

    /// Delete finished jobs submitted before `before_ms` (N5). Jobs that found
    /// malware also have to be older than `detections_before_ms`.
    pub async fn prune_jobs(
        &self,
        before_ms: i64,
        detections_before_ms: i64,
    ) -> Result<u64, DbError> {
        let r = sqlx::query(self.sql(
            "DELETE FROM scan_jobs WHERE status = 'FINISHED' AND submitted_at < ? \
             AND (verdict IS NULL OR verdict <> 'VIRUS_FOUND' OR submitted_at < ?)",
        ))
        .bind(before_ms)
        .bind(detections_before_ms)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected())
    }
}
