//! What someone decided about a detection: open, acknowledged, resolved or a false
//! positive, with a note. A state never touches the file and never silences an alert.
//!
//! A nightly scan reports a file that is still there every night, as a new detection.
//! `repeat_key` ties those together: a state given to one also closes its older open
//! repeats, and a new repeat of a file already acknowledged keeps that state.

use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Db, DbError, now_ms};

/// How the filters name a detection nobody has dealt with; stored as NULL.
pub const OPEN: &str = "open";
pub const ACKNOWLEDGED: &str = "acknowledged";
pub const RESOLVED: &str = "resolved";
pub const FALSE_POSITIVE: &str = "false_positive";
pub const STATES: [&str; 4] = [OPEN, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE];

/// Longest note, in characters.
pub const NOTE_MAX: usize = 500;
/// Detections changed in one transaction, so other writers get their turn.
const BATCH: usize = 200;

/// The latest detection with the same host, path and signature.
pub(super) const LAST_REPEAT: &str = "SELECT triage, triage_by, triage_at, triage_note, sha256 FROM detections WHERE repeat_key = ? ORDER BY id DESC LIMIT 1";

/// Kinds where the path is only a name someone sent, so it says nothing about which file it is.
fn by_name_only(kind: &str) -> bool {
    kind == crate::scan::KIND_UPLOAD || kind == crate::appscan::KIND
}

/// One value per host, path and signature.
pub(super) fn repeat_key(agent: Option<i64>, path: &str, signature: &str) -> String {
    let mut h = Sha256::new();
    h.update(agent.map_or_else(|| "-".to_owned(), |a| a.to_string()));
    // The length keeps a path that contains the separator from passing for another one.
    h.update(format!("\n{}\n", path.len()));
    h.update(path);
    h.update(signature);
    format!("{:x}", h.finalize())
}

/// The state a new detection starts with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Carried {
    pub triage: Option<String>,
    pub by: Option<String>,
    pub at: Option<i64>,
    pub note: Option<String>,
    sha256: Option<String>,
}

impl Carried {
    pub(super) fn read(r: &AnyRow) -> Result<Self, DbError> {
        Ok(Self {
            triage: r.try_get("triage")?,
            by: r.try_get("triage_by")?,
            at: r.try_get("triage_at")?,
            note: r.try_get("triage_note")?,
            sha256: r.try_get("sha256")?,
        })
    }
}

/// What a repeat takes over from the detection before it. Contents known to differ start
/// open, and so does a file that was resolved: it is back. A false positive stays one only
/// when the hash proves it is the same file; otherwise it comes in as acknowledged.
pub(super) fn carry(last: &Carried, kind: &str, sha: Option<&str>) -> Carried {
    let same = match (last.sha256.as_deref(), sha) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    };
    let state = match last.triage.as_deref() {
        _ if same == Some(false) || (same.is_none() && by_name_only(kind)) => None,
        Some(FALSE_POSITIVE) if same == Some(true) => Some(FALSE_POSITIVE),
        Some(FALSE_POSITIVE | ACKNOWLEDGED) => Some(ACKNOWLEDGED),
        _ => None,
    };
    match state {
        Some(s) => Carried {
            triage: Some(s.to_owned()),
            sha256: None,
            ..last.clone()
        },
        None => Carried::default(),
    }
}

/// What a triage change did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Triaged {
    /// The chosen detections that still existed: (id, signature).
    pub changed: Vec<(i64, String)>,
    /// Older open detections of the same files that took the state too.
    pub repeats: u64,
}

impl Db {
    /// Give detections a state (`None` opens them again). `note`: `None` keeps the note
    /// each one has, an empty one removes it.
    pub async fn triage_detections(
        &self,
        ids: &[i64],
        state: Option<&str>,
        note: Option<&str>,
        by: &str,
    ) -> Result<Triaged, DbError> {
        let mut out = Triaged::default();
        let (by, at) = match state {
            Some(_) => (Some(by), Some(now_ms())),
            None => (None, None),
        };
        let text = note.filter(|n| !n.is_empty());
        for ids in ids.chunks(BATCH) {
            // Read first: a transaction that starts with a read can't always become a write on SQLite.
            let mut rows = Vec::with_capacity(ids.len());
            for id in ids {
                rows.extend(self.detection(*id).await?);
            }
            let mut tx = self.pool().begin().await?;
            for d in rows {
                let key = repeat_key(d.agent_id, &d.path, &d.signature);
                let q = if note.is_some() {
                    sqlx::query(self.sql(
                        "UPDATE detections SET triage = ?, triage_by = ?, triage_at = ?, repeat_key = ?, triage_note = ? WHERE id = ?",
                    ))
                } else {
                    sqlx::query(self.sql(
                        "UPDATE detections SET triage = ?, triage_by = ?, triage_at = ?, repeat_key = ? WHERE id = ?",
                    ))
                };
                let mut q = q.bind(state).bind(by).bind(at).bind(&key);
                if note.is_some() {
                    q = q.bind(text);
                }
                if q.bind(d.id).execute(&mut *tx).await?.rows_affected() == 0 {
                    continue;
                }
                if state.is_some() {
                    // Contents known to differ are another file; where the path is only a
                    // name, an equal hash is the one proof there is.
                    macro_rules! older {
                        ($and:literal) => {
                            concat!(
                                "UPDATE detections SET triage = ?, triage_by = ?, triage_at = ?, \
                                 triage_note = COALESCE(?, triage_note) \
                                 WHERE repeat_key = ? AND id < ? AND triage IS NULL",
                                $and
                            )
                        };
                    }
                    let sha = d.sha256.as_deref();
                    let (sql, hashes) = match (by_name_only(&d.kind), sha) {
                        (true, None) => ("", 0),
                        (true, Some(_)) => (older!(" AND sha256 = ?"), 1),
                        (false, None) => (older!(""), 0),
                        (false, Some(_)) => (older!(" AND COALESCE(sha256, ?) = ?"), 2),
                    };
                    if !sql.is_empty() {
                        let mut q = sqlx::query(self.sql(sql))
                            .bind(state)
                            .bind(by)
                            .bind(at)
                            .bind(text)
                            .bind(&key)
                            .bind(d.id);
                        for _ in 0..hashes {
                            q = q.bind(sha);
                        }
                        out.repeats += q.execute(&mut *tx).await?.rows_affected();
                    }
                }
                out.changed.push((d.id, d.signature));
            }
            tx.commit().await?;
        }
        Ok(out)
    }

    /// The file at `path` is in quarantine now: close what was reported about it.
    /// False positives keep their mark.
    pub async fn resolve_quarantined(
        &self,
        agent: Option<i64>,
        path: &str,
        by: &str,
    ) -> Result<u64, DbError> {
        // Ids first: MySQL would lock every row an unindexed UPDATE looks at.
        let ids: Vec<i64> = sqlx::query_scalar(self.sql(
            "SELECT id FROM detections WHERE path = ? AND ((? IS NULL AND agent_id IS NULL) OR agent_id = ?) \
             AND kind <> ? AND kind <> ? AND (triage IS NULL OR triage = 'acknowledged')",
        ))
        .bind(path)
        .bind(agent)
        .bind(agent)
        .bind(crate::scan::KIND_UPLOAD)
        .bind(crate::appscan::KIND)
        .fetch_all(self.pool())
        .await?;
        let mut n = 0;
        for ids in ids.chunks(BATCH) {
            let mut tx = self.pool().begin().await?;
            for id in ids {
                n += sqlx::query(self.sql(
                    "UPDATE detections SET triage = 'resolved', triage_by = ?, triage_at = ?, \
                     triage_note = COALESCE(triage_note, 'Moved to quarantine') WHERE id = ?",
                ))
                .bind(by)
                .bind(now_ms())
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            }
            tx.commit().await?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last(triage: Option<&str>, sha: Option<&str>) -> Carried {
        Carried {
            triage: triage.map(str::to_owned),
            by: Some("op".into()),
            at: Some(5),
            note: Some("known".into()),
            sha256: sha.map(str::to_owned),
        }
    }

    #[test]
    fn repeats_carry_only_what_is_safe() {
        for (state, old, kind, new, want) in [
            (Some(ACKNOWLEDGED), None, "PATH", None, Some(ACKNOWLEDGED)),
            (
                Some(ACKNOWLEDGED),
                Some("a"),
                "PATH",
                Some("a"),
                Some(ACKNOWLEDGED),
            ),
            (Some(ACKNOWLEDGED), Some("a"), "PATH", Some("b"), None),
            // A path is not proof of the same contents, so the mark weakens.
            (Some(FALSE_POSITIVE), None, "PATH", None, Some(ACKNOWLEDGED)),
            (
                Some(FALSE_POSITIVE),
                Some("a"),
                "PATH",
                Some("a"),
                Some(FALSE_POSITIVE),
            ),
            (Some(FALSE_POSITIVE), Some("a"), "PATH", Some("b"), None),
            // Resolved and back again needs a look.
            (Some(RESOLVED), Some("a"), "PATH", Some("a"), None),
            (None, None, "PATH", None, None),
            // Two uploads called report.doc are not the same file.
            (Some(ACKNOWLEDGED), None, "UPLOAD", Some("a"), None),
            (
                Some(ACKNOWLEDGED),
                Some("a"),
                "UPLOAD",
                Some("a"),
                Some(ACKNOWLEDGED),
            ),
            (Some(ACKNOWLEDGED), None, "APP", None, None),
        ] {
            let c = carry(&last(state, old), kind, new);
            assert_eq!(
                c.triage.as_deref(),
                want,
                "{state:?} {old:?} {kind} {new:?}"
            );
            assert_eq!(c.note.is_some(), want.is_some());
        }
    }

    #[test]
    fn keys_differ_by_host_path_and_signature() {
        let k = repeat_key(None, "/a", "b");
        assert_eq!(k, repeat_key(None, "/a", "b"));
        for other in [
            repeat_key(Some(1), "/a", "b"),
            repeat_key(None, "/ab", ""),
            repeat_key(None, "/a", "c"),
        ] {
            assert_ne!(k, other);
        }
        assert_eq!(k.len(), 64);
    }
}
