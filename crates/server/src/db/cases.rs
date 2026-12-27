//! Stored cases: the alarms on one host that belong together, under ids that never change.
//! What joins which case is decided in [`crate::cases`]; this file only reads and writes.

use sqlx::any::AnyRow;
use sqlx::{AnyConnection, Row};

use super::{Db, DbError, new_id, now_ms};
use crate::cases::Fact;

/// A host under the id this server gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostId {
    pub id: String,
    /// 0 is this server; `None` is a deleted agent.
    pub agent_id: Option<i64>,
    /// The name when the row was made, or when the agent was deleted.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub id: String,
    pub host_id: String,
    /// The case before this one on the same host.
    pub previous_id: Option<String>,
    /// 1 to 5, as for phone alerts.
    pub severity: i64,
    /// A trap was touched, or different sensors agree.
    pub strong: bool,
    /// The kinds of sensor in it, sorted.
    pub sensors: Vec<String>,
    pub opened_at: i64,
    /// When this server heard of its first and its latest event.
    pub first_at: i64,
    pub last_at: i64,
    /// The latest event that would have opened a case; a quiet day counts from here.
    pub active_at: i64,
    /// More came in than a case keeps.
    pub incomplete: bool,
    /// Goes up with every change to any case, so a reader can ask for what is new since.
    pub changed: i64,
    pub closed_at: Option<i64>,
    pub closed_by: Option<String>,
    pub outcome: Option<String>,
    pub evidence_enough: Option<bool>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CaseEvent {
    pub id: String,
    pub case_id: Option<String>,
    pub sensor: String,
    pub severity: i64,
    /// When the host says it happened. A hacked host can say anything.
    pub happened_at: i64,
    /// When this server first and last heard of it, and how often.
    pub received_at: i64,
    pub last_received_at: i64,
    pub times: i64,
    /// `None` if a newer version wrote something this one can't read.
    pub fact: Option<Fact>,
}

/// An event on its way into the database.
pub struct NewEvent<'a> {
    pub host_id: &'a str,
    pub sensor: &'a str,
    pub severity: i64,
    pub fingerprint: &'a str,
    pub happened_at: i64,
    pub received_at: i64,
    pub fact: &'a Fact,
}

/// What a person decides when closing a case.
pub struct Closing<'a> {
    pub outcome: &'a str,
    pub evidence_enough: Option<bool>,
    pub note: &'a str,
    pub by: &'a str,
}

#[derive(Debug, Clone, Default)]
pub struct CaseFilter {
    pub open: Option<bool>,
    pub host_id: Option<String>,
}

fn case_row(r: &AnyRow) -> Result<Case, DbError> {
    let sensors: String = r.try_get("sensors")?;
    Ok(Case {
        id: r.try_get("id")?,
        host_id: r.try_get("host_id")?,
        previous_id: r.try_get("previous_id")?,
        severity: r.try_get("severity")?,
        strong: r.try_get::<i64, _>("strong")? != 0,
        sensors: sensors
            .split('+')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        opened_at: r.try_get("opened_at")?,
        first_at: r.try_get("first_at")?,
        last_at: r.try_get("last_at")?,
        active_at: r.try_get("active_at")?,
        incomplete: r.try_get::<i64, _>("incomplete")? != 0,
        changed: r.try_get("changed")?,
        closed_at: r.try_get("closed_at")?,
        closed_by: r.try_get("closed_by")?,
        outcome: r.try_get("outcome")?,
        evidence_enough: r
            .try_get::<Option<i64>, _>("evidence_enough")?
            .map(|v| v != 0),
        note: r.try_get("note")?,
    })
}

fn event_row(r: &AnyRow) -> Result<CaseEvent, DbError> {
    let fact: String = r.try_get("fact_json")?;
    Ok(CaseEvent {
        id: r.try_get("id")?,
        case_id: r.try_get("case_id")?,
        sensor: r.try_get("sensor")?,
        severity: r.try_get("severity")?,
        happened_at: r.try_get("happened_at")?,
        received_at: r.try_get("received_at")?,
        last_received_at: r.try_get("last_received_at")?,
        times: r.try_get("times")?,
        fact: serde_json::from_str(&fact).ok(),
    })
}

macro_rules! cases {
    ($tail:literal) => {
        concat!(
            "SELECT id, host_id, previous_id, severity, strong, sensors, opened_at, first_at, last_at, active_at, ",
            "incomplete, changed, closed_at, closed_by, outcome, evidence_enough, note FROM cases ",
            $tail
        )
    };
}

macro_rules! events {
    ($tail:literal) => {
        concat!(
            "SELECT id, case_id, sensor, severity, happened_at, received_at, last_received_at, times, fact_json ",
            "FROM case_events ",
            $tail
        )
    };
}

fn host_row(r: &AnyRow) -> Result<HostId, DbError> {
    Ok(HostId {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        name: r.try_get("name")?,
    })
}

impl Db {
    /// The id of a host (`None` is this server), made on first use.
    pub async fn host_id(&self, agent: Option<i64>, name: &str) -> Result<String, DbError> {
        let key = agent.unwrap_or(0);
        let read = || async {
            sqlx::query_scalar::<_, String>(self.sql("SELECT id FROM host_ids WHERE agent_id = ?"))
                .bind(key)
                .fetch_optional(self.pool())
                .await
        };
        if let Some(id) = read().await? {
            return Ok(id);
        }
        // Random throughout, unlike other ids here: it says nothing about when the host was added.
        let id = uuid::Uuid::new_v4().to_string();
        let r = sqlx::query(
            self.sql("INSERT INTO host_ids (id, agent_id, name, created_at) VALUES (?, ?, ?, ?)"),
        )
        .bind(&id)
        .bind(key)
        .bind(name.chars().take(255).collect::<String>())
        .bind(now_ms())
        .execute(self.pool())
        .await;
        match r {
            Ok(_) => Ok(id),
            // Someone else just made it.
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                read().await?.ok_or(DbError::Missing)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Every host that has an id, deleted agents included.
    pub async fn host_ids(&self) -> Result<Vec<HostId>, DbError> {
        let rows = sqlx::query(self.sql("SELECT id, agent_id, name FROM host_ids ORDER BY name"))
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(host_row).collect()
    }

    pub async fn case(&self, id: &str) -> Result<Option<Case>, DbError> {
        let r = sqlx::query(self.sql(cases!("WHERE id = ?")))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        r.as_ref().map(case_row).transpose()
    }

    /// Cases, the latest activity first.
    pub async fn list_cases(
        &self,
        f: &CaseFilter,
        offset: i64,
        limit: i64,
    ) -> Result<Vec<Case>, DbError> {
        let open = f.open.map(i64::from);
        let rows = sqlx::query(self.sql(cases!(
            "WHERE (? IS NULL OR (CASE WHEN closed_at IS NULL THEN 1 ELSE 0 END) = ?) \
             AND (? IS NULL OR host_id = ?) ORDER BY last_at DESC, id DESC LIMIT ? OFFSET ?"
        )))
        .bind(open)
        .bind(open)
        .bind(f.host_id.as_deref())
        .bind(f.host_id.as_deref())
        .bind(limit)
        .bind(offset)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(case_row).collect()
    }

    /// Cases that are new or changed since `after`, in that order, on the given hosts or all.
    pub async fn changed_cases(
        &self,
        after: i64,
        hosts: Option<&[String]>,
        limit: i64,
    ) -> Result<Vec<Case>, DbError> {
        let sql = match hosts {
            Some([]) => return Ok(Vec::new()),
            Some(h) => self.sql_in(
                cases!("WHERE changed > ? AND host_id IN (..) ORDER BY changed, id LIMIT ?"),
                h.len(),
            ),
            None => self.sql(cases!("WHERE changed > ? ORDER BY changed, id LIMIT ?")),
        };
        let mut q = sqlx::query(sql).bind(after);
        for h in hosts.unwrap_or_default() {
            q = q.bind(h.as_str());
        }
        let rows = q.bind(limit).fetch_all(self.pool()).await?;
        rows.iter().map(case_row).collect()
    }

    /// One page of a case's events in the order they arrived, and how many there are.
    pub async fn case_events_page(
        &self,
        case_id: &str,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<CaseEvent>, i64), DbError> {
        let total =
            sqlx::query_scalar(self.sql("SELECT COUNT(*) FROM case_events WHERE case_id = ?"))
                .bind(case_id)
                .fetch_one(self.pool())
                .await?;
        let rows = sqlx::query(self.sql(events!(
            "WHERE case_id = ? ORDER BY received_at, id LIMIT ? OFFSET ?"
        )))
        .bind(case_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.pool())
        .await?;
        let events = rows.iter().map(event_row).collect::<Result<_, _>>()?;
        Ok((events, total))
    }

    /// The host behind an id.
    pub async fn host_by_id(&self, id: &str) -> Result<Option<HostId>, DbError> {
        let r = sqlx::query(self.sql("SELECT id, agent_id, name FROM host_ids WHERE id = ?"))
            .bind(id)
            .fetch_optional(self.pool())
            .await?;
        r.as_ref().map(host_row).transpose()
    }

    /// (open, closed) cases, on one host or all.
    pub async fn count_cases(&self, host_id: Option<&str>) -> Result<(i64, i64), DbError> {
        let r = sqlx::query(self.sql(
            "SELECT COUNT(CASE WHEN closed_at IS NULL THEN 1 END) AS o, COUNT(closed_at) AS c \
             FROM cases WHERE ? IS NULL OR host_id = ?",
        ))
        .bind(host_id)
        .bind(host_id)
        .fetch_one(self.pool())
        .await?;
        Ok((r.try_get("o")?, r.try_get("c")?))
    }

    /// A case's events in the order they arrived.
    pub async fn case_events(&self, case_id: &str) -> Result<Vec<CaseEvent>, DbError> {
        let rows = sqlx::query(self.sql(events!("WHERE case_id = ? ORDER BY received_at, id")))
            .bind(case_id)
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(event_row).collect()
    }

    /// The newest case on a host, open or closed.
    pub(crate) async fn last_case(&self, host_id: &str) -> Result<Option<Case>, DbError> {
        let r = sqlx::query(self.sql(cases!(
            "WHERE host_id = ? ORDER BY opened_at DESC, id DESC LIMIT 1"
        )))
        .bind(host_id)
        .fetch_optional(self.pool())
        .await?;
        r.as_ref().map(case_row).transpose()
    }

    pub(crate) async fn cases_opened_since(
        &self,
        host_id: &str,
        since: i64,
    ) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(
            self.sql("SELECT COUNT(*) FROM cases WHERE host_id = ? AND opened_at > ?"),
        )
        .bind(host_id)
        .bind(since)
        .fetch_one(self.pool())
        .await?)
    }

    /// The event with this fingerprint in any open case on the host.
    pub(crate) async fn event_in_open_case(
        &self,
        host_id: &str,
        fingerprint: &str,
    ) -> Result<Option<String>, DbError> {
        Ok(sqlx::query_scalar(self.sql(
            "SELECT e.id FROM case_events e JOIN cases c ON c.id = e.case_id \
             WHERE e.host_id = ? AND e.fingerprint = ? AND c.closed_at IS NULL \
             ORDER BY c.opened_at DESC LIMIT 1",
        ))
        .bind(host_id)
        .bind(fingerprint)
        .fetch_optional(self.pool())
        .await?)
    }

    /// The event with this fingerprint in one case, or among those without a case.
    pub(crate) async fn event_like(
        &self,
        host_id: &str,
        case_id: Option<&str>,
        fingerprint: &str,
    ) -> Result<Option<String>, DbError> {
        Ok(sqlx::query_scalar(self.sql(
            "SELECT id FROM case_events WHERE host_id = ? AND fingerprint = ? \
             AND (case_id = ? OR (? IS NULL AND case_id IS NULL)) LIMIT 1",
        ))
        .bind(host_id)
        .bind(fingerprint)
        .bind(case_id)
        .bind(case_id)
        .fetch_optional(self.pool())
        .await?)
    }

    /// Events of one sensor and at least this severity kept in a case, or without one.
    pub(crate) async fn count_case_events(
        &self,
        host_id: &str,
        case_id: Option<&str>,
        sensor: &str,
        severity: i64,
    ) -> Result<i64, DbError> {
        Ok(sqlx::query_scalar(self.sql(
            "SELECT COUNT(*) FROM case_events WHERE host_id = ? AND sensor = ? AND severity >= ? \
             AND (case_id = ? OR (? IS NULL AND case_id IS NULL))",
        ))
        .bind(host_id)
        .bind(sensor)
        .bind(severity)
        .bind(case_id)
        .bind(case_id)
        .fetch_one(self.pool())
        .await?)
    }

    /// The host's events that belong to no case yet.
    pub(crate) async fn loose_events(&self, host_id: &str) -> Result<Vec<CaseEvent>, DbError> {
        let rows = sqlx::query(self.sql(events!(
            "WHERE host_id = ? AND case_id IS NULL ORDER BY received_at, id"
        )))
        .bind(host_id)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(event_row).collect()
    }

    /// Forget a host's events that no case took in time.
    pub(crate) async fn drop_loose_events(
        &self,
        host_id: &str,
        before: i64,
    ) -> Result<(), DbError> {
        sqlx::query(self.sql(
            "DELETE FROM case_events WHERE host_id = ? AND case_id IS NULL AND last_received_at < ?",
        ))
        .bind(host_id)
        .bind(before)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub(crate) async fn repeat_event(&self, id: &str, now: i64) -> Result<(), DbError> {
        let mut c = self.pool().acquire().await?;
        self.repeat_on(&mut c, id, now).await
    }

    async fn repeat_on(&self, c: &mut AnyConnection, id: &str, now: i64) -> Result<(), DbError> {
        sqlx::query(
            self.sql("UPDATE case_events SET times = times + 1, last_received_at = ? WHERE id = ?"),
        )
        .bind(now)
        .bind(id)
        .execute(c)
        .await?;
        Ok(())
    }

    pub(crate) async fn add_loose_event(&self, e: &NewEvent<'_>) -> Result<(), DbError> {
        let mut c = self.pool().acquire().await?;
        self.insert_event(&mut c, e, None).await
    }

    async fn insert_event(
        &self,
        c: &mut AnyConnection,
        e: &NewEvent<'_>,
        case_id: Option<&str>,
    ) -> Result<(), DbError> {
        let fact = serde_json::to_string(e.fact).map_err(|e| DbError::Encode(e.to_string()))?;
        sqlx::query(self.sql(
            "INSERT INTO case_events (id, host_id, case_id, sensor, severity, fingerprint, happened_at, \
             received_at, last_received_at, times, fact_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
        ))
        .bind(new_id())
        .bind(e.host_id)
        .bind(case_id)
        .bind(e.sensor)
        .bind(e.severity)
        .bind(e.fingerprint)
        .bind(e.happened_at)
        .bind(e.received_at)
        .bind(e.received_at)
        .bind(fact)
        .execute(c)
        .await?;
        Ok(())
    }

    /// Higher than on any case so far.
    async fn next_change(&self) -> Result<i64, DbError> {
        let max: Option<i64> = sqlx::query_scalar("SELECT MAX(changed) FROM cases")
            .fetch_one(self.pool())
            .await?;
        Ok(now_ms().max(max.unwrap_or(0) + 1))
    }

    /// Store a new case with its first event (`new`) and the loose ones it takes in.
    pub(crate) async fn open_case(
        &self,
        case: &Case,
        new: &NewEvent<'_>,
        same_loose: Option<&str>,
    ) -> Result<(), DbError> {
        let changed = self.next_change().await?;
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql(
            "INSERT INTO cases (id, host_id, previous_id, severity, strong, sensors, opened_at, first_at, last_at, \
             active_at, incomplete, changed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(&case.id)
        .bind(&case.host_id)
        .bind(case.previous_id.as_deref())
        .bind(case.severity)
        .bind(i64::from(case.strong))
        .bind(case.sensors.join("+"))
        .bind(case.opened_at)
        .bind(case.first_at)
        .bind(case.last_at)
        .bind(case.active_at)
        .bind(i64::from(case.incomplete))
        .bind(changed)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            self.sql("UPDATE case_events SET case_id = ? WHERE host_id = ? AND case_id IS NULL"),
        )
        .bind(&case.id)
        .bind(&case.host_id)
        .execute(&mut *tx)
        .await?;
        match same_loose {
            Some(id) => self.repeat_on(&mut tx, id, new.received_at).await?,
            None => self.insert_event(&mut tx, new, Some(&case.id)).await?,
        }
        tx.commit().await?;
        Ok(())
    }

    /// Store what an event changed about an open case, and the event itself: as a repeat of
    /// one already there, as a new row, or (when the case is full) not at all.
    pub(crate) async fn extend_case(
        &self,
        case: &Case,
        new: Option<&NewEvent<'_>>,
        repeat: Option<&str>,
        news: bool,
    ) -> Result<(), DbError> {
        // One more of the same is no reason to read the case again.
        let changed = if news {
            self.next_change().await?
        } else {
            case.changed
        };
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql(
            "UPDATE cases SET severity = ?, strong = ?, sensors = ?, last_at = ?, active_at = ?, incomplete = ?, \
             changed = ? WHERE id = ?",
        ))
        .bind(case.severity)
        .bind(i64::from(case.strong))
        .bind(case.sensors.join("+"))
        .bind(case.last_at)
        .bind(case.active_at)
        .bind(i64::from(case.incomplete))
        .bind(changed)
        .bind(&case.id)
        .execute(&mut *tx)
        .await?;
        if let Some(id) = repeat {
            self.repeat_on(&mut tx, id, case.last_at).await?;
        } else if let Some(e) = new {
            self.insert_event(&mut tx, e, Some(&case.id)).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Close a case, or correct what was said about a closed one. False when it is gone.
    pub(crate) async fn close_case(&self, id: &str, c: &Closing<'_>) -> Result<bool, DbError> {
        let changed = self.next_change().await?;
        let note = Some(c.note).filter(|n| !n.is_empty());
        let r = sqlx::query(self.sql(
            "UPDATE cases SET closed_at = COALESCE(closed_at, ?), closed_by = ?, outcome = ?, evidence_enough = ?, \
             note = ?, changed = ? WHERE id = ?",
        ))
        .bind(now_ms())
        .bind(c.by)
        .bind(c.outcome)
        .bind(c.evidence_enough.map(i64::from))
        .bind(note)
        .bind(changed)
        .bind(id)
        .execute(self.pool())
        .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Delete cases with nothing new since `before`, open ones too: what they point to is
    /// gone by then as well. Loose events go after a day.
    pub async fn prune_cases(&self, before: i64) -> Result<u64, DbError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query(self.sql(
            "DELETE FROM case_events WHERE case_id IN (SELECT id FROM cases WHERE last_at < ?)",
        ))
        .bind(before)
        .execute(&mut *tx)
        .await?;
        let n = sqlx::query(self.sql("DELETE FROM cases WHERE last_at < ?"))
            .bind(before)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        sqlx::query(
            self.sql("DELETE FROM case_events WHERE case_id IS NULL AND last_received_at < ?"),
        )
        .bind(now_ms() - 86_400_000)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(n)
    }
}
