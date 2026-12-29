//! Database access for SQLite, PostgreSQL, MySQL and MariaDB.
//!
//! One `AnyPool` and portable SQL: queries use `?` placeholders (rewritten to
//! `$n` for PostgreSQL), ids are UUIDv7 text, times are unix milliseconds and
//! booleans are 0/1 integers, so every column decodes the same on every backend.

pub mod agents;
pub mod alerts;
pub mod apps;
pub mod audit;
pub mod baitkits;
pub mod canaries;
pub mod cases;
pub mod crowdsec_hosts;
pub mod decoyd;
pub mod digest;
pub mod endpoints;
pub mod enrollments;
pub mod falco;
pub mod firewall;
pub mod health;
pub mod honeytokens;
pub mod identities;
pub mod integrity;
pub mod jobs;
pub mod mfa;
pub mod passkeys;
pub mod quarantine;
pub mod response;
pub mod schedules;
pub mod sessions;
pub mod settings;
pub mod sigsets;
pub mod stats;
pub mod tokens;
pub mod triage;
pub mod updates;
pub mod users;
pub mod visits;
pub mod watch;

use std::borrow::Cow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::any::{AnyPoolOptions, install_default_drivers};
use sqlx::migrate::Migrator;
use sqlx::{AnyPool, AssertSqlSafe, Executor};

static MIGRATE_SQLITE: Migrator = sqlx::migrate!("./migrations/sqlite");
static MIGRATE_POSTGRES: Migrator = sqlx::migrate!("./migrations/postgres");
static MIGRATE_MYSQL: Migrator = sqlx::migrate!("./migrations/mysql");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sqlite,
    Postgres,
    /// MySQL and MariaDB share a driver and migrations.
    MySql,
}

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("unsupported database URL; use sqlite:, postgres:, mysql: or mariadb:")]
    UnsupportedUrl,
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("row vanished after insert")]
    Missing,
    #[error("encode: {0}")]
    Encode(String),
}

#[derive(Debug, Clone)]
pub struct Db {
    pool: AnyPool,
    kind: Kind,
    /// Where chained audit rows go once stored (the forwarders), when set.
    audit_sink: audit::SinkSlot,
    /// For an in-memory database: one connection outside the pool, so the data
    /// outlives any pool connection that is closed and replaced.
    _keeper: Option<std::sync::Arc<tokio::sync::Mutex<sqlx::AnyConnection>>>,
}

impl Db {
    /// Connect and run pending migrations.
    pub async fn open(url: &str, max_connections: u32) -> Result<Self, DbError> {
        let db = Self::connect(url, max_connections).await?;
        db.migrate().await?;
        Ok(db)
    }

    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, DbError> {
        install_default_drivers();
        let (kind, url) = normalise_url(url)?;
        // Each connection to `sqlite::memory:` would get its own empty database; a named
        // memdb file is one database shared by every connection in this process.
        let memory = kind == Kind::Sqlite && is_memory(&url);
        let url = if memory {
            format!("sqlite:/palisade-{}?vfs=memdb", new_id())
        } else {
            url
        };
        let mut opts = AnyPoolOptions::new()
            .max_connections(if kind == Kind::Sqlite {
                1.max(max_connections.min(4))
            } else {
                max_connections
            })
            .acquire_timeout(Duration::from_secs(10));
        if kind == Kind::Sqlite {
            // A read-only file cannot switch journal mode (backup copies are not in WAL mode).
            let read_only = url.contains("mode=ro");
            opts = opts.after_connect(move |conn, _| {
                Box::pin(async move {
                    conn.execute("PRAGMA foreign_keys = ON").await?;
                    conn.execute("PRAGMA busy_timeout = 5000").await?;
                    if !read_only {
                        conn.execute("PRAGMA journal_mode = WAL").await?;
                    }
                    Ok(())
                })
            });
        }
        let pool = opts.connect(&url).await?;
        let keeper = if memory {
            let c = pool.acquire().await?.detach();
            Some(std::sync::Arc::new(tokio::sync::Mutex::new(c)))
        } else {
            None
        };
        Ok(Self {
            pool,
            kind,
            audit_sink: audit::SinkSlot::default(),
            _keeper: keeper,
        })
    }

    fn migrator(&self) -> &'static Migrator {
        match self.kind {
            Kind::Sqlite => &MIGRATE_SQLITE,
            Kind::Postgres => &MIGRATE_POSTGRES,
            Kind::MySql => &MIGRATE_MYSQL,
        }
    }

    pub async fn migrate(&self) -> Result<(), DbError> {
        let m = self.migrator();
        // A second instance starting at the same moment can race on the
        // bookkeeping table (seen on MariaDB); the retry then sees it applied.
        if let Err(first) = m.run(&self.pool).await {
            tracing::warn!(error = %first, "migration failed, retrying once");
            tokio::time::sleep(Duration::from_secs(2)).await;
            m.run(&self.pool).await?;
        }
        Ok(())
    }

    /// The newest migration this build knows for this backend.
    pub fn latest_migration(&self) -> i64 {
        self.migrator().iter().map(|x| x.version).max().unwrap_or(0)
    }

    /// Migrations [`Db::migrate`] would run on a database that already holds data.
    /// None pending, or a new database: empty. Any doubt is an error, never "new".
    pub async fn pending_on_existing(&self) -> Result<Vec<i64>, DbError> {
        if !self.has_column("_sqlx_migrations", "version").await? {
            return Ok(Vec::new());
        }
        let applied: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success = TRUE")
                .fetch_all(&self.pool)
                .await?;
        if applied.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .migrator()
            .iter()
            .map(|m| m.version)
            .filter(|v| !applied.contains(v))
            .collect())
    }

    /// Whether this database has `table.column` (an older schema may not).
    pub async fn has_column(
        &self,
        table: &'static str,
        column: &'static str,
    ) -> Result<bool, DbError> {
        let q = match self.kind {
            Kind::Sqlite => "SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?",
            Kind::Postgres => {
                "SELECT COUNT(*) FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?"
            }
            Kind::MySql => {
                "SELECT COUNT(*) FROM information_schema.columns \
                 WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?"
            }
        };
        let n: i64 = sqlx::query_scalar(self.sql(q))
            .bind(table)
            .bind(column)
            .fetch_one(&self.pool)
            .await?;
        Ok(n > 0)
    }

    /// The newest migration applied to this database (0 when none are).
    pub async fn applied_migration(&self) -> Result<i64, DbError> {
        let v: Option<i64> =
            sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations WHERE success = TRUE")
                .fetch_one(&self.pool)
                .await?;
        Ok(v.unwrap_or(0))
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Adapt a `?`-placeholder query to this backend. Only string literals
    /// are accepted, so user input can never become SQL.
    pub fn sql(&self, query: &'static str) -> AssertSqlSafe<Cow<'static, str>> {
        if self.kind != Kind::Postgres || !query.contains('?') {
            return AssertSqlSafe(Cow::Borrowed(query));
        }
        AssertSqlSafe(Cow::Owned(dollar_placeholders(query)))
    }

    /// [`Db::sql`] for a query with one `(..)`, which becomes `n` placeholders.
    pub(crate) fn sql_in(&self, query: &'static str, n: usize) -> AssertSqlSafe<Cow<'static, str>> {
        let q = query.replacen("(..)", &format!("({})", vec!["?"; n].join(", ")), 1);
        AssertSqlSafe(Cow::Owned(if self.kind == Kind::Postgres {
            dollar_placeholders(&q)
        } else {
            q
        }))
    }

    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// `?` → `$1`, `$2`, … outside single-quoted literals.
fn dollar_placeholders(query: &str) -> String {
    let mut out = String::with_capacity(query.len() + 8);
    let mut n = 0;
    let mut in_str = false;
    for c in query.chars() {
        match c {
            '\'' => {
                in_str = !in_str;
                out.push(c);
            }
            '?' if !in_str => {
                n += 1;
                out.push('$');
                out.push_str(&n.to_string());
            }
            _ => out.push(c),
        }
    }
    out
}

/// `sqlite::memory:` or a `mode=memory` URL.
fn is_memory(url: &str) -> bool {
    url.contains(":memory:") || url.contains("mode=memory")
}

fn normalise_url(url: &str) -> Result<(Kind, String), DbError> {
    let scheme = url
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match scheme.as_str() {
        "sqlite" => {
            let mut u = url.to_owned();
            if !u.contains("mode=") && !u.contains(":memory:") {
                u.push(if u.contains('?') { '&' } else { '?' });
                u.push_str("mode=rwc");
            }
            Ok((Kind::Sqlite, u))
        }
        "postgres" | "postgresql" => Ok((Kind::Postgres, url.to_owned())),
        "mysql" => Ok((Kind::MySql, url.to_owned())),
        "mariadb" => Ok((Kind::MySql, format!("mysql{}", &url["mariadb".len()..]))),
        _ => Err(DbError::UnsupportedUrl),
    }
}

/// Scheme and host only, safe to log (never the password).
pub fn redact_url(url: &str) -> String {
    let scheme = url.split(':').next().unwrap_or("?");
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .map(|rest| rest.rsplit_once('@').map_or(rest, |(_, h)| h))
        .map(|rest| rest.split(['/', '?']).next().unwrap_or_default())
        .unwrap_or_default();
    if scheme.eq_ignore_ascii_case("sqlite") {
        "sqlite".to_owned()
    } else {
        format!("{scheme}://{host}")
    }
}

pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_placeholders_for_postgres_only() {
        assert_eq!(
            dollar_placeholders("SELECT a FROM t WHERE x = ? AND y = '?' AND z = ?"),
            "SELECT a FROM t WHERE x = $1 AND y = '?' AND z = $2"
        );
    }

    #[tokio::test]
    async fn memory_databases_survive_a_closed_connection() {
        use sqlx::Row;
        let db = Db::open("sqlite::memory:", 1).await.expect("db");
        // A connection closed mid-use (a cancelled request) is replaced by a new one.
        let c = db.pool().acquire().await.expect("conn").detach();
        sqlx::Connection::close(c).await.expect("close");
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM users")
            .fetch_one(db.pool())
            .await
            .expect("table still there")
            .try_get("n")
            .expect("n");
        assert_eq!(n, 0);
        // Two databases never share data.
        let other = Db::connect("sqlite::memory:", 1).await.expect("db");
        assert!(
            sqlx::query("SELECT 1 FROM users")
                .fetch_optional(other.pool())
                .await
                .is_err()
        );
    }

    #[test]
    fn redacts_credentials() {
        assert_eq!(
            redact_url("postgres://u:secret@db:5432/app?sslmode=require"),
            "postgres://db:5432"
        );
        assert_eq!(redact_url("mysql://root:pw@mysql/app"), "mysql://mysql");
        assert_eq!(redact_url("sqlite:///app/data/x.db"), "sqlite");
        assert!(!redact_url("mariadb://a:p%40ss@h/db").contains("p%40ss"));
    }

    #[test]
    fn normalises_urls() {
        assert_eq!(
            normalise_url("mariadb://h/db").ok().map(|x| x.1),
            Some("mysql://h/db".to_owned())
        );
        assert_eq!(
            normalise_url("sqlite://data/x.db").ok().map(|x| x.1),
            Some("sqlite://data/x.db?mode=rwc".to_owned())
        );
        assert!(normalise_url("h2:file:x").is_err());
    }
}
