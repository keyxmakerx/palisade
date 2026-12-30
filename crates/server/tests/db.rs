//! Runs against SQLite always, plus every URL in `TEST_DATABASE_URLS`
//! (comma-separated; CI sets PostgreSQL, MySQL and MariaDB).

use palisade::db::{Db, Kind, new_id, now_ms};

/// Tests share the external databases; open them one at a time.
static OPEN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A fresh SQLite file, then every URL in `TEST_DATABASE_URLS`.
fn database_urls() -> Vec<String> {
    let dir = std::env::temp_dir().join(format!("palisade-test-{}", new_id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let mut urls = vec![format!("sqlite://{}", dir.join("t.db").display())];
    if let Ok(extra) = std::env::var("TEST_DATABASE_URLS") {
        urls.extend(
            extra
                .split(',')
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(String::from),
        );
    }
    urls
}

async fn databases() -> Vec<Db> {
    let _guard = OPEN.lock().await;
    let mut out = Vec::new();
    for url in database_urls() {
        let db = Db::open(&url, 4)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", palisade::db::redact_url(&url)));
        out.push(db);
    }
    out
}

#[tokio::test]
async fn migrations_are_idempotent_and_settings_upsert() {
    for db in databases().await {
        let kind = db.kind();
        db.migrate().await.expect("second migrate is a no-op");
        assert!(db.pending_on_existing().await.expect("pending").is_empty());
        for (table, column, there) in [
            ("users", "username", true),
            ("users", "nope", false),
            ("nope", "username", false),
        ] {
            assert_eq!(
                db.has_column(table, column).await.expect("column"),
                there,
                "{kind:?} {table}.{column}"
            );
        }
        let key = format!("test.{}", new_id());
        assert_eq!(db.setting(&key).await.expect("get"), None, "{kind:?}");
        db.set_setting(&key, "a", Some("tester"))
            .await
            .expect("insert");
        db.set_setting(&key, "b", None).await.expect("update");
        assert_eq!(
            db.setting(&key).await.expect("get").as_deref(),
            Some("b"),
            "{kind:?}"
        );
        // Non-ASCII survives the round trip on every backend.
        db.set_setting(&key, "Überprüfung ✓ 日本", None)
            .await
            .expect("utf8");
        assert_eq!(
            db.setting(&key).await.expect("get").as_deref(),
            Some("Überprüfung ✓ 日本"),
            "{kind:?}"
        );
        assert!(db.delete_setting(&key).await.expect("delete"));
        db.close().await;
    }
}

#[tokio::test]
async fn portable_types_decode_everywhere() {
    for db in databases().await {
        let kind = db.kind();
        let now = now_ms();
        let id = now;
        sqlx::query(db.sql(
            "INSERT INTO endpoints (id, name, address, enabled, is_default, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        ))
        .bind(id)
        .bind(format!("ep-{id}"))
        .bind("tcp://clamav:3310")
        .bind(1_i64)
        .bind(0_i64)
        .bind(now)
        .execute(db.pool())
        .await
        .expect("insert");
        let (enabled, created): (i64, i64) =
            sqlx::query_as(db.sql("SELECT enabled, created_at FROM endpoints WHERE id = ?"))
                .bind(id)
                .fetch_one(db.pool())
                .await
                .unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        assert_eq!((enabled, created), (1, now), "{kind:?}");
        // Foreign keys are enforced (SQLite needs the pragma).
        let bad = sqlx::query(db.sql(
            "INSERT INTO watched_directories (id, path, endpoint_id, enabled, created_at) VALUES (?, ?, ?, 1, ?)",
        ))
        .bind(new_id())
        .bind("/data")
        .bind("missing")
        .bind(now)
        .execute(db.pool())
        .await;
        assert!(bad.is_err(), "{kind:?}: foreign key not enforced");
        db.close().await;
    }
}

#[tokio::test]
async fn users_and_sessions() {
    use palisade::auth::Role;
    for db in databases().await {
        let kind = db.kind();
        let name = format!("u-{}", &new_id()[..8]);
        let u = db
            .create_user(&name, "$argon2id$x", Role::Operator, true)
            .await
            .expect("create");
        let dup = db
            .create_user(&name, "$argon2id$y", Role::Viewer, false)
            .await;
        assert!(dup.is_err(), "{kind:?}: duplicate username accepted");
        let got = db
            .user_by_username(&name)
            .await
            .expect("get")
            .expect("exists");
        assert_eq!(
            (got.role, got.enabled, got.must_change_password),
            (Role::Operator, true, true),
            "{kind:?}"
        );

        let (raw, s) = db
            .create_session(&u.id, 3_600_000, Some("10.0.0.1"), Some("test"))
            .await
            .expect("session");
        assert_ne!(raw, s.id_hash);
        let (s2, u2) = db
            .session_user(&raw, 600_000, true)
            .await
            .expect("lookup")
            .expect("valid");
        assert_eq!(
            (s2.csrf_token, u2.id.clone()),
            (s.csrf_token, u.id.clone()),
            "{kind:?}"
        );
        assert!(
            db.session_user("not-a-session", 600_000, true)
                .await
                .expect("lookup")
                .is_none()
        );

        // A shortened limit moves the end forward for local users only, and never back.
        for (local, external, want) in [
            (3_600_000, 60_000, 3_600_000),
            (1_800_000, 60_000, 1_800_000),
            (7_200_000, 7_200_000, 1_800_000),
        ] {
            db.cap_sessions(local, external).await.expect("cap");
            let (c, _) = db
                .session_user(&raw, 600_000, false)
                .await
                .expect("lookup")
                .expect("valid");
            assert_eq!(c.expires_at - c.created_at, want, "{kind:?}");
        }

        // Password change ends sessions (N7).
        db.set_password(&u.id, "$argon2id$z", false, true)
            .await
            .expect("pw");
        assert!(
            db.session_user(&raw, 600_000, true)
                .await
                .expect("lookup")
                .is_none(),
            "{kind:?}"
        );

        // Disabling ends sessions.
        let (raw2, _) = db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
        db.set_role_enabled(&u.id, Role::Viewer, false)
            .await
            .expect("disable");
        assert!(
            db.session_user(&raw2, 600_000, true)
                .await
                .expect("lookup")
                .is_none(),
            "{kind:?}"
        );

        // Deleting a user cascades to sessions.
        let (raw3, _) = db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
        assert!(db.delete_user(&u.id).await.expect("delete"));
        assert!(
            db.session_user(&raw3, 600_000, true)
                .await
                .expect("lookup")
                .is_none(),
            "{kind:?}"
        );
        db.close().await;
    }
}

#[tokio::test]
async fn audit_round_trip() {
    use palisade::db::audit::AuditEntry;
    for db in databases().await {
        let kind = db.kind();
        let marker = new_id();
        db.audit(AuditEntry {
            username: Some("admin".into()),
            action: "TEST",
            outcome: "OK",
            details: Some(marker.clone()),
            ..Default::default()
        })
        .await;
        let rows = db.recent_audit(50).await.expect("list");
        assert!(
            rows.iter()
                .any(|r| r.details.as_deref() == Some(marker.as_str())),
            "{kind:?}"
        );
        db.close().await;
    }
}

#[tokio::test]
async fn endpoints_keep_one_default() {
    for db in databases().await {
        let kind = db.kind();
        sqlx::query(db.sql("DELETE FROM endpoints"))
            .execute(db.pool())
            .await
            .expect("clear");
        let a = db
            .create_endpoint(&format!("a-{}", &new_id()[..8]), "tcp://a:3310", false)
            .await
            .expect("a");
        assert!(a.is_default, "{kind:?}: first endpoint becomes default");
        let b = db
            .create_endpoint(&format!("b-{}", &new_id()[..8]), "tcp://b:3310", true)
            .await
            .expect("b");
        assert!(b.is_default);
        let list = db.list_endpoints().await.expect("list");
        assert_eq!(list.iter().filter(|e| e.is_default).count(), 1, "{kind:?}");
        assert!(
            !db.delete_endpoint(b.id).await.expect("del default"),
            "{kind:?}: default deleted"
        );
        db.set_default_endpoint(a.id).await.expect("set");
        assert_eq!(
            db.default_endpoint().await.expect("q").map(|e| e.id),
            Some(a.id),
            "{kind:?}"
        );
        assert!(db.delete_endpoint(b.id).await.expect("del"));
        db.close().await;
    }
}

#[tokio::test]
async fn jobs_claim_filter_and_prune() {
    use palisade::db::jobs::{JobFilter, NewJob, Outcome};
    for db in databases().await {
        let kind = db.kind();
        sqlx::query(db.sql("DELETE FROM scan_jobs"))
            .execute(db.pool())
            .await
            .expect("clear");
        let target = format!("/data/ünïcode-{}", new_id());
        let j = db
            .create_job(NewJob {
                kind: "PATH",
                target: &target,
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: Some("admin"),
                transport: "UI",
                running: false,
                skip: None,
            })
            .await
            .expect("create");
        assert_eq!(j.target, target, "{kind:?}");
        assert_eq!(
            db.queued_jobs(10).await.expect("queued"),
            vec![j.id.clone()]
        );
        assert!(db.claim_job(&j.id).await.expect("claim"), "{kind:?}");
        assert!(
            !db.claim_job(&j.id).await.expect("claim"),
            "{kind:?}: double claim"
        );
        let mut o = Outcome {
            verdict: "VIRUS_FOUND",
            files_scanned: 3,
            ..Outcome::default()
        };
        o.detections
            .insert(format!("{target}/x"), vec!["Eicar-Test-Signature".into()]);
        db.finish_job(&j.id, &o).await.expect("finish");
        let f = JobFilter {
            verdict: Some("VIRUS_FOUND".into()),
            ..JobFilter::default()
        };
        let (rows, total) = db.list_jobs(&f, 0, 10).await.expect("list");
        assert_eq!((rows.len(), total), (1, 1), "{kind:?}");
        assert_eq!(
            rows[0].signatures(),
            vec!["Eicar-Test-Signature".to_owned()]
        );
        let (_, none) = db
            .list_jobs(
                &JobFilter {
                    status: Some("QUEUED".into()),
                    ..JobFilter::default()
                },
                0,
                10,
            )
            .await
            .expect("list");
        assert_eq!(none, 0, "{kind:?}");
        let r = db
            .create_job(NewJob {
                kind: "UPLOAD",
                target: "f",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: None,
                transport: "UI",
                running: true,
                skip: None,
            })
            .await
            .expect("create");
        assert_eq!(
            db.interrupt_running_jobs().await.expect("interrupt"),
            (0, 1)
        );
        let r = db.job(&r.id).await.expect("q").expect("job");
        assert_eq!(r.error_code.as_deref(), Some("INTERRUPTED"), "{kind:?}");
        assert_eq!(r.status, "FINISHED", "an upload cannot run again");
        // A path scan is queued again once; interrupted a second time, it fails.
        let p = db
            .create_job(NewJob {
                kind: "PATH",
                target: "/d",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: None,
                transport: "UI",
                running: true,
                skip: None,
            })
            .await
            .expect("create");
        assert_eq!(
            db.interrupt_running_jobs().await.expect("interrupt"),
            (1, 0)
        );
        let again = db.job(&p.id).await.expect("q").expect("job");
        assert_eq!(
            (
                again.status.as_str(),
                again.started_at,
                again.error_code.as_deref()
            ),
            ("QUEUED", None, Some("INTERRUPTED")),
            "{kind:?}"
        );
        assert!(db.claim_job(&p.id).await.expect("claim"));
        assert_eq!(
            db.interrupt_running_jobs().await.expect("interrupt"),
            (0, 1)
        );
        let p = db.job(&p.id).await.expect("q").expect("job");
        assert_eq!(p.status, "FINISHED", "{kind:?}");
        assert_eq!(
            db.prune_jobs(now_ms() + 1, i64::MIN).await.expect("prune"),
            2,
            "{kind:?}: the detection is kept longer"
        );
        assert_eq!(
            db.prune_jobs(now_ms() + 1, now_ms() + 1)
                .await
                .expect("prune"),
            1,
            "{kind:?}"
        );
        db.close().await;
    }
}

#[tokio::test]
async fn queue_skips_paused_endpoints_and_requeues() {
    use palisade::db::jobs::NewJob;
    for db in databases().await {
        let kind = db.kind();
        for t in ["DELETE FROM scan_jobs", "DELETE FROM endpoints"] {
            sqlx::query(db.sql(t))
                .execute(db.pool())
                .await
                .expect("clear");
        }
        let a = db
            .create_endpoint(&format!("a-{}", &new_id()[..8]), "tcp://a:3310", true)
            .await
            .expect("a");
        let b = db
            .create_endpoint(&format!("b-{}", &new_id()[..8]), "tcp://b:3310", false)
            .await
            .expect("b");
        let mut ids = Vec::new();
        for ep in [None, Some(a.id), Some(b.id)] {
            let j = db
                .create_job(NewJob {
                    kind: "PATH",
                    target: "/d",
                    endpoint_id: ep,
                    schedule_id: None,
                    agent_id: None,
                    submitted_by: None,
                    transport: "UI",
                    running: false,
                    skip: None,
                })
                .await
                .expect("create");
            ids.push(j.id);
        }
        let names = |v: Vec<(String, Option<i64>)>| -> Vec<String> {
            let mut v: Vec<String> = v.into_iter().map(|(id, _)| id).collect();
            v.sort();
            v
        };
        let mut all = ids.clone();
        all.sort();
        let q = |paused: Vec<i64>| {
            let db = &db;
            async move {
                db.queued_jobs_except(50, Some(a.id), &paused)
                    .await
                    .expect("queued")
            }
        };
        assert_eq!(names(q(vec![]).await), all, "{kind:?}");
        assert_eq!(
            names(q(vec![a.id]).await),
            vec![ids[2].clone()],
            "{kind:?}: the default endpoint's jobs wait, with or without an explicit id"
        );
        let mut first_two = vec![ids[0].clone(), ids[1].clone()];
        first_two.sort();
        assert_eq!(names(q(vec![b.id]).await), first_two, "{kind:?}");
        // More paused endpoints than the query has slots.
        let many: Vec<i64> = (1000..1010).chain([b.id]).collect();
        assert_eq!(names(q(many).await), first_two, "{kind:?}");

        assert_eq!(
            db.queued_for_endpoint(a.id).await.expect("n"),
            2,
            "{kind:?}"
        );
        assert_eq!(
            db.queued_for_endpoint(b.id).await.expect("n"),
            1,
            "{kind:?}"
        );
        let waiting = db
            .queued_jobs_for_endpoint(a.id, now_ms() + 1, 10)
            .await
            .expect("list");
        assert_eq!(waiting.len(), 2, "{kind:?}");
        assert!(
            db.queued_jobs_for_endpoint(a.id, 0, 10)
                .await
                .expect("list")
                .is_empty(),
            "{kind:?}: none submitted that early"
        );

        assert!(db.claim_job(&ids[2]).await.expect("claim"));
        assert!(
            db.requeue_job(&ids[2], "CLAMD_REFUSED", "refused")
                .await
                .expect("requeue")
        );
        let j = db.job(&ids[2]).await.expect("q").expect("job");
        assert_eq!(
            (
                j.status.as_str(),
                j.started_at,
                j.error_code.as_deref(),
                j.error_message.as_deref()
            ),
            ("QUEUED", None, Some("CLAMD_REFUSED"), Some("refused")),
            "{kind:?}"
        );
        assert!(
            !db.requeue_job(&ids[2], "CLAMD_REFUSED", "refused")
                .await
                .expect("requeue"),
            "{kind:?}: only a running job goes back"
        );
        db.close().await;
    }
}

#[tokio::test]
async fn tokens_and_audit_pages() {
    use palisade::db::audit::AuditEntry;
    use palisade::db::tokens::NewToken;
    for db in databases().await {
        let kind = db.kind();
        let scopes = vec!["jobs:read".to_owned(), "bogus".to_owned()];
        let (secret, t) = db
            .create_token(NewToken {
                label: "ci",
                scopes: &scopes,
                endpoint_ids: Some(&[7, 8]),
                path_roots: Some(&["/data/tv".to_owned()]),
                created_by: "admin",
                expires_at: None,
                ..Default::default()
            })
            .await
            .expect("create");
        assert_eq!(
            t.scopes,
            vec!["jobs:read".to_owned()],
            "{kind:?}: unknown scope dropped"
        );
        assert_eq!(t.endpoint_ids, Some(vec![7, 8]));
        let found = db
            .token_by_secret(&secret)
            .await
            .expect("q")
            .expect("found");
        assert_eq!(found.id, t.id, "{kind:?}");
        assert!(db.token_by_secret("pal_nope").await.expect("q").is_none());
        assert!(db.revoke_token(t.id).await.expect("revoke"));
        assert!(!db.revoke_token(t.id).await.expect("revoke twice"));
        assert!(
            db.token_by_secret(&secret).await.expect("q").is_none(),
            "{kind:?}"
        );
        for _ in 0..3 {
            db.audit(AuditEntry {
                action: "TEST",
                outcome: "OK",
                endpoint_id: Some(1),
                ..Default::default()
            })
            .await;
        }
        let (rows, total) = db.audit_page(0, 2).await.expect("page");
        assert_eq!(rows.len(), 2, "{kind:?}");
        assert!(total >= 3);
        assert!(rows[0].id > rows[1].id, "{kind:?}: newest first");
        db.close().await;
    }
}

#[tokio::test]
async fn schedules_claim_once() {
    use palisade::db::schedules::NewSchedule;
    for db in databases().await {
        let kind = db.kind();
        let name = format!("s-{}", &new_id()[..8]);
        let s = db
            .create_schedule(NewSchedule {
                name: &name,
                cron: "@daily",
                paths: &["/data/ü".to_owned()],
                endpoint_id: None,
                agent_id: None,
                eicar_check: true,
                exclusions: &[],
                window: None,
                time_zone: None,
                skip_unchanged: false,
            })
            .await
            .expect("create");
        assert_eq!(s.paths, vec!["/data/ü".to_owned()], "{kind:?}");
        assert!(
            db.claim_schedule_run(&s.id, None, 10).await.expect("claim"),
            "{kind:?}"
        );
        assert!(
            !db.claim_schedule_run(&s.id, None, 11).await.expect("claim"),
            "{kind:?}: twice"
        );
        assert!(
            db.claim_schedule_run(&s.id, Some(10), 20)
                .await
                .expect("claim")
        );
        assert_eq!(db.schedule_active_jobs(&s.id).await.expect("active"), 0);
        db.set_schedule_enabled(&s.id, false).await.expect("pause");
        assert!(!db.schedule(&s.id).await.expect("q").expect("s").enabled);
        assert!(db.delete_schedule(&s.id).await.expect("delete"));
        db.close().await;
    }
}

#[tokio::test]
async fn identities_link_and_cascade() {
    use palisade::auth::Role;
    for db in databases().await {
        let kind = db.kind();
        let name = format!("sso:t-{}", &new_id()[..8]);
        let u = db
            .create_user(&name, palisade::db::users::NO_PASSWORD, Role::Viewer, false)
            .await
            .expect("user");
        let principal = format!("oidc:{}", &new_id().replace('-', "")[..24]);
        assert_eq!(
            db.identity_user(&principal).await.expect("q"),
            None,
            "{kind:?}"
        );
        db.link_identity(&principal, &u.id, "OIDC", "https://idp", "sub-1")
            .await
            .expect("link");
        assert_eq!(
            db.identity_user(&principal).await.expect("q"),
            Some(u.id.clone())
        );
        assert!(db.is_external_user(&u.id).await.expect("q"));
        assert!(db.delete_user(&u.id).await.expect("delete"));
        assert_eq!(
            db.identity_user(&principal).await.expect("q"),
            None,
            "{kind:?} cascade"
        );
    }
}

#[tokio::test]
async fn processed_files_are_forgotten_by_folder() {
    for db in databases().await {
        let kind = db.kind();
        let root = format!("/w/{}_a%b!", &new_id()[..8]);
        let inside = format!("{root}/x.bin");
        let deep = format!("{root}/sub/y.bin");
        let sibling = format!("{root}x/z.bin");
        let lookalike = format!("{}/q.bin", root.replace('_', "Z"));
        for p in [&inside, &deep, &sibling, &lookalike] {
            db.record_processed(p, 1, 2, "OK").await.expect("record");
        }
        assert_eq!(
            db.forget_processed_under(&root).await.expect("forget"),
            2,
            "{kind:?}"
        );
        assert!(db.processed(&inside).await.expect("q").is_none());
        assert!(
            db.processed(&sibling).await.expect("q").is_some(),
            "{kind:?} sibling kept"
        );
        assert!(
            db.processed(&lookalike).await.expect("q").is_some(),
            "{kind:?} _ is literal"
        );
        let _ = db.forget_processed_under(&format!("{root}x")).await;
        let _ = db.forget_processed_under(&root.replace('_', "Z")).await;
    }
}

#[tokio::test]
async fn agents_claim_heartbeat_and_delete() {
    use palisade::db::agents::Heartbeat;
    use palisade::db::jobs::{NewJob, Outcome};
    for db in databases().await {
        let kind = db.kind();
        let name = format!("ag-{}", &new_id()[..8]);
        let (a, secret) = db.create_agent(&name, "admin").await.expect("create");
        assert!(
            db.create_agent(&name, "admin").await.is_err(),
            "{kind:?}: unique name"
        );
        assert_eq!(
            db.agent_by_secret(&secret).await.expect("q").map(|x| x.id),
            Some(a.id),
            "{kind:?}"
        );
        assert!(
            db.agent_by_secret("pal_agent_x")
                .await
                .expect("q")
                .is_none()
        );
        db.heartbeat_agent(
            a.id,
            &Heartbeat {
                ip: "100.82.0.9",
                version: "1.0",
                clamd_version: Some("ClamAV 1.4"),
                roots: &["/data/ü".to_owned()],
                slots: 2,
            },
        )
        .await
        .expect("hb");
        assert!(db.set_agent_online(a.id, true).await.expect("on"));
        assert!(
            !db.set_agent_online(a.id, true).await.expect("on"),
            "{kind:?}: once"
        );
        let got = db.agent(a.id).await.expect("q").expect("a");
        assert_eq!(got.roots, vec!["/data/ü".to_owned()], "{kind:?}");
        assert_eq!((got.slots, got.online), (2, true));

        let mk = |t: &'static str| NewJob {
            kind: "PATH",
            target: t,
            endpoint_id: None,
            schedule_id: None,
            agent_id: Some(a.id),
            submitted_by: None,
            transport: "UI",
            running: false,
            skip: None,
        };
        let j1 = db.create_job(mk("/data/1")).await.expect("j1");
        let j2 = db.create_job(mk("/data/2")).await.expect("j2");
        assert!(
            !db.queued_jobs(1000).await.expect("q").contains(&j1.id),
            "{kind:?}: local dispatcher skips agent jobs"
        );
        let claimed = db.claim_agent_jobs(a.id, 1).await.expect("claim");
        assert_eq!(claimed.len(), 1, "{kind:?}");
        let o = Outcome {
            verdict: "OK",
            ..Outcome::default()
        };
        assert!(
            db.finish_job_if(&claimed[0].id, "RUNNING", &o)
                .await
                .expect("fin")
        );
        assert!(
            !db.finish_job_if(&claimed[0].id, "RUNNING", &o)
                .await
                .expect("fin"),
            "{kind:?}: once"
        );
        let rotated = db
            .rotate_agent_secret(a.id)
            .await
            .expect("rot")
            .expect("some");
        assert!(
            db.agent_by_secret(&secret).await.expect("q").is_none(),
            "{kind:?}"
        );
        assert!(db.agent_by_secret(&rotated).await.expect("q").is_some());
        assert!(db.delete_agent(a.id).await.expect("del"));
        let left = if claimed[0].id == j1.id { &j2 } else { &j1 };
        let j = db.job(&left.id).await.expect("q").expect("j");
        assert_eq!(j.status, "FINISHED", "{kind:?}: removed agent's jobs fail");
        db.close().await;
    }
}

#[tokio::test]
async fn second_factors_everywhere() {
    use palisade::auth::Role;
    for db in databases().await {
        let kind = db.kind();
        let name = format!("mfa-{}", &new_id()[..8]);
        let u = db
            .create_user(&name, "x", Role::Viewer, false)
            .await
            .expect("user");
        assert_eq!(
            db.mfa_methods(&u.id).await.expect("q"),
            (false, 0),
            "{kind:?}"
        );
        let hashes = vec!["a".repeat(64), "b".repeat(64)];
        db.enable_totp(&u.id, "v1:sealed", 100, &hashes)
            .await
            .expect("enable");
        assert_eq!(db.mfa_methods(&u.id).await.expect("q"), (true, 0));
        assert!(
            !db.use_totp_step(&u.id, 100).await.expect("q"),
            "{kind:?} no replay"
        );
        assert!(db.use_totp_step(&u.id, 101).await.expect("q"));
        assert!(db.use_recovery_code(&u.id, &hashes[0]).await.expect("q"));
        assert!(
            !db.use_recovery_code(&u.id, &hashes[0]).await.expect("q"),
            "{kind:?} once"
        );
        assert_eq!(db.recovery_codes_left(&u.id).await.expect("q"), 1);

        let raw = db.create_mfa_pending(&u.id, "UI").await.expect("pending");
        let p = db.mfa_pending(&raw).await.expect("q").expect("found");
        for _ in 0..palisade::db::mfa::PENDING_MAX_ATTEMPTS {
            assert!(db.count_mfa_attempt(&p.id_hash).await.expect("q"));
        }
        assert!(
            !db.count_mfa_attempt(&p.id_hash).await.expect("q"),
            "{kind:?} capped"
        );

        db.add_passkey(&u.id, "cred-1", "Laptop", "key", 0)
            .await
            .expect("add");
        assert!(
            db.add_passkey(&u.id, "cred-1", "Dup", "key", 0)
                .await
                .is_err(),
            "{kind:?} unique"
        );
        let k = db.passkey_by_cred("cred-1").await.expect("q").expect("k");
        assert!(
            db.use_passkey(&k.id, 0, 0).await.expect("q"),
            "zero counters allowed"
        );
        assert!(db.use_passkey(&k.id, 0, 5).await.expect("q"));
        assert!(
            !db.use_passkey(&k.id, 5, 5).await.expect("q"),
            "{kind:?} counter must grow"
        );
        let (h, c) = db.create_challenge("login", None).await.expect("ch");
        let got = db.take_challenge(&h).await.expect("q").expect("once");
        assert_eq!(got.challenge, c);
        assert!(
            db.take_challenge(&h).await.expect("q").is_none(),
            "{kind:?} single use"
        );

        db.clear_mfa(&u.id).await.expect("clear");
        assert_eq!(
            db.mfa_methods(&u.id).await.expect("q"),
            (false, 0),
            "{kind:?}"
        );
        assert!(db.delete_user(&u.id).await.expect("delete"));
    }
}

#[tokio::test]
async fn dashboard_and_detection_queries_everywhere() {
    use palisade::db::jobs::{JobFilter, NewJob, Outcome};
    use palisade::db::stats::DetectionFilter;
    for db in databases().await {
        let kind = db.kind();
        let tag = new_id()[..8].to_owned();
        let target = format!("/data/{tag}/x 100%_done");
        let j = db
            .create_job(NewJob {
                kind: "WATCH",
                target: &target,
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: Some("watcher"),
                transport: "WATCH",
                running: true,
                skip: None,
            })
            .await
            .expect("create");
        let mut det = std::collections::BTreeMap::new();
        det.insert(
            target.clone(),
            vec![format!("Sig-{tag}"), format!("Other-{tag}")],
        );
        let o = Outcome {
            verdict: "VIRUS_FOUND",
            files_scanned: 7,
            detections: det,
            errors: Vec::new(),
            error_code: None,
            error_message: None,
            sha256: None,
            size_bytes: None,
            hashes: Default::default(),
            happened_at: None,
            ..Default::default()
        };
        assert!(
            db.finish_job_if(&j.id, "RUNNING", &o)
                .await
                .expect("finish")
        );
        let since = now_ms() - 60_000;
        let f = DetectionFilter {
            text: Some(tag.clone()),
            ..Default::default()
        };
        assert_eq!(db.count_detections(&f).await.expect("count"), 2, "{kind:?}");
        let sigs = db.detection_signatures(&f, 10).await.expect("sigs");
        assert_eq!(sigs.len(), 2, "{kind:?}");
        assert_eq!(
            db.detection_kinds(&f).await.expect("kinds"),
            vec![("WATCH".to_owned(), 2)]
        );
        assert_eq!(
            db.detection_sources(&f).await.expect("src"),
            vec![(None, None, 2)]
        );
        assert_eq!(db.detection_paths(&f, 10).await.expect("paths").len(), 2);
        let exact = DetectionFilter {
            signature: Some(format!("Sig-{tag}")),
            ..Default::default()
        };
        assert_eq!(
            db.list_detections(&exact, 0, 10).await.expect("list").len(),
            1,
            "{kind:?}"
        );
        // LIKE wildcards are literal.
        let pct = DetectionFilter {
            path_text: Some("100%_done".into()),
            text: Some(tag.clone()),
            ..Default::default()
        };
        assert_eq!(
            db.count_detections(&pct).await.expect("count"),
            2,
            "{kind:?} literal %"
        );
        let none = DetectionFilter {
            path_text: Some("100%Xdone".into()),
            text: Some(tag.clone()),
            ..Default::default()
        };
        assert_eq!(
            db.count_detections(&none).await.expect("count"),
            0,
            "{kind:?} % is not a wildcard"
        );
        let pre = DetectionFilter {
            path_prefix: Some(format!("/data/{tag}/")),
            ..Default::default()
        };
        assert_eq!(db.count_detections(&pre).await.expect("count"), 2);
        let b = db
            .activity(since, 3_600_000, -6 * 3_600_000)
            .await
            .expect("activity");
        assert!(b.iter().map(|x| x.detections).sum::<i64>() >= 1, "{kind:?}");
        assert!(
            db.files_scanned_since(since).await.expect("sum") >= 7,
            "{kind:?}"
        );
        assert!(
            db.kinds_since(since)
                .await
                .expect("kinds")
                .iter()
                .any(|(k, _)| k == "WATCH")
        );
        let jf = JobFilter {
            text: Some(tag.clone()),
            kind: Some("WATCH".into()),
            since: Some(since),
            ..Default::default()
        };
        assert_eq!(
            db.list_jobs(&jf, 0, 10).await.expect("jobs").1,
            1,
            "{kind:?}"
        );
        let nf = JobFilter {
            text: Some(tag.clone()),
            not_text: Some("watcher".into()),
            ..Default::default()
        };
        assert_eq!(
            db.list_jobs(&nf, 0, 10).await.expect("jobs").1,
            0,
            "{kind:?} negation"
        );
    }
}

#[tokio::test]
async fn canaries_everywhere() {
    for db in databases().await {
        let kind = db.kind();
        let (agent, _) = db
            .create_agent(&format!("can-{}", &new_id()[..8]), "admin")
            .await
            .expect("agent");
        let p = format!("/srv/{}/keys.txt", &new_id()[..8]);
        let central = db.add_canary(None, &p, true, "admin").await.expect("add");
        db.add_canary(Some(agent.id), &p, false, "admin")
            .await
            .expect("add");
        db.set_canary_armed(Some(agent.id), &p, true)
            .await
            .expect("arm");
        db.canary_tripped(None, &p).await.expect("trip");
        let mine = db.host_canaries(None).await.expect("q");
        let c = mine.iter().find(|c| c.path == p).expect("central");
        assert!(
            c.create_file && c.armed.is_none() && c.last_tripped_at.is_some(),
            "{kind:?}"
        );
        let theirs = db.host_canaries(Some(agent.id)).await.expect("q");
        assert_eq!(theirs.len(), 1, "{kind:?}");
        assert_eq!(theirs[0].armed, Some(true));
        assert!(theirs[0].last_tripped_at.is_none());
        assert!(db.delete_canary(&central).await.expect("del"));
        assert!(db.delete_agent(agent.id).await.expect("del agent"));
        assert!(
            db.host_canaries(Some(agent.id))
                .await
                .expect("q")
                .is_empty(),
            "{kind:?} cascade"
        );
        db.host_activity(0).await.expect("activity query");
        db.recent_controls(0).await.expect("controls query");
    }
}

#[tokio::test]
async fn integrity_reports_everywhere() {
    use palisade::integrity::Report;
    for db in databases().await {
        let kind = db.kind();
        let (agent, _) = db
            .create_agent(&format!("int-{}", &new_id()[..8]), "admin")
            .await
            .expect("agent");
        let r = |tool: &str, at: i64, ok: bool| Report {
            tool: tool.into(),
            ran_at: at,
            ok,
            summary: "s".into(),
            findings: vec!["changed: /etc/passwd".into()],
            baseline: None,
        };
        let base = palisade::db::now_ms();
        assert!(
            db.add_integrity_report(Some(agent.id), &r("aide", base, false))
                .await
                .expect("add")
        );
        assert!(
            !db.add_integrity_report(Some(agent.id), &r("aide", base, false))
                .await
                .expect("dup"),
            "{kind:?}"
        );
        assert!(
            db.add_integrity_report(Some(agent.id), &r("aide", base + 1, true))
                .await
                .expect("add")
        );
        assert!(
            db.add_integrity_report(None, &r("rkhunter", base + 2, true))
                .await
                .expect("add")
        );
        let latest = db.latest_integrity().await.expect("latest");
        let mine: Vec<_> = latest
            .iter()
            .filter(|x| x.agent_id == Some(agent.id))
            .collect();
        assert_eq!(mine.len(), 1, "{kind:?}");
        assert!(mine[0].report.ok && mine[0].report.ran_at == base + 1);
        assert!(
            latest
                .iter()
                .any(|x| x.agent_id.is_none() && x.report.tool == "rkhunter"),
            "{kind:?}"
        );
        assert_eq!(
            db.latest_integrity_runs(Some(agent.id))
                .await
                .expect("runs"),
            vec![("aide".to_owned(), base + 1)]
        );
        assert!(db.delete_agent(agent.id).await.expect("del"));
    }
}

#[tokio::test]
async fn integrity_pins_everywhere() {
    for db in databases().await {
        let kind = db.kind();
        let id = 900_000 + i64::from(u16::from_str_radix(&new_id()[..4], 16).expect("hex"));
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        assert_eq!(
            db.integrity_pin(id, "aide").await.expect("read"),
            None,
            "{kind:?}"
        );
        assert!(
            !db.open_integrity_accept(id, "aide", 99, "admin")
                .await
                .expect("open"),
            "nothing to accept before the first pin"
        );
        db.set_integrity_pin(id, "aide", &a, None)
            .await
            .expect("pin");
        assert!(
            db.open_integrity_accept(id, "aide", 99, "admin")
                .await
                .expect("open")
        );
        let p = db
            .integrity_pin(id, "aide")
            .await
            .expect("read")
            .expect("pin");
        assert_eq!(
            (p.sha256.as_str(), p.accept_until),
            (a.as_str(), 99),
            "{kind:?}"
        );
        assert_eq!(p.accept_by.as_deref(), Some("admin"));
        db.set_integrity_pin(id, "aide", &b, Some("admin"))
            .await
            .expect("repin");
        let p = db
            .integrity_pin(id, "aide")
            .await
            .expect("read")
            .expect("pin");
        assert_eq!(
            (p.sha256.as_str(), p.accept_until),
            (b.as_str(), 0),
            "{kind:?}"
        );
        assert_eq!(p.accept_by, None);
        assert!(
            db.integrity_pin(id, "rkhunter")
                .await
                .expect("read")
                .is_none()
        );
        assert!(
            db.integrity_pins()
                .await
                .expect("all")
                .iter()
                .any(|(h, t, p)| *h == id && t == "aide" && p.sha256 == b)
        );
    }
}

#[tokio::test]
async fn older_update_notes_never_replace_newer_ones() {
    use palisade::update_notes::{Notes, State};
    for db in databases().await {
        let kind = db.kind();
        let id = 800_000 + i64::from(u16::from_str_radix(&new_id()[..4], 16).expect("hex"));
        let notes = |matched: u64| Notes {
            os: "debian".into(),
            like: String::new(),
            manager: "dpkg".into(),
            since: "2026-12-01T00:00:00Z".into(),
            id: "a".repeat(64),
            state: State::Check,
            matched,
            unproven_total: 0,
            unexplained_total: 0,
            packages: vec![],
            unproven: vec![],
            unexplained: vec![],
        };
        for (ran_at, matched, stored, there) in [
            (20, 1, true, 1),
            (10, 2, false, 1),
            (20, 3, false, 1),
            (30, 4, true, 4),
        ] {
            let new = notes(matched);
            let set = db.set_update_notes(id, ran_at, &new, None).await;
            assert_eq!(set.expect("set"), stored, "{kind:?} {ran_at}");
            let now = db.update_notes(id).await.expect("read").expect("there");
            assert_eq!(now.notes.matched, there, "{kind:?} {ran_at}");
        }
    }
}

#[tokio::test]
async fn falco_alerts_everywhere() {
    use palisade::falco::Alert;
    for db in databases().await {
        let kind = db.kind();
        let base = palisade::db::now_ms();
        let a = Alert {
            at: base,
            priority: "error".into(),
            rule: format!("r-{}", &new_id()[..6]),
            output: "o".into(),
            container: None,
        };
        db.add_falco_event(None, &a).await.expect("add");
        let got = db.falco_since(base, 10).await.expect("q");
        assert!(
            got.iter()
                .any(|x| x.alert.rule == a.rule && x.agent_id.is_none()),
            "{kind:?}"
        );
        assert!(
            db.falco_by_host(base)
                .await
                .expect("q")
                .iter()
                .any(|h| h.0.is_none() && h.1 >= 1)
        );
        db.prune_falco(0).await.expect("prune");
    }
}

#[tokio::test]
async fn firewall_plans_are_per_host() {
    use palisade::firewall::{Proto, Rule};
    for db in databases().await {
        let kind = db.kind();
        let (a, _) = db
            .create_agent(&format!("fw-{}", &new_id()[..8]), "admin")
            .await
            .expect("agent");
        assert!(
            db.firewall_plan(Some(a.id))
                .await
                .expect("q")
                .rules
                .is_empty()
        );
        let r = vec![Rule {
            port: 2049,
            proto: Proto::Udp,
            allow: vec!["100.82.0.0/16".into(), "fd00::/8".into()],
            docker: false,
        }];
        db.set_firewall_plan(Some(a.id), &r, "admin")
            .await
            .expect("set");
        db.set_firewall_plan(Some(a.id), &r, "admin")
            .await
            .expect("set again");
        let p = db.firewall_plan(Some(a.id)).await.expect("q");
        assert_eq!(p.rules, r, "{kind:?}");
        assert_eq!(p.updated_by.as_deref(), Some("admin"));
        assert!(p.updated_at.is_some());
        db.set_firewall_plan(Some(a.id), &[], "admin")
            .await
            .expect("clear");
        assert!(
            db.firewall_plan(Some(a.id))
                .await
                .expect("q")
                .rules
                .is_empty()
        );
    }
}

#[tokio::test]
async fn quarantine_entries_move_through_states() {
    use palisade::db::quarantine as q;
    for db in databases().await {
        let kind = db.kind();
        let path = format!("/w/{}/x.exe", &new_id()[..8]);
        let i = db
            .create_quarantine(None, &path, "Eicar", "admin")
            .await
            .expect("create")
            .expect("new");
        assert_eq!(i.state, q::PENDING, "{kind:?}");
        assert!(
            db.create_quarantine(None, &path, "Eicar", "admin")
                .await
                .expect("again")
                .is_none(),
            "{kind:?} one at a time"
        );
        db.set_quarantine_state(&i.id, q::HELD, None, Some(("ab", 68)), "admin")
            .await
            .expect("held");
        let got = db.quarantine_item(&i.id).await.expect("q").expect("item");
        assert_eq!((got.state.as_str(), got.size_bytes), (q::HELD, Some(68)));
        db.set_quarantine_state(&i.id, q::DELETED, None, None, "admin")
            .await
            .expect("deleted");
        let got = db.quarantine_item(&i.id).await.expect("q").expect("item");
        assert_eq!(got.sha256.as_deref(), Some("ab"), "{kind:?} kept");
        assert!(
            db.create_quarantine(None, &path, "Eicar", "admin")
                .await
                .expect("after")
                .is_some()
        );
    }
}

/// MySQL/MariaDB TEXT stops at 64 KB; results larger than that must still save.
#[tokio::test]
async fn large_results_store_on_every_backend() {
    use palisade::db::jobs::{self, JobFileError, NewJob, Outcome};
    for db in databases().await {
        let kind = db.kind();
        let job = db
            .create_job(NewJob {
                kind: "PATH",
                target: "/data",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: Some("t"),
                transport: "UI",
                running: true,
                skip: None,
            })
            .await
            .expect("job");
        let long = "x".repeat(300);
        let mut o = Outcome {
            verdict: jobs::VIRUS_FOUND,
            files_scanned: 2500,
            ..Outcome::default()
        };
        for i in 0..1200 {
            o.detections
                .insert(format!("/data/{long}/{i:05}"), vec!["Eicar".into()]);
        }
        o.errors = (0..1300)
            .map(|i| JobFileError {
                path: format!("/data/{long}/e{i:05}"),
                message: "Access denied".into(),
            })
            .collect();
        assert!(
            db.finish_job_if(&job.id, jobs::RUNNING, &o)
                .await
                .expect("store {kind:?}")
        );
        let j = db.job(&job.id).await.expect("q").expect("job");
        assert_eq!(j.detections.len(), jobs::MAX_STORED_LINES, "{kind:?}");
        assert_eq!(j.errors.len(), jobs::MAX_STORED_LINES, "{kind:?}");
        assert_eq!(j.results_omitted, 200 + 300, "{kind:?}");
        db.close().await;
    }
}

#[tokio::test]
async fn enrollment_uses_are_spent_once_on_every_backend() {
    use palisade::db::enrollments::NewEnrollment;
    for db in databases().await {
        let kind = db.kind();
        let (secret, e) = db
            .create_enrollment(NewEnrollment {
                uses: 2,
                ttl_minutes: 5,
                name: Some("edge"),
                allow_hint: None,
                created_by: "admin",
                created_by_id: None,
                agent_id: None,
            })
            .await
            .expect("create");
        assert!(db.take_enrollment_use(e.id).await.expect("1"), "{kind:?}");
        assert!(db.take_enrollment_use(e.id).await.expect("2"), "{kind:?}");
        assert!(!db.take_enrollment_use(e.id).await.expect("3"), "{kind:?}");
        db.refund_enrollment_use(e.id).await.expect("refund");
        let got = db.enrollment_by_code(&secret).await.expect("q").expect("e");
        assert_eq!(got.uses_left, 1, "{kind:?}");
        assert!(db.revoke_enrollment(e.id).await.expect("revoke"));
        assert!(!db.take_enrollment_use(e.id).await.expect("4"), "{kind:?}");
        let host = new_id().replace('-', "");
        let (a, _) = db
            .create_enrolled_agent(
                &format!("e-{}", &host[..8]),
                "admin",
                &host,
                Some("s".repeat(43).as_str()),
                e.id,
            )
            .await
            .expect("agent");
        assert_eq!(
            db.agent_by_host(&host).await.expect("q").map(|x| x.id),
            Some(a.id)
        );
        let es = db.agent_enrollment(a.id).await.expect("state");
        assert_eq!(es.code_id, Some(e.id), "{kind:?}");
        assert!(es.enrolled_at.is_some(), "{kind:?}");
        let stored = es.host_secret_hash.expect("hash");
        assert_eq!(stored, palisade::auth::token::hash_secret(&"s".repeat(43)));
        // Re-enrolling keeps the stored secret unless the code was made for this agent.
        db.re_enroll_agent(a.id, e.id, Some("t".repeat(43).as_str()), false)
            .await
            .expect("re")
            .expect("token");
        let es = db.agent_enrollment(a.id).await.expect("state");
        assert_eq!(
            es.host_secret_hash.as_deref(),
            Some(stored.as_str()),
            "{kind:?}"
        );
        db.re_enroll_agent(a.id, e.id, Some("t".repeat(43).as_str()), true)
            .await
            .expect("re")
            .expect("token");
        let es = db.agent_enrollment(a.id).await.expect("state");
        assert_eq!(
            es.host_secret_hash,
            Some(palisade::auth::token::hash_secret(&"t".repeat(43))),
            "{kind:?}"
        );
        assert!(
            db.create_enrolled_agent(&format!("f-{}", &host[..8]), "admin", &host, None, e.id)
                .await
                .is_err(),
            "one agent per host id, {kind:?}"
        );
        db.close().await;
    }
}

#[tokio::test]
async fn apps_scans_stats_and_prune() {
    use palisade::db::apps::{AppSettings, NewAppScan};
    for db in databases().await {
        let kind = db.kind();
        let name = format!("app-{}", new_id());
        let sources = vec!["172.18.0.0/16".to_owned(), "10.0.0.7".to_owned()];
        let s = AppSettings {
            name: &name,
            sources: &sources,
            max_file_mb: 100,
            requests_per_minute: 600,
            max_connections: 4,
            enabled: true,
        };
        let a = db.create_app(&s, "tester").await.expect("create");
        assert_eq!(a.sources, sources, "{kind:?}");
        assert!(a.enabled && a.last_seen_at.is_none());
        assert!(
            db.create_app(&s, "tester").await.is_err(),
            "names are unique"
        );
        let now = now_ms();
        db.touch_app(a.id, "172.18.0.5", now).await.expect("touch");
        db.touch_app(a.id, "172.18.0.6", now - 1000)
            .await
            .expect("older touch is ignored");
        let a2 = db.app(a.id).await.expect("q").expect("app");
        assert_eq!(a2.last_seen_at, Some(now), "{kind:?}");
        assert_eq!(a2.last_ip.as_deref(), Some("172.18.0.5"));
        let day = 86_400_000;
        for (at, verdict, sig) in [
            (now - 1000, "OK", None),
            (now - 2 * day, "VIRUS_FOUND", Some("Eicar-Test-Signature")),
            (now - 3 * day, "ERROR", None),
            (now - 40 * day, "OK", None),
            (now - 40 * day, "VIRUS_FOUND", Some("Old.Sig")),
        ] {
            db.record_app_scan(&NewAppScan {
                app_id: a.id,
                at,
                size_bytes: 68,
                verdict,
                signature: sig,
                error_code: (verdict == "ERROR").then_some("CLAMD_REFUSED"),
                duration_ms: 5,
                job_id: None,
            })
            .await
            .expect("record");
        }
        let st = db.app_stats(now - day, now - 7 * day).await.expect("stats");
        let s1 = st.get(&a.id).expect("row");
        assert_eq!(
            (s1.day, s1.week, s1.detections_week, s1.errors_week),
            (1, 3, 1, 1),
            "{kind:?}"
        );
        // The newest row by id: the last one recorded.
        assert_eq!(
            s1.last.as_ref().and_then(|l| l.signature.as_deref()),
            Some("Old.Sig")
        );
        assert_eq!(db.app_scans(a.id, 2).await.expect("list").len(), 2);
        // Values wider than their columns are cut on a character boundary.
        let long_sig = format!("Win.Test.{}", "\u{e9}".repeat(400));
        let long_code = "X".repeat(80);
        db.record_app_scan(&NewAppScan {
            app_id: a.id,
            at: now - 4 * day,
            size_bytes: 1,
            verdict: "ERROR",
            signature: Some(&long_sig),
            error_code: Some(&long_code),
            duration_ms: 1,
            job_id: None,
        })
        .await
        .expect("long values are stored, cut");
        let cut = db
            .app_scans(a.id, 100)
            .await
            .expect("list")
            .into_iter()
            .find(|r| r.at == now - 4 * day)
            .expect("long row");
        let sig = cut.signature.expect("signature");
        assert_eq!(sig.chars().count(), 255, "{kind:?}");
        assert!(long_sig.starts_with(&sig));
        assert_eq!(cut.error_code.as_deref().map(str::len), Some(32));
        // Jobs kept 30 days, detections 90: the old clean row goes, the old detection stays.
        let n = db
            .prune_app_scans(now - 30 * day, now - 90 * day)
            .await
            .expect("prune");
        assert!(n >= 1, "{kind:?}");
        let left = db.app_scans(a.id, 100).await.expect("list");
        assert_eq!(left.len(), 5, "{kind:?}");
        assert!(
            left.iter()
                .any(|r| r.signature.as_deref() == Some("Old.Sig"))
        );
        let edited = vec!["10.0.0.8".to_owned()];
        assert!(
            db.update_app(
                a.id,
                &AppSettings {
                    sources: &edited,
                    enabled: false,
                    ..s.clone()
                }
            )
            .await
            .expect("update")
        );
        let a3 = db.app(a.id).await.expect("q").expect("app");
        assert_eq!(a3.sources, edited);
        assert!(!a3.enabled);
        assert!(db.delete_app(a.id).await.expect("delete"));
        assert!(db.app(a.id).await.expect("q").is_none());
        assert!(db.app_scans(a.id, 100).await.expect("list").is_empty());
        db.close().await;
    }
}

// ---- audit hash chain ----

/// The chain links rows in order on every backend, and a whole-log check passes
/// (other tests write to the shared databases meanwhile; their rows are chained too).
#[tokio::test]
async fn audit_rows_are_hash_chained_on_every_backend() {
    use palisade::db::audit::AuditEntry;
    for db in databases().await {
        let kind = db.kind();
        let before = db
            .audit_chain_head()
            .await
            .expect("head")
            .expect("chain row");
        for i in 0..5 {
            db.audit(AuditEntry {
                username: Some("ädmin".into()),
                action: "TEST_CHAIN",
                outcome: "OK",
                details: Some(format!("row {i} ✓ \"quoted\" 日本")),
                endpoint_id: (i % 2 == 0).then_some(i64::from(i)),
                ip: Some("2001:db8::1".into()),
                ..Default::default()
            })
            .await;
        }
        let after = db
            .audit_chain_head()
            .await
            .expect("head")
            .expect("chain row");
        assert!(after.0 >= before.0 + 5, "{kind:?}");
        assert_ne!(after.1, before.1, "{kind:?}");
        let v = db.verify_audit_chain().await.expect("verify");
        assert!(v.ok, "{kind:?}: {v:?}");
        assert!(v.checked >= 5, "{kind:?}: {v:?}");
        assert_eq!(v.head_seq, after.0.max(v.head_seq), "{kind:?}");
        db.close().await;
    }
}

/// Writers on several connections and on two separate pools (two server instances
/// sharing the database) never fork the chain: sequences stay unique and linked.
#[tokio::test]
async fn concurrent_audit_inserts_never_fork_the_chain() {
    use palisade::db::audit::AuditEntry;
    let _guard = OPEN.lock().await;
    for url in database_urls() {
        let a = Db::open(&url, 4).await.expect("a");
        let b = Db::open(&url, 4).await.expect("b");
        let kind = a.kind();
        let start = a.audit_chain_head().await.expect("q").expect("row").0;
        let mut tasks = Vec::new();
        for i in 0..40 {
            let db = if i % 2 == 0 { a.clone() } else { b.clone() };
            tasks.push(tokio::spawn(async move {
                db.audit(AuditEntry {
                    action: "TEST_RACE",
                    outcome: "OK",
                    details: Some(format!("writer {i}")),
                    ..Default::default()
                })
                .await;
            }));
        }
        for t in tasks {
            t.await.expect("task");
        }
        let end = a.audit_chain_head().await.expect("q").expect("row").0;
        assert!(end >= start + 40, "{kind:?}: {start} -> {end}");
        let v = a.verify_audit_chain().await.expect("verify");
        assert!(v.ok, "{kind:?}: {v:?}");
        let unchained: i64 = sqlx::query_scalar(a.sql(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'TEST_RACE' AND row_hash IS NULL",
        ))
        .fetch_one(a.pool())
        .await
        .expect("count");
        assert_eq!(unchained, 0, "{kind:?}");
        a.close().await;
        b.close().await;
    }
}

/// A private SQLite database with `n` chained rows; returns it and their ids.
async fn chained(n: usize) -> (Db, Vec<i64>) {
    use palisade::db::audit::AuditEntry;
    let dir = std::env::temp_dir().join(format!("palisade-chain-{}", new_id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let db = Db::open(&format!("sqlite://{}", dir.join("c.db").display()), 2)
        .await
        .expect("db");
    for i in 0..n {
        db.audit(AuditEntry {
            username: Some("admin".into()),
            action: "TEST",
            outcome: "OK",
            details: Some(format!("event {i}")),
            ..Default::default()
        })
        .await;
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM audit_events ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("ids");
    assert_eq!(ids.len(), n);
    (db, ids)
}

async fn run(db: &Db, sql: &str) {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(db.pool())
        .await
        .expect("sql");
}

#[tokio::test]
async fn a_changed_row_breaks_the_chain_at_that_row() {
    let (db, ids) = chained(6).await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok && v.checked == 6 && v.unchecked == 0, "{v:?}");
    run(
        &db,
        &format!(
            "UPDATE audit_events SET details = 'nothing to see' WHERE id = {}",
            ids[2]
        ),
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(!v.ok);
    assert_eq!(v.first_broken, Some(ids[2]));
    assert_eq!(v.checked, 2);
    assert!(
        v.reason.as_deref().unwrap_or("").contains("content"),
        "{v:?}"
    );
    // Recomputing that row's own hash is not enough: the next row still links to the old one.
    run(
        &db,
        &format!(
            "UPDATE audit_events SET details = 'event 2' WHERE id = {}",
            ids[2]
        ),
    )
    .await;
    assert!(db.verify_audit_chain().await.expect("v").ok);
    run(
        &db,
        &format!(
            "UPDATE audit_events SET username = 'mallory', row_hash = 'ff' WHERE id = {}",
            ids[1]
        ),
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert_eq!(v.first_broken, Some(ids[1]), "{v:?}");
}

#[tokio::test]
async fn a_deleted_row_breaks_the_chain_at_the_next_row() {
    let (db, ids) = chained(6).await;
    run(
        &db,
        &format!("DELETE FROM audit_events WHERE id = {}", ids[3]),
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(!v.ok);
    assert_eq!(v.first_broken, Some(ids[4]), "{v:?}");
    assert!(
        v.reason.as_deref().unwrap_or("").contains("missing"),
        "{v:?}"
    );
}

#[tokio::test]
async fn reordered_rows_break_the_chain() {
    let (db, ids) = chained(6).await;
    // Swap the places of rows 2 and 3 (their sequence numbers), as a reordering would.
    run(
        &db,
        &format!(
            "UPDATE audit_events SET chain_seq = -1 WHERE id = {}",
            ids[2]
        ),
    )
    .await;
    run(
        &db,
        &format!(
            "UPDATE audit_events SET chain_seq = 3 WHERE id = {}",
            ids[3]
        ),
    )
    .await;
    run(
        &db,
        &format!(
            "UPDATE audit_events SET chain_seq = 4 WHERE id = {}",
            ids[2]
        ),
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(!v.ok);
    assert_eq!(v.first_broken, Some(ids[2]), "{v:?}");
    // Swapping whole contents (ids stay) breaks the links instead.
    let (db, ids) = chained(4).await;
    run(
        &db,
        &format!("UPDATE audit_events SET id = -5 WHERE id = {}", ids[1]),
    )
    .await;
    run(
        &db,
        &format!(
            "UPDATE audit_events SET id = {} WHERE id = {}",
            ids[1], ids[2]
        ),
    )
    .await;
    run(
        &db,
        &format!("UPDATE audit_events SET id = {} WHERE id = -5", ids[2]),
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert_eq!(v.first_broken, Some(ids[1]), "{v:?}");
}

#[tokio::test]
async fn removing_the_newest_rows_or_unchained_rows_are_caught() {
    let (db, ids) = chained(5).await;
    run(
        &db,
        &format!("DELETE FROM audit_events WHERE id >= {}", ids[3]),
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(!v.ok);
    assert_eq!(v.first_broken, Some(ids[2]), "{v:?}");
    assert!(v.reason.as_deref().unwrap_or("").contains("end"), "{v:?}");

    let (db, _) = chained(2).await;
    run(
        &db,
        "INSERT INTO audit_events (at, action, outcome) VALUES (1, 'FORGED', 'OK')",
    )
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(!v.ok);
    assert!(
        v.reason.as_deref().unwrap_or("").contains("not chained"),
        "{v:?}"
    );
}

/// Rows from before migration 0012 stay as they are and are reported as not covered.
#[tokio::test]
async fn rows_from_before_the_chain_are_kept_and_not_covered() {
    use palisade::db::audit::AuditEntry;
    let dir = std::env::temp_dir().join(format!("palisade-prechain-{}", new_id()));
    let m = dir.join("m");
    std::fs::create_dir_all(&m).expect("dir");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/sqlite");
    for e in std::fs::read_dir(&src).expect("read") {
        let name = e.expect("entry").file_name();
        if name.to_string_lossy().as_ref() < "0012" {
            std::fs::copy(src.join(&name), m.join(&name)).expect("copy");
        }
    }
    let url = format!("sqlite://{}?mode=rwc", dir.join("old.db").display());
    let old = Db::connect(&url, 1).await.expect("connect");
    sqlx::migrate::Migrator::new(m.as_path())
        .await
        .expect("migrator")
        .run(old.pool())
        .await
        .expect("0001-0011");
    for i in 0..3 {
        sqlx::query("INSERT INTO audit_events (at, username, action, outcome, details) VALUES (?, 'admin', 'OLD', 'OK', ?)")
            .bind(1_000 + i)
            .bind(format!("old {i}"))
            .execute(old.pool())
            .await
            .expect("old row");
    }
    old.close().await;
    let db = Db::open(&url, 1).await.expect("upgrade");
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok, "{v:?}");
    assert_eq!((v.checked, v.unchecked, v.head_seq), (0, 3, 0));
    db.audit(AuditEntry {
        action: "NEW",
        outcome: "OK",
        ..Default::default()
    })
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok, "{v:?}");
    assert_eq!((v.checked, v.unchecked, v.head_seq), (1, 3, 1));
    let old_rows: Vec<Option<String>> =
        sqlx::query_scalar("SELECT row_hash FROM audit_events WHERE action = 'OLD'")
            .fetch_all(db.pool())
            .await
            .expect("q");
    assert!(
        old_rows.iter().all(Option::is_none),
        "old rows are not rewritten"
    );
    // Retention removes old rows without touching the chain's start.
    assert_eq!(db.prune_audit(2_000).await.expect("prune"), 3);
    assert!(db.verify_audit_chain().await.expect("v").ok);
}

/// Retention deletes a verified prefix and anchors verification at the last deleted row.
#[tokio::test]
async fn pruning_keeps_the_chain_verifiable_from_a_checkpoint() {
    use palisade::db::audit::AuditEntry;
    let (db, ids) = chained(3).await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let cut = now_ms();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    for _ in 0..3 {
        db.audit(AuditEntry {
            action: "LATER",
            outcome: "OK",
            ..Default::default()
        })
        .await;
    }
    assert_eq!(db.prune_audit(cut).await.expect("prune"), 3);
    let anchor: (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT anchor_id, anchor_seq FROM audit_chain WHERE id = 1")
            .fetch_one(db.pool())
            .await
            .expect("q");
    assert_eq!(anchor, (Some(ids[2]), Some(3)));
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok, "{v:?}");
    assert_eq!((v.checked, v.unchecked, v.head_seq), (3, 0, 6));
    // Everything old: the head itself becomes the anchor, and new rows chain on.
    assert_eq!(db.prune_audit(now_ms() + 1).await.expect("prune"), 3);
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok && v.checked == 0, "{v:?}");
    db.audit(AuditEntry {
        action: "AFTER",
        outcome: "OK",
        ..Default::default()
    })
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok && v.checked == 1 && v.head_seq == 7, "{v:?}");
    // The anchor cannot be moved back to hide a deleted row.
    run(
        &db,
        "UPDATE audit_chain SET anchor_hash = 'ab' WHERE id = 1",
    )
    .await;
    assert!(!db.verify_audit_chain().await.expect("v").ok);
}

/// A broken row and everything after it survive retention as evidence.
#[tokio::test]
async fn pruning_stops_at_a_broken_row() {
    let (db, ids) = chained(4).await;
    run(
        &db,
        &format!(
            "UPDATE audit_events SET details = 'x' WHERE id = {}",
            ids[1]
        ),
    )
    .await;
    assert_eq!(db.prune_audit(now_ms() + 1).await.expect("prune"), 1);
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM audit_events ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("q");
    assert_eq!(left, ids[1..].to_vec());
    let v = db.verify_audit_chain().await.expect("v");
    assert_eq!(v.first_broken, Some(ids[1]), "{v:?}");
}

/// After a reported break an admin can re-anchor; the rows stay and new ones verify.
#[tokio::test]
async fn reanchor_accepts_a_known_break() {
    use palisade::db::audit::AuditEntry;
    let (db, ids) = chained(4).await;
    run(
        &db,
        &format!("DELETE FROM audit_events WHERE id = {}", ids[1]),
    )
    .await;
    assert!(!db.verify_audit_chain().await.expect("v").ok);
    let a = db.reanchor_audit_chain().await.expect("reanchor");
    assert_eq!(a.seq, 4);
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok && v.checked == 0 && v.unchecked == 3, "{v:?}");
    db.audit(AuditEntry {
        action: "NEXT",
        outcome: "OK",
        ..Default::default()
    })
    .await;
    let v = db.verify_audit_chain().await.expect("v");
    assert!(v.ok && v.checked == 1 && v.head_seq == 5, "{v:?}");
}

#[tokio::test]
async fn extra_signature_sets_ignores_and_false_positives_everywhere() {
    use palisade::db::jobs::{NewJob, Outcome};
    use palisade::db::sigsets::NewSigSet;
    use palisade::db::stats::DetectionFilter;
    use palisade::db::triage::FALSE_POSITIVE;
    for db in databases().await {
        let kind = db.kind();
        let tag = new_id()[..8].to_owned();
        // Sets: create, unique names, on and off, stored and failed, deleted.
        let name = format!("Set {tag}");
        let s = db
            .create_sigset(
                &NewSigSet {
                    name: &name,
                    kind: "ndb",
                    source: "url",
                    url: Some("https://example.com/x.ndb"),
                    pin_sha256: None,
                    enabled: false,
                },
                "boss",
            )
            .await
            .expect("create");
        assert!(!s.enabled && s.content_sha256.is_none(), "{kind:?}");
        let twin = NewSigSet {
            name: &name,
            kind: "ndb",
            source: "upload",
            url: None,
            pin_sha256: None,
            enabled: true,
        };
        assert!(
            db.create_sigset(&twin, "boss").await.is_err(),
            "{kind:?}: names are unique"
        );
        assert!(db.set_sigset_enabled(s.id, true).await.expect("on"));
        db.sigset_stored(s.id, &"a".repeat(64), 120, 3, 1_000)
            .await
            .expect("stored");
        db.sigset_failed(s.id, "HTTP 503", 2_000).await.expect("f1");
        db.sigset_failed(s.id, "HTTP 504", 3_000).await.expect("f2");
        let x = db.sigset(s.id).await.expect("get").expect("some");
        assert!(x.enabled, "{kind:?}");
        assert_eq!(x.content_sha256.as_deref(), Some("a".repeat(64).as_str()));
        assert_eq!((x.content_bytes, x.rules), (Some(120), Some(3)));
        assert_eq!(x.fetched_at, Some(1_000), "{kind:?}: the good copy stays");
        assert_eq!(x.checked_at, Some(3_000));
        assert_eq!(x.error.as_deref(), Some("HTTP 504"));
        assert_eq!(
            x.error_since,
            Some(2_000),
            "{kind:?}: the run of failures began at the first"
        );
        db.sigset_stored(s.id, &"b".repeat(64), 130, 4, 4_000)
            .await
            .expect("stored");
        let x = db.sigset(s.id).await.expect("get").expect("some");
        assert_eq!((x.error, x.error_since), (None, None), "{kind:?}");
        assert!(
            db.list_sigsets()
                .await
                .expect("list")
                .iter()
                .any(|y| y.id == s.id)
        );
        assert!(db.count_sigsets().await.expect("count") >= 1);

        // Ignores: once each, with a reason.
        let rule = format!("Sane.Rule.{tag}");
        assert!(
            db.add_signature_ignore(&rule, Some("noisy"), "boss")
                .await
                .expect("add")
        );
        assert!(
            !db.add_signature_ignore(&rule, None, "boss")
                .await
                .expect("again")
        );
        let i = db.list_signature_ignores().await.expect("ignores");
        let mine = i.iter().find(|g| g.signature == rule).expect("listed");
        assert_eq!(mine.reason.as_deref(), Some("noisy"), "{kind:?}");
        assert_eq!(mine.created_by.as_deref(), Some("boss"));
        assert!(db.remove_signature_ignore(&rule).await.expect("rm"));
        assert!(!db.remove_signature_ignore(&rule).await.expect("rm again"));

        // False positives: three hits of one extra rule, one of a YARA rule, one official.
        let target = format!("/data/{tag}");
        let j = db
            .create_job(NewJob {
                kind: "WATCH",
                target: &target,
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: Some("watcher"),
                transport: "WATCH",
                running: true,
                skip: None,
            })
            .await
            .expect("job");
        let extra = format!("Sane.Phish.{tag}.UNOFFICIAL");
        let yara = format!("YARA.rule_{tag}.UNOFFICIAL");
        let mut det = std::collections::BTreeMap::new();
        for n in 0..3 {
            det.insert(format!("{target}/p{n}"), vec![extra.clone()]);
        }
        det.insert(format!("{target}/y"), vec![yara.clone()]);
        det.insert(format!("{target}/o"), vec![format!("Win.Test.{tag}")]);
        let o = Outcome {
            verdict: "VIRUS_FOUND",
            files_scanned: 5,
            detections: det,
            errors: Vec::new(),
            error_code: None,
            error_message: None,
            sha256: None,
            size_bytes: None,
            hashes: Default::default(),
            happened_at: None,
            ..Default::default()
        };
        assert!(
            db.finish_job_if(&j.id, "RUNNING", &o)
                .await
                .expect("finish")
        );
        let f = DetectionFilter {
            signature: Some(extra.clone()),
            ..Default::default()
        };
        let rows = db.list_detections(&f, 0, 10).await.expect("rows");
        assert_eq!(rows.len(), 3, "{kind:?}");
        assert!(rows.iter().all(|r| r.triage.is_none()));
        let (a, b) = (rows[0].id, rows[1].id);
        let fp = Some(FALSE_POSITIVE);
        let r = db
            .triage_detections(&[a, b, -1], fp, Some("ours"), "op")
            .await
            .expect("fp");
        assert_eq!(
            r.changed,
            [(a, extra.clone()), (b, extra.clone())],
            "{kind:?}: a missing id is left out"
        );
        db.triage_detections(&[b], None, None, "op")
            .await
            .expect("reopen");
        let d = db.detection(a).await.expect("q").expect("a");
        assert_eq!(
            (
                d.triage.as_deref(),
                d.triage_by.as_deref(),
                d.triage_note.as_deref()
            ),
            (fp, Some("op"), Some("ours")),
            "{kind:?}"
        );
        let d = db.detection(b).await.expect("q").expect("b");
        assert_eq!(
            (d.triage, d.triage_by, d.triage_at, d.triage_note.as_deref()),
            (None, None, None, Some("ours")),
            "{kind:?}: the note stays"
        );
        let rows = db.list_detections(&f, 0, 10).await.expect("rows");
        assert_eq!(
            rows.iter()
                .filter(|r| r.triage.as_deref() == Some(FALSE_POSITIVE))
                .count(),
            1
        );

        let counts = db.extra_signature_counts(1000).await.expect("counts");
        let c = counts
            .iter()
            .find(|c| c.signature == extra)
            .expect("extra counted");
        assert_eq!((c.hits, c.false_positives), (3, 1), "{kind:?}");
        assert!(c.last_at > 0);
        let y = counts
            .iter()
            .find(|c| c.signature == yara)
            .expect("yara counted");
        assert_eq!((y.hits, y.false_positives), (1, 0), "{kind:?}");
        assert!(
            !counts.iter().any(|c| c.signature.starts_with("Win.Test.")),
            "{kind:?}: official signatures are not counted"
        );

        assert!(db.delete_sigset(s.id).await.expect("delete"));
        assert!(db.sigset(s.id).await.expect("get").is_none());
    }
}

#[tokio::test]
async fn held_agent_jobs_never_starve_newer_ones_on_every_backend() {
    use palisade::db::jobs::NewJob;
    for db in databases().await {
        let kind = db.kind();
        let (a, _) = db
            .create_agent(&format!("held-{}", &new_id()[..8]), "admin")
            .await
            .expect("agent");
        let mk = |k: &'static str, t: &'static str| NewJob {
            kind: k,
            target: t,
            endpoint_id: None,
            schedule_id: None,
            agent_id: Some(a.id),
            submitted_by: None,
            transport: "UI",
            running: false,
            skip: None,
        };
        // More waiting jobs than one look used to cover: held by kind (in the query) ...
        let mut first = None;
        for _ in 0..600 {
            let j = db.create_job(mk("PATH", "/data")).await.expect("job");
            first.get_or_insert(j.id);
        }
        // ... and by target (page after page).
        for _ in 0..450 {
            db.create_job(mk("HOSTCHECK", "held")).await.expect("job");
        }
        let free = db.create_job(mk("HOSTCHECK", "free")).await.expect("free");
        let hold = |k: &str, t: &str, approved: bool| {
            !approved && (k == "PATH" || (k == "HOSTCHECK" && t == "held"))
        };
        let got = db
            .claim_agent_jobs_where(a.id, 5, &["PATH"], hold)
            .await
            .expect("claim");
        assert_eq!(
            got.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
            vec![free.id.as_str()],
            "{kind:?}: the newer job that needs no approval is not starved"
        );
        // An approved job of a held kind is claimed, oldest first.
        let first = first.expect("first");
        assert!(
            db.set_job_approval(&first, a.id, "{}")
                .await
                .expect("approve")
        );
        let got = db
            .claim_agent_jobs_where(a.id, 5, &["PATH"], hold)
            .await
            .expect("claim");
        assert_eq!(
            got.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
            vec![first.as_str()],
            "{kind:?}"
        );
        // Nothing else is claimable.
        assert!(
            db.claim_agent_jobs_where(a.id, 5, &["PATH"], hold)
                .await
                .expect("claim")
                .is_empty()
        );
        db.close().await;
    }
}

#[tokio::test]
async fn sessions_and_new_detections_per_user() {
    for db in databases().await {
        let kind = db.kind();
        let u = db
            .create_user(
                &format!("s-{}", &new_id()[..12]),
                "x",
                palisade::auth::Role::Operator,
                false,
            )
            .await
            .expect("user");
        let (_, a) = db
            .create_session(&u.id, 60_000, Some("203.0.113.7"), Some("curl/8"))
            .await
            .expect("session");
        db.create_session(&u.id, 60_000, None, None)
            .await
            .expect("session");
        db.create_session(&u.id, -1, None, None)
            .await
            .expect("expired session");
        let list = db.list_user_sessions(&u.id, 60_000).await.expect("list");
        assert_eq!(list.len(), 2, "{kind:?}: expired ones are left out");
        let one = list.iter().find(|s| s.id_hash == a.id_hash).expect("a");
        assert_eq!(one.ip.as_deref(), Some("203.0.113.7"), "{kind:?}");
        let n = db
            .delete_other_sessions(&u.id, &a.id_hash)
            .await
            .expect("others");
        assert_eq!(n, 2, "{kind:?}");

        db.mark_detections_seen(&u.id).await.expect("seen");
        assert_eq!(db.new_detections(&u.id, 5).await.expect("n"), 0, "{kind:?}");
        let job = new_id();
        sqlx::query(db.sql(
            "INSERT INTO scan_jobs (id, kind, target, status, files_scanned, submitted_at) \
             VALUES (?, 'PATH', '/scan', 'FINISHED', 1, ?)",
        ))
        .bind(&job)
        .bind(now_ms())
        .execute(db.pool())
        .await
        .expect("job");
        for i in 0..7 {
            sqlx::query(db.sql(
                "INSERT INTO detections (job_id, found_at, path, signature, kind) VALUES (?, 1, ?, 'Test.New', 'PATH')",
            ))
            .bind(&job)
            .bind(format!("/scan/{i}"))
            .execute(db.pool())
            .await
            .expect("detection");
        }
        assert_eq!(
            db.new_detections(&u.id, 5).await.expect("n"),
            5,
            "{kind:?}: capped"
        );
        db.mark_detections_seen(&u.id).await.expect("seen");
        assert_eq!(db.new_detections(&u.id, 5).await.expect("n"), 0, "{kind:?}");
        sqlx::query(db.sql("DELETE FROM scan_jobs WHERE id = ?"))
            .bind(&job)
            .execute(db.pool())
            .await
            .expect("clean up");
        db.close().await;
    }
}

/// Triage on every backend: repeats, counts per state, and quarantine closing what it moved.
#[tokio::test]
async fn triage_follows_a_file_across_scans() {
    use palisade::db::jobs::{NewJob, Outcome};
    use palisade::db::stats::DetectionFilter;
    use palisade::db::triage::{ACKNOWLEDGED, FALSE_POSITIVE, OPEN, RESOLVED};
    for db in databases().await {
        let kind = db.kind();
        let sig = format!("Win.Triage.{}", new_id());
        let f = DetectionFilter {
            signature: Some(sig.clone()),
            ..Default::default()
        };
        // One scan of /t reporting `path`; returns the new detection.
        let scan = |path: &'static str, sha: Option<&'static str>| {
            let (db, sig, f) = (&db, &sig, &f);
            async move {
                let j = db
                    .create_job(NewJob {
                        kind: "PATH",
                        target: "/t",
                        endpoint_id: None,
                        schedule_id: None,
                        agent_id: None,
                        submitted_by: Some("op"),
                        transport: "UI",
                        running: true,
                        skip: None,
                    })
                    .await
                    .expect("job");
                let mut o = Outcome {
                    verdict: "VIRUS_FOUND",
                    files_scanned: 1,
                    ..Outcome::default()
                };
                o.detections.insert(path.into(), vec![sig.clone()]);
                if let Some(h) = sha {
                    o.hashes.insert(path.into(), h.repeat(64));
                }
                db.finish_job(&j.id, &o).await.expect("finish");
                let id = db.detection_ids(f, 1).await.expect("ids")[0];
                db.detection(id).await.expect("q").expect("row")
            }
        };
        let state = |id: i64| {
            let db = &db;
            async move { db.detection(id).await.expect("q").expect("row").triage }
        };

        // Three nights, then someone looks: the older reports follow, the next one too.
        let (a, b, c) = (
            scan("/t/x", None).await,
            scan("/t/x", None).await,
            scan("/t/x", None).await,
        );
        let other = scan("/t/y", None).await;
        assert!([&a, &b, &c].iter().all(|d| d.triage.is_none()), "{kind:?}");
        let r = db
            .triage_detections(&[b.id], Some(ACKNOWLEDGED), Some("mine"), "op")
            .await
            .expect("ack");
        assert_eq!((r.changed.len(), r.repeats), (1, 1), "{kind:?}");
        assert_eq!(state(a.id).await.as_deref(), Some(ACKNOWLEDGED));
        assert_eq!(
            state(c.id).await,
            None,
            "{kind:?}: a newer report stays open"
        );
        assert_eq!(state(other.id).await, None);
        db.triage_detections(&[c.id], Some(ACKNOWLEDGED), Some("mine"), "op")
            .await
            .expect("ack");
        let d = scan("/t/x", None).await;
        assert_eq!(
            (
                d.triage.as_deref(),
                d.triage_note.as_deref(),
                d.triage_by.as_deref()
            ),
            (Some(ACKNOWLEDGED), Some("mine"), Some("op")),
            "{kind:?}"
        );

        // Resolved and reported again: open.
        db.triage_detections(&[d.id], Some(RESOLVED), None, "op")
            .await
            .expect("resolve");
        let e = scan("/t/x", None).await;
        assert_eq!(e.triage, None, "{kind:?}: it is back");

        // A false positive follows the same contents only.
        let h1 = scan("/t/h", Some("a")).await;
        db.triage_detections(&[h1.id], Some(FALSE_POSITIVE), None, "op")
            .await
            .expect("fp");
        let same = scan("/t/h", Some("a")).await;
        assert_eq!(same.triage.as_deref(), Some(FALSE_POSITIVE), "{kind:?}");
        let new = scan("/t/h", Some("b")).await;
        assert_eq!(new.triage, None, "{kind:?}: other contents, other file");

        let mut counts = db.detection_states(&f).await.expect("counts");
        counts.sort();
        assert_eq!(
            counts,
            [
                (ACKNOWLEDGED.to_owned(), 3),
                (FALSE_POSITIVE.to_owned(), 2),
                (OPEN.to_owned(), 3),
                (RESOLVED.to_owned(), 1),
            ],
            "{kind:?}"
        );
        let open = DetectionFilter {
            state: Some(OPEN.into()),
            ..f.clone()
        };
        assert_eq!(
            db.detection_ids(&open, 10).await.expect("ids"),
            [new.id, e.id, other.id],
            "{kind:?}"
        );
        let before = DetectionFilter {
            upto: Some(e.id),
            ..open
        };
        assert_eq!(
            db.count_detections(&before).await.expect("n"),
            2,
            "{kind:?}"
        );

        // Quarantined: open and acknowledged reports of that path close, marks stay.
        assert_eq!(
            db.resolve_quarantined(Some(9_999_999), "/t/h", "op")
                .await
                .expect("other host"),
            0
        );
        assert_eq!(
            db.resolve_quarantined(None, "/t/h", "op").await.expect("q"),
            1,
            "{kind:?}"
        );
        assert_eq!(state(new.id).await.as_deref(), Some(RESOLVED));
        assert_eq!(state(h1.id).await.as_deref(), Some(FALSE_POSITIVE));
    }
}

/// A database that a newer version upgraded: a clear refusal, and nothing changes.
async fn newer_is_refused(db: &Db, cfg: &palisade::config::Config, back: &str) {
    use palisade::backup::{LAST_VERSION, NewerDatabase, open_db};
    let to = db.latest_migration();
    let (kind, newer) = (db.kind(), to + 1);
    let copy = match kind {
        Kind::MySql => {
            "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) \
             SELECT version + 1, description, installed_on, success, checksum, execution_time \
             FROM (SELECT * FROM _sqlx_migrations) m WHERE version = ?"
        }
        _ => {
            "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) \
             SELECT version + 1, description, installed_on, success, checksum, execution_time \
             FROM _sqlx_migrations WHERE version = ?"
        }
    };
    let n = sqlx::query(db.sql(copy)).bind(to).execute(db.pool()).await;
    assert_eq!(n.expect("newer").rows_affected(), 1);
    for (left, said) in [
        (None, "by a newer Palisade"),
        (Some("9.8.7"), "by Palisade 9.8.7"),
    ] {
        if let Some(v) = left {
            db.set_setting(LAST_VERSION, v, None).await.expect("set");
        }
        let e = open_db(cfg, 1).await.expect_err("refused");
        assert!(e.is::<NewerDatabase>(), "{kind:?}: {e:#}");
        let msg = format!("{e:#}");
        for part in [said, back, &format!("(schema {newer})"), palisade::VERSION] {
            assert!(msg.contains(part), "{kind:?}, {part}: {msg}");
        }
        assert_eq!(db.applied_migration().await.expect("version"), newer);
        let v = db.setting(LAST_VERSION).await.expect("setting");
        assert_eq!(v.as_deref(), left);
    }
}

#[tokio::test]
async fn an_older_version_refuses_a_newer_sqlite_database() {
    use clap::Parser;
    let data = std::env::temp_dir().join(format!("palisade-newer-{}", new_id()));
    std::fs::create_dir_all(&data).expect("dir");
    let dir = data.to_str().expect("path");
    let cfg = palisade::config::Cli::parse_from(["palisade", "--data-dir", dir]).config;
    let db = palisade::backup::open_db(&cfg, 1).await.expect("new");
    newer_is_refused(&db, &cfg, &data.join("backups").display().to_string()).await;
    assert!(!data.join("backups").exists(), "no copy for nothing");
    db.close().await;
    let _ = std::fs::remove_dir_all(&data);
}

/// PostgreSQL, MySQL and MariaDB: Palisade can't back them up, so an upgrade waits for the admin.
#[tokio::test]
async fn a_server_database_is_not_upgraded_without_a_word_from_the_admin() {
    use clap::Parser;
    use palisade::backup::{NoBackup, open_db};
    let _guard = OPEN.lock().await;
    for base in database_urls()
        .into_iter()
        .filter(|u| !u.starts_with("sqlite"))
    {
        // A database of its own, as an older release left it: every migration but the last.
        let name = format!("t_{}", new_id().replace('-', ""));
        let server = Db::connect(&base, 1).await.expect("server");
        let kind = server.kind();
        // No bind parameters here, and the name is made above.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(server.pool())
            .await
            .expect("create");
        let url = format!("{}/{name}", base.rsplit_once('/').expect("a path").0);
        let folder = if base.starts_with("postgres") {
            "postgres"
        } else {
            "mysql"
        };
        let old = Db::connect(&url, 1).await.expect("old");
        let to = old.latest_migration();
        let dir = std::env::temp_dir().join(format!("palisade-older-{}", new_id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let all =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("migrations/{folder}"));
        for e in std::fs::read_dir(all).expect("read") {
            let e = e.expect("entry");
            if !e
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{to:04}"))
            {
                std::fs::copy(e.path(), dir.join(e.file_name())).expect("copy");
            }
        }
        sqlx::migrate::Migrator::new(dir.as_path())
            .await
            .expect("migrator")
            .run(old.pool())
            .await
            .expect("older schema");
        let from = old.applied_migration().await.expect("version");
        assert!(from < to, "{kind:?}");

        let data = dir.join("data");
        std::fs::create_dir(&data).expect("data");
        let mut cfg = palisade::config::Cli::parse_from([
            "palisade",
            "--data-dir",
            data.to_str().expect("path"),
            "--database-url",
            &url,
        ])
        .config;
        for wrong in [None, Some(from), Some(to + 1)] {
            cfg.migrate_without_backup = wrong;
            let e = open_db(&cfg, 1).await.expect_err("refused");
            assert!(e.is::<NoBackup>(), "{kind:?} {wrong:?}: {e:#}");
            let msg = format!("{e:#}");
            assert!(
                msg.contains(&format!("MIGRATE_WITHOUT_BACKUP={to}")),
                "{msg}"
            );
            assert_eq!(old.applied_migration().await.expect("version"), from);
        }
        cfg.migrate_without_backup = Some(to);
        let db = open_db(&cfg, 1).await.expect("the right number");
        assert_eq!(db.applied_migration().await.expect("version"), to);
        db.close().await;
        // Nothing is pending now, so a leftover number does no harm and none is needed.
        cfg.migrate_without_backup = None;
        open_db(&cfg, 1).await.expect("up to date").close().await;
        newer_is_refused(&old, &cfg, "your own backup").await;

        old.close().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
            .execute(server.pool())
            .await
            .expect("drop");
    }
}

#[tokio::test]
async fn crowdsec_machines_belong_to_one_host_everywhere() {
    for db in databases().await {
        let kind = db.kind();
        let (m, n) = (new_id(), new_id());
        let (a, _) = db.create_agent(&n, "t").await.expect("agent");
        let host = db.host_id(Some(a.id), &n).await.expect("id");
        let here = db.host_id(None, "here").await.expect("id");
        let up = m.to_uppercase();
        for (machine, id) in [(&m, &here), (&m, &host), (&up, &here)] {
            db.set_crowdsec_host(machine, Some(id), "t")
                .await
                .expect("link");
        }
        let l = db.crowdsec_hosts().await.expect("q");
        assert_eq!((l[&m], l[&up]), (Some(a.id), None), "{kind:?}");
        db.set_crowdsec_host(&up, None, "t").await.expect("unlink");
        db.delete_agent(a.id).await.expect("delete");
        let l = db.crowdsec_hosts().await.expect("q");
        assert!(!l.contains_key(&m) && !l.contains_key(&up), "{kind:?}");
    }
}
