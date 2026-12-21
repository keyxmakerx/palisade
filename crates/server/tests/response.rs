//! The response engine (W14): simulate is the default and blocks nothing,
//! guards turn protected addresses into the button, caps hold, and undo works.

use std::net::IpAddr;
use std::sync::Arc;

use clap::Parser;
use palisade::app::AppState;
use palisade::config::Cli;
use palisade::db::Db;
use palisade::response::{self as engine, Act, Mode, Source, Trip};

async fn state() -> Arc<AppState> {
    let cli = Cli::parse_from([
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--scan-roots",
        "/tmp",
    ]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    Arc::new(AppState::new(cli.config.clone(), db))
}

fn trip(ip: &str, tier: u8, decoy: Option<&str>) -> Trip {
    Trip {
        source: if decoy.is_some() {
            Source::Decoy
        } else {
            Source::Honeytoken
        },
        source_id: palisade::db::new_id(),
        decoy_id: decoy.map(str::to_owned),
        agent_id: None,
        label: "test trip".into(),
        ip: ip.parse::<IpAddr>().expect("ip"),
        tier,
    }
}

async fn decide(st: &Arc<AppState>, t: Trip) -> palisade::db::response::Decision {
    let id = engine::process(st, t).await.expect("a decision");
    st.db.decision(&id).await.expect("q").expect("row")
}

#[tokio::test]
async fn simulate_is_the_default_and_blocks_nothing() {
    let st = state().await;
    let cfg = engine::config(&st).await;
    assert_eq!(cfg.mode, Mode::Simulate);
    assert_eq!((cfg.tier1, cfg.tier2), (Act::Local, Act::Alert));
    assert!(cfg.can_go_live(palisade::db::now_ms()).is_err());

    let d = decide(&st, trip("203.0.113.10", 1, None)).await;
    assert_eq!(d.outcome, "simulated");
    assert_eq!((d.action.as_str(), d.secs), ("local", 4 * 3600));
    assert_eq!(d.via.as_deref(), Some("nft"));
    assert!(d.active(palisade::db::now_ms()));
    // The same address again is not decided twice.
    assert!(
        engine::process(&st, trip("203.0.113.10", 1, None))
            .await
            .is_none()
    );

    // Tier 2 follows the default policy: alert only, no block.
    let d = decide(&st, trip("203.0.113.11", 2, None)).await;
    assert_eq!((d.outcome.as_str(), d.secs), ("alert", 0));
    // Tier 3 is never recorded.
    assert!(
        engine::process(&st, trip("203.0.113.12", 3, None))
            .await
            .is_none()
    );

    // Undo marks a would-be block undone.
    let d = st
        .db
        .recent_decisions(10)
        .await
        .expect("list")
        .into_iter()
        .find(|d| d.outcome == "simulated")
        .expect("simulated");
    let m = engine::undo(&st, &d, "admin").await.expect("undo");
    assert!(m.contains("would-be"));
    let again = st.db.decision(&d.id).await.expect("q").expect("row");
    assert!(again.undone_at.is_some());
    assert!(engine::undo(&st, &again, "admin").await.is_err());
}

#[tokio::test]
async fn protected_addresses_get_the_button() {
    let st = state().await;
    let d = decide(&st, trip("192.168.1.50", 1, None)).await;
    assert_eq!(
        (d.outcome.as_str(), d.action.as_str()),
        ("refused", "button")
    );
    assert!(d.reason.as_deref().unwrap_or_default().contains("private"));

    st.db
        .add_protected("198.51.100.0/24", "office", "admin", None)
        .await
        .expect("protect");
    let d = decide(&st, trip("198.51.100.9", 1, None)).await;
    assert_eq!(d.outcome, "refused");
    assert!(d.reason.as_deref().unwrap_or_default().contains("office"));

    // An expired entry no longer protects.
    st.db
        .add_protected("192.0.2.0/24", "old", "admin", Some(1))
        .await
        .expect("protect");
    assert_eq!(
        decide(&st, trip("192.0.2.9", 1, None)).await.outcome,
        "simulated"
    );

    // With private sources allowed, the same kind of address is simulated.
    let mut cfg = engine::config(&st).await;
    cfg.private_ok = true;
    engine::save(&st, &cfg, None).await.expect("save");
    assert_eq!(
        decide(&st, trip("10.9.9.9", 1, None)).await.outcome,
        "simulated"
    );
}

#[tokio::test]
async fn caps_hold_per_decoy_and_per_minute() {
    let st = state().await;
    for i in 0..engine::PER_MINUTE {
        let d = decide(&st, trip(&format!("203.0.113.{}", 100 + i), 1, Some("d1"))).await;
        assert_eq!(d.outcome, "simulated", "trip {i}");
    }
    let d = decide(&st, trip("203.0.113.200", 1, Some("d1"))).await;
    assert_eq!(
        (d.outcome.as_str(), d.action.as_str()),
        ("capped", "button")
    );
    assert!(
        d.reason
            .as_deref()
            .unwrap_or_default()
            .contains("would pause")
    );
    // Simulate never trips the real breaker.
    assert_eq!(engine::breaker_until(&st).await, Ok(0));
}

#[tokio::test]
async fn live_respects_the_breaker_and_off_records_nothing() {
    let st = state().await;
    let mut cfg = engine::config(&st).await;
    cfg.mode = Mode::Live;
    engine::save(&st, &cfg, None).await.expect("save");
    engine::set_breaker(&st, palisade::db::now_ms() + 60_000, None)
        .await
        .expect("breaker");
    let d = decide(&st, trip("203.0.113.40", 1, None)).await;
    assert_eq!(d.outcome, "capped");
    assert!(d.reason.as_deref().unwrap_or_default().contains("breaker"));

    cfg.mode = Mode::Off;
    engine::save(&st, &cfg, None).await.expect("save");
    assert!(
        engine::process(&st, trip("203.0.113.41", 1, None))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn fleet_falls_back_to_this_server_without_crowdsec_writes() {
    let st = state().await;
    let mut cfg = engine::config(&st).await;
    cfg.tier1 = Act::Fleet;
    engine::save(&st, &cfg, None).await.expect("save");
    let d = decide(&st, trip("203.0.113.60", 1, None)).await;
    assert_eq!((d.planned.as_str(), d.action.as_str()), ("fleet", "local"));
    assert!(d.reason.as_deref().unwrap_or_default().contains("CrowdSec"));
}

#[tokio::test]
async fn a_bad_stored_state_falls_back_to_simulate() {
    let st = state().await;
    st.db
        .set_response_state("config", "{not json", None)
        .await
        .expect("set");
    assert_eq!(engine::config(&st).await.mode, Mode::Simulate);
    let raw =
        r#"{"mode":"live","simulate_since":0,"tier1":"fleet","tier2":"fleet","ceiling":99999999}"#;
    st.db
        .set_response_state("config", raw, None)
        .await
        .expect("set");
    let c = engine::config(&st).await;
    assert_eq!((c.tier2, c.ceiling), (Act::Local, engine::LADDER[2]));
}

// ---- per-agent blocks, the drift check and /64 ----

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade::agent::autoblock::{Autoblock, BlockList};
use palisade::banset::{BanError, Change, Held, Listing, Net, Sets};
use palisade::db::response::NewDecision;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Host {
    app: axum::Router,
    id: i64,
    token: String,
}

async fn host(st: &Arc<AppState>, name: &str) -> Host {
    let (a, token) = st.db.create_agent(name, "admin").await.expect("agent");
    Host {
        app: palisade::app::router(st.clone(), &st.cfg),
        id: a.id,
        token,
    }
}

impl Host {
    /// One poll as an agent whose AUTOBLOCK report is `report`; the list it got, if any.
    async fn poll(&self, report: Option<Value>) -> Option<BlockList> {
        let mut body = json!({"protocol": 2, "version": "t", "slots": 1, "free": 0});
        if let Some(r) = report {
            body["autoblock"] = r;
        }
        let r = self
            .app
            .clone()
            .oneshot(
                Request::post("/agent/v1/poll")
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [198, 51, 100, 200],
                        4000,
                    ))))
                    .body(Body::from(body.to_string()))
                    .expect("req"),
            )
            .await
            .expect("poll");
        assert_eq!(r.status(), StatusCode::OK);
        let b = axum::body::to_bytes(r.into_body(), 1 << 20)
            .await
            .expect("body");
        let v: Value = serde_json::from_slice(&b).expect("json");
        v.get("blocks")
            .map(|l| serde_json::from_value(l.clone()).expect("list"))
    }
}

async fn go_live(st: &AppState, tier1: Act) {
    let mut cfg = engine::config(st).await;
    cfg.mode = Mode::Live;
    cfg.tier1 = tier1;
    engine::save(st, &cfg, None).await.expect("save");
}

fn nets(l: &Option<BlockList>) -> Vec<String> {
    l.as_ref()
        .map(|l| l.blocks.iter().map(|b| b.net.clone()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn blocks_reach_only_hosts_that_opted_in() {
    let st = state().await;
    let (fleet, local, off) = (
        host(&st, "fleet-host").await,
        host(&st, "local-host").await,
        host(&st, "off-host").await,
    );
    let (f, l) = (json!({"mode": "fleet"}), json!({"mode": "local"}));
    // The first poll says what the host accepts and gets the (empty) list.
    assert!(fleet.poll(Some(f.clone())).await.is_some());
    assert!(local.poll(Some(l.clone())).await.is_some());
    assert!(off.poll(None).await.is_none());
    let mode = |id| {
        let st = st.clone();
        async move { st.db.agent(id).await.expect("q").expect("a").autoblock }
    };
    assert_eq!(mode(fleet.id).await, Autoblock::Fleet);
    assert_eq!(mode(off.id).await, Autoblock::Off);

    // Simulate sends nothing, even with every host opted in.
    let mut cfg = engine::config(&st).await;
    cfg.tier1 = Act::Fleet;
    engine::save(&st, &cfg, None).await.expect("save");
    let d = decide(&st, trip("203.0.113.70", 1, None)).await;
    assert_eq!(
        (d.outcome.as_str(), d.action.as_str()),
        ("simulated", "fleet")
    );
    assert!(nets(&fleet.poll(Some(f.clone())).await).is_empty());

    // Live and fleet-wide: this server has no ban unit here, the opted-in host still gets it.
    go_live(&st, Act::Fleet).await;
    let d = decide(&st, trip("2001:db8:7:8::9", 1, None)).await;
    assert_eq!(d.outcome, "applied", "{:?}", d.reason);
    assert_eq!(d.scope.as_deref(), Some("2001:db8:7:8::/64"));
    let got = fleet.poll(Some(f.clone())).await;
    assert_eq!(nets(&got), ["2001:db8:7:8::/64"]);
    let secs = got.as_ref().expect("list").blocks[0].secs;
    assert!((4 * 3600 - 60..=4 * 3600).contains(&secs), "{secs}");
    assert!(nets(&local.poll(Some(l.clone())).await).is_empty());
    assert!(off.poll(None).await.is_none());

    // A trip of a decoy on the local host goes to that host too.
    let mut t = trip("203.0.113.71", 1, None);
    t.agent_id = Some(local.id);
    let own = decide(&st, t).await;
    assert_eq!(nets(&local.poll(Some(l.clone())).await), ["203.0.113.71"]);
    let got = fleet.poll(Some(f.clone())).await.expect("list");
    assert_eq!(got.blocks.len(), 2);
    // A list the agent already has is not sent again.
    let has = json!({"mode": "fleet", "list": got.id});
    assert!(fleet.poll(Some(has.clone())).await.is_none());

    // Undone or turned off on the host: it is out of the list.
    st.db.undo_decision(&own.id, "admin").await.expect("undo");
    assert_eq!(nets(&fleet.poll(Some(has)).await), ["2001:db8:7:8::/64"]);
    assert!(fleet.poll(None).await.is_none());
    assert_eq!(mode(fleet.id).await, Autoblock::Off);
}

#[tokio::test]
async fn without_a_taker_a_failed_block_stays_failed() {
    let st = state().await;
    let h = host(&st, "quiet").await;
    h.poll(None).await;
    go_live(&st, Act::Fleet).await;
    let d = decide(&st, trip("203.0.113.80", 1, None)).await;
    assert_eq!((d.outcome.as_str(), d.action.as_str()), ("failed", "local"));
    assert!(
        d.reason
            .as_deref()
            .unwrap_or_default()
            .contains("AUTOBLOCK=fleet")
    );
}

#[tokio::test]
async fn an_ipv6_block_covers_the_64_and_its_guards() {
    let st = state().await;
    let d = decide(&st, trip("2001:db8:5:5::1", 1, None)).await;
    assert_eq!(d.ip, "2001:db8:5:5::1", "the address seen is kept");
    assert_eq!(d.scope.as_deref(), Some("2001:db8:5:5::/64"));
    assert_eq!(d.net().expect("net").to_string(), "2001:db8:5:5::/64");
    // Another address of the same /64 is the same source.
    assert!(
        engine::process(&st, trip("2001:db8:5:5:ffff::2", 1, None))
            .await
            .is_none()
    );
    // One protected address anywhere in the /64 protects all of it.
    st.db
        .add_protected("2001:db8:6:6::1", "laptop", "admin", None)
        .await
        .expect("protect");
    st.db
        .add_protected("2001:db8:f000::/36", "office", "admin", None)
        .await
        .expect("protect");
    for a in [
        "2001:db8:6:6:abcd::2",
        "2001:db8:f123::1",
        "64:ff9b::cb00:7105",
    ] {
        let d = decide(&st, trip(a, 1, None)).await;
        assert_eq!(d.outcome, "refused", "{a}");
    }
    let d = decide(&st, trip("2001:db8:6:7::2", 1, None)).await;
    assert_eq!(d.outcome, "simulated");
    // IPv4 stays one address, with no separate scope.
    assert_eq!(decide(&st, trip("203.0.113.90", 1, None)).await.scope, None);
}

/// This server's sets, in memory.
#[derive(Default)]
struct Kernel(std::sync::Mutex<Vec<Held>>);

impl Sets for Kernel {
    async fn change(&self, changes: &[Change]) -> Result<Listing, BanError> {
        let mut g = self.0.lock().expect("lock");
        for c in changes {
            g.retain(|h| h.net != c.net);
            if c.secs > 0 {
                g.push(Held {
                    net: c.net,
                    left: Some(c.secs),
                });
            }
        }
        Ok(Listing {
            rules_ok: true,
            held: g.clone(),
        })
    }
}

#[tokio::test]
async fn this_servers_sets_follow_the_records() {
    let st = state().await;
    let add = |ip: &'static str, mode: &'static str, outcome: &'static str, via: &'static str| {
        let st = st.clone();
        async move {
            st.db
                .add_decision(NewDecision {
                    source: "honeytoken",
                    ip,
                    tier: 1,
                    planned: "local",
                    action: "local",
                    mode,
                    outcome,
                    secs: 3600,
                    via: Some(via),
                    ..Default::default()
                })
                .await
                .expect("add")
        }
    };
    let undo = add("203.0.113.1", "live", "applied", "nft").await;
    add("203.0.113.2", "manual", "applied", "nft+crowdsec").await;
    add("203.0.113.3", "manual", "applied", "crowdsec").await;
    add("203.0.113.4", "simulate", "simulated", "nft").await;
    let k = Kernel::default();
    let held = |k: &Kernel| {
        let mut v: Vec<String> =
            k.0.lock()
                .expect("lock")
                .iter()
                .map(|h| h.net.to_string())
                .collect();
        v.sort();
        v
    };
    // As after a reboot: both blocks made here come back, nothing else does.
    let d = engine::check_here(&st, &k).await.expect("checked");
    assert_eq!(d.missing.len(), 2);
    assert_eq!(held(&k), ["203.0.113.1", "203.0.113.2"]);
    assert!(engine::check_here(&st, &k).await.expect("again").is_empty());
    // Something with no record is lifted, and so is an undone block.
    k.0.lock().expect("lock").push(Held {
        net: Net::parse("203.0.113.66").expect("net"),
        left: Some(5000),
    });
    st.db.undo_decision(&undo, "admin").await.expect("undo");
    let d = engine::check_here(&st, &k).await.expect("checked");
    assert_eq!(d.extra.len(), 2);
    assert_eq!(held(&k), ["203.0.113.2"]);
    let here = st.response.here().expect("here");
    assert_eq!((here.held, here.error), (1, None));
}

#[tokio::test]
async fn an_unreadable_record_lifts_nothing() {
    let st = state().await;
    let k = Kernel::default();
    k.0.lock().expect("lock").push(Held {
        net: Net::parse("203.0.113.1").expect("net"),
        left: Some(5000),
    });
    st.db.pool().close().await;
    assert!(engine::check_here(&st, &k).await.is_none());
    assert_eq!(k.0.lock().expect("lock").len(), 1);
}

async fn sql(st: &AppState, q: &'static str) {
    sqlx::query(q).execute(st.db.pool()).await.expect(q);
}

#[tokio::test]
async fn a_guard_that_cannot_be_read_blocks_nothing() {
    for (i, (what, q)) in [
        (
            "protected list",
            "ALTER TABLE response_protected RENAME TO gone",
        ),
        ("agents", "ALTER TABLE agents RENAME TO gone"),
        (
            "decoy services",
            "ALTER TABLE decoy_services RENAME TO gone",
        ),
        ("admins", "ALTER TABLE sessions RENAME TO gone"),
        ("policy", "ALTER TABLE response_state RENAME TO gone"),
        // An entry that can't be understood may be the one that matters.
        (
            "protected list",
            "INSERT INTO response_protected (id, cidr, note, created_at) VALUES ('x', 'nonsense', 'n', 1)",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let st = state().await;
        engine::config(&st).await;
        sql(&st, q).await;
        let d = decide(&st, trip(&format!("203.0.113.{}", 70 + i), 1, None)).await;
        assert_eq!(
            (d.outcome.as_str(), d.action.as_str(), d.secs),
            ("refused", "button", 0),
            "{q}"
        );
        let why = d.reason.unwrap_or_default();
        assert!(why.contains(what) && why.contains("could not be read"), "{why}");
    }

    // The breaker only counts in live mode.
    let st = state().await;
    let mut cfg = engine::config(&st).await;
    cfg.mode = Mode::Live;
    engine::save(&st, &cfg, None).await.expect("save");
    st.db
        .set_response_state("breaker", "damaged", None)
        .await
        .expect("set");
    let d = decide(&st, trip("203.0.113.90", 1, None)).await;
    assert_eq!(
        (d.outcome.as_str(), d.action.as_str()),
        ("refused", "button")
    );
    assert!(d.reason.unwrap_or_default().contains("breaker"));
}

/// The test host has no ban unit, so lifting an nftables block always fails here.
#[tokio::test]
async fn a_failed_undo_leaves_the_block_in_force() {
    let st = state().await;
    let id = st
        .db
        .add_decision(palisade::db::response::NewDecision {
            source: "decoy",
            ip: "203.0.113.30",
            tier: 1,
            planned: "local",
            action: "local",
            mode: "live",
            outcome: "applied",
            secs: 3600,
            via: Some("nft"),
            ..Default::default()
        })
        .await
        .expect("add");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    let e = engine::undo(&st, &d, "admin").await.expect_err("no unit");
    assert!(e.contains("still in force"), "{e}");
    let (n, problems) = engine::panic(&st, "admin").await;
    assert_eq!((n, problems.len()), (0, 1), "{problems:?}");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert!(d.active(palisade::db::now_ms()), "undo can be tried again");

    // Blocks that can't be listed are a problem, not "nothing to lift".
    sql(&st, "ALTER TABLE response_decisions RENAME TO gone").await;
    let (n, problems) = engine::panic(&st, "admin").await;
    assert_eq!((n, problems.len()), (0, 1));
}

/// The caller read the block before it went fleet-wide; CrowdSec is not set up
/// here, so a lift that tries it fails.
#[tokio::test]
async fn undo_lifts_what_the_block_covers_now() {
    let st = state().await;
    let id = st
        .db
        .add_decision(palisade::db::response::NewDecision {
            source: "decoy",
            ip: "203.0.113.31",
            tier: 1,
            planned: "local",
            action: "local",
            mode: "live",
            outcome: "applied",
            secs: 3600,
            ..Default::default()
        })
        .await
        .expect("add");
    let before = st.db.decision(&id).await.expect("q").expect("row");
    let wide = st.db.widen_decision(&id, Some("crowdsec")).await;
    assert!(wide.expect("widen"));
    let e = engine::undo(&st, &before, "admin")
        .await
        .expect_err("CrowdSec is part of it");
    assert!(e.contains("CrowdSec:"), "{e}");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert!(d.undone_at.is_none());
}

#[tokio::test]
async fn many_alerts_do_not_hide_the_blocks_the_caps_count() {
    let st = state().await;
    let now = palisade::db::now_ms();
    decide(&st, trip("203.0.113.20", 1, None)).await;
    sql(
        &st,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000) \
         INSERT INTO response_decisions (id, at, source, ip, tier, planned, action, mode, outcome, secs) \
         SELECT 'a' || i, 9000000000000, 'decoy', '203.0.113.21', 2, 'alert', 'alert', 'simulate', 'alert', 0 FROM n",
    )
    .await;
    let l = st.db.blocks_since(now - 60_000).await.expect("list");
    assert_eq!(l.len(), 1);
}

#[tokio::test]
async fn a_planted_credential_takes_a_local_block_fleet_wide() {
    let st = state().await;
    let fleet = host(&st, "fleet-host").await;
    let local = host(&st, "local-host").await;
    let (f, l) = (json!({"mode": "fleet"}), json!({"mode": "local"}));
    fleet.poll(Some(f.clone())).await;
    local.poll(Some(l.clone())).await;
    let mut cfg = engine::config(&st).await;
    cfg.mode = Mode::Live;
    (cfg.tier1, cfg.tier2) = (Act::Fleet, Act::Local);
    engine::save(&st, &cfg, None).await.expect("save");

    // Bait fetched on one host: blocked there only.
    let mut t = trip("203.0.113.40", 2, None);
    t.agent_id = Some(local.id);
    let base = decide(&st, t).await;
    assert_eq!(
        (base.outcome.as_str(), base.action.as_str()),
        ("applied", "local")
    );
    assert!(nets(&fleet.poll(Some(f.clone())).await).is_empty());

    // A planted credential from the same address: the same block, now everywhere.
    let d = decide(&st, trip("203.0.113.40", 1, None)).await;
    assert_eq!(
        (d.outcome.as_str(), d.secs),
        ("widened", 0),
        "{:?}",
        d.reason
    );
    assert!(!d.active(palisade::db::now_ms()), "the block has one undo");
    let b = st.db.decision(&base.id).await.expect("q").expect("row");
    assert_eq!(
        (b.action.as_str(), b.expires_at),
        ("fleet", base.expires_at)
    );
    assert_eq!(nets(&fleet.poll(Some(f.clone())).await), ["203.0.113.40"]);
    assert_eq!(nets(&local.poll(Some(l.clone())).await), ["203.0.113.40"]);

    // Undone, it is gone everywhere.
    engine::undo(&st, &b, "admin").await.expect("undo");
    assert!(nets(&fleet.poll(Some(f)).await).is_empty());
    assert!(nets(&local.poll(Some(l)).await).is_empty());
}

#[tokio::test]
async fn extending_a_block_keeps_the_guards_caps_and_ladder() {
    let st = state().await;
    let fleet = host(&st, "fleet-host").await;
    fleet.poll(Some(json!({"mode": "fleet"}))).await;
    let mut cfg = engine::config(&st).await;
    (cfg.tier1, cfg.tier2) = (Act::Fleet, Act::Local);
    engine::save(&st, &cfg, None).await.expect("save");
    let base = decide(&st, trip("203.0.113.41", 2, None)).await;
    let guarded = decide(&st, trip("203.0.113.42", 2, None)).await;

    // An address protected since then is not sent out.
    st.db
        .add_protected("203.0.113.42", "laptop", "admin", None)
        .await
        .expect("protect");
    let d = decide(&st, trip("203.0.113.42", 1, None)).await;
    assert_eq!(d.outcome, "refused");
    let g = st.db.decision(&guarded.id).await.expect("q").expect("row");
    assert_eq!(g.action, "local");

    // Simulate records it the same way.
    let d = decide(&st, trip("203.0.113.41", 1, None)).await;
    assert_eq!(
        (d.outcome.as_str(), d.mode.as_str()),
        ("widened", "simulate")
    );

    // Once the block has run out, the next one is a second offence, not a third.
    sqlx::query("UPDATE response_decisions SET expires_at = 1 WHERE id = ?")
        .bind(&base.id)
        .execute(st.db.pool())
        .await
        .expect("expire");
    let next = Arc::new(AppState::new(st.cfg.clone(), st.db.clone()));
    let d = decide(&next, trip("203.0.113.41", 1, None)).await;
    assert_eq!(
        (d.outcome.as_str(), d.secs),
        ("simulated", engine::LADDER[1])
    );

    // Two blocks, one extension and one repeat so far: the extension counts toward the cap.
    for i in 0..engine::PER_MINUTE - 4 {
        let ip = format!("198.51.100.{}", i + 1);
        assert_eq!(decide(&next, trip(&ip, 2, None)).await.outcome, "simulated");
    }
    let d = decide(&next, trip("198.51.100.1", 1, None)).await;
    assert_eq!(d.outcome, "capped");
}

#[tokio::test]
async fn undo_the_last_hour_covers_blocks_extended_in_it() {
    let st = state().await;
    let fleet = host(&st, "fleet-host").await;
    let f = json!({"mode": "fleet"});
    fleet.poll(Some(f.clone())).await;
    let mut cfg = engine::config(&st).await;
    (cfg.mode, cfg.tier1) = (Mode::Live, Act::Fleet);
    engine::save(&st, &cfg, None).await.expect("save");
    let mut ids = Vec::new();
    // An engine block, an admin's own ban, and an old block that nothing extends.
    for (ip, mode, action) in [
        ("2001:db8:4:4::1", "live", "local"),
        ("203.0.113.61", "manual", "button"),
        ("203.0.113.62", "live", "local"),
    ] {
        let scope = Net::scope(ip.parse().expect("ip")).to_string();
        let id = st
            .db
            .add_decision(NewDecision {
                source: "decoy",
                ip,
                tier: 2,
                planned: action,
                action,
                mode,
                outcome: "applied",
                secs: 4 * 3600,
                scope: scope.contains('/').then_some(scope.as_str()),
                ..Default::default()
            })
            .await
            .expect("add");
        sqlx::query("UPDATE response_decisions SET at = at - 7200000 WHERE id = ?")
            .bind(&id)
            .execute(st.db.pool())
            .await
            .expect("age");
        ids.push(id);
    }
    // Another address of the same /64, and the address the admin banned.
    for ip in ["2001:db8:4:4::2", "203.0.113.61"] {
        let d = decide(&st, trip(ip, 1, None)).await;
        assert_eq!(d.outcome, "widened", "{:?}", d.reason);
    }
    assert_eq!(nets(&fleet.poll(Some(f.clone())).await).len(), 2);

    assert_eq!(engine::panic(&st, "admin").await, (2, Vec::new()));
    assert!(nets(&fleet.poll(Some(f)).await).is_empty());
    let mut active = Vec::new();
    for id in &ids {
        let d = st.db.decision(id).await.expect("q").expect("row");
        active.push(d.active(palisade::db::now_ms()));
    }
    assert_eq!(active, [false, false, true]);
}
