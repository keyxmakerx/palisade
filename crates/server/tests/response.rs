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
    assert_eq!(engine::breaker_until(&st).await, 0);
}

#[tokio::test]
async fn live_respects_the_breaker_and_off_records_nothing() {
    let st = state().await;
    let mut cfg = engine::config(&st).await;
    cfg.mode = Mode::Live;
    engine::save(&st, &cfg, None).await.expect("save");
    engine::set_breaker(&st, palisade::db::now_ms() + 60_000, None).await;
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
