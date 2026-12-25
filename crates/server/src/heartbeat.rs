//! Outbound dead-man heartbeat: while Palisade is healthy it calls HEARTBEAT_URL every
//! HEARTBEAT_INTERVAL_MINUTES, so an outside monitor (Healthchecks.io, an Uptime Kuma
//! push monitor, or any push monitor that takes a plain GET) alerts when the calls stop:
//! when the container dies, or when protection is broken. Health alerts can't do that,
//! since they only fire while Palisade is alive.
//!
//! Healthy means the protection headline is "Protected" or "Warnings": something is
//! scheduled or watched and no check fails (clamd unreachable, signatures stale past
//! the limit, a schedule that stopped running). While unhealthy no call is made.
//!
//! The URL holds the monitor's secret, so it is never logged or shown; only its host.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::app::AppState;
use crate::config::Config;
use crate::health::Headline;
use crate::webhook::{Format, Policy, Target};

/// What the Integrations page shows.
#[derive(Debug, Clone, Default)]
pub struct Status {
    /// The monitor's host; empty when HEARTBEAT_URL is unset.
    pub host: String,
    pub interval_min: u32,
    pub last_ok: Option<i64>,
    /// Why the last beat was not sent or failed, or None after a good one.
    pub last_problem: Option<String>,
}

#[derive(Default)]
pub struct State(Mutex<Status>);

impl State {
    pub fn status(&self) -> Status {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn set(&self, f: impl FnOnce(&mut Status)) {
        if let Ok(mut g) = self.0.lock() {
            f(&mut g);
        }
    }
}

/// The heartbeat destination, or None when HEARTBEAT_URL and HEARTBEAT_URL_FILE are unset.
pub fn target(cfg: &Config) -> anyhow::Result<Option<Target>> {
    let raw = match &cfg.heartbeat_url_file {
        Some(p) => crate::config::read_setting_file("HEARTBEAT_URL_FILE", p)?,
        None => cfg.heartbeat_url.clone().unwrap_or_default(),
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    // The same address policy as webhooks: a monitor on the LAN needs WEBHOOK_ALLOW_PRIVATE or WEBHOOK_ALLOWED_CIDRS.
    let policy = Policy::from_config(cfg)?;
    Target::build(Some(Format::Json), raw, None, policy)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("HEARTBEAT_URL: {e}"))
}

/// Whether a headline counts as healthy enough to beat.
pub fn healthy(h: Headline) -> bool {
    matches!(h, Headline::Protected | Headline::Warnings)
}

/// One beat: evaluate health, then call the monitor if healthy. Ok(true) when a call was made.
pub async fn beat(st: &AppState, t: &Target) -> Result<bool, String> {
    let report = crate::health::evaluate(st).await;
    if !healthy(report.headline) {
        let why = match report.problems().first() {
            Some(c) => format!("not healthy: {}", c.reason),
            None => "not healthy: nothing is scheduled or watched".to_owned(),
        };
        return Err(why);
    }
    t.ping().await.map(|_| true)
}

/// Beat every HEARTBEAT_INTERVAL_MINUTES, starting a minute after start so clamd can answer first.
pub fn spawn(st: Arc<AppState>) {
    let mut t = match target(&st.cfg) {
        Ok(Some(t)) => t,
        Ok(None) => return,
        // preflight already refused a bad URL; this only covers a file that changed since.
        Err(e) => {
            tracing::error!(event = "heartbeat.config", error = %e, "heartbeat off");
            return;
        }
    };
    t.follow(st.notifier.policy());
    let minutes = st.cfg.heartbeat_interval_minutes.clamp(1, 1440);
    st.heartbeat.set(|s| {
        s.host = t.host();
        s.interval_min = minutes;
    });
    tracing::info!(event = "heartbeat.on", host = %t.host(), minutes, "heartbeat on");
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(u64::from(minutes) * 60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut was_ok = true;
        loop {
            tick.tick().await;
            let r = beat(&st, &t).await;
            let now = crate::db::now_ms();
            match &r {
                Ok(_) => {
                    if !was_ok {
                        tracing::info!(event = "heartbeat.resumed", host = %t.host(), "heartbeat sent again");
                    }
                    st.heartbeat.set(|s| {
                        s.last_ok = Some(now);
                        s.last_problem = None;
                    });
                }
                Err(e) => {
                    if was_ok {
                        tracing::warn!(event = "heartbeat.held", host = %t.host(), reason = %e, "heartbeat not sent; the monitor alerts when beats stop");
                    }
                    st.heartbeat.set(|s| s.last_problem = Some(e.clone()));
                }
            }
            was_ok = r.is_ok();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn cfg(args: &[&str]) -> Config {
        let mut v = vec!["palisade"];
        v.extend_from_slice(args);
        crate::config::Cli::parse_from(v).config
    }

    #[test]
    fn url_is_checked_and_never_quoted() {
        assert!(target(&cfg(&[])).expect("ok").is_none());
        let t = target(&cfg(&[
            "--heartbeat-url",
            "https://hc-ping.com/0b6a-secret",
        ]))
        .expect("ok")
        .expect("set");
        assert_eq!(t.host(), "hc-ping.com");
        for bad in [
            "ftp://x/secret-1",
            "https://u:secret-2@kuma.lan/api/push/x",
            "secret-3",
        ] {
            let e = target(&cfg(&["--heartbeat-url", bad]))
                .expect_err(bad)
                .to_string();
            assert!(
                e.starts_with("HEARTBEAT_URL") && !e.contains("secret"),
                "{e}"
            );
        }
    }

    #[test]
    fn only_working_protection_beats() {
        assert!(healthy(Headline::Protected) && healthy(Headline::Warnings));
        assert!(!healthy(Headline::Problem) && !healthy(Headline::NotProtected));
    }
}
