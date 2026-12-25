//! Logging: plain or JSON lines on stdout, never ANSI colours (S11).

use std::sync::OnceLock;

use tracing_subscriber::EnvFilter;

use crate::config::{Config, LogFormat};

pub fn init(cfg: &Config) {
    let filter = EnvFilter::try_new(&cfg.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_target(true);
    match cfg.log_format {
        LogFormat::Json => {
            let b = builder.json().flatten_event(true).with_filter_reloading();
            let h = b.reload_handle();
            b.init();
            let _ = SET.set(Box::new(move |f| h.reload(f).is_ok()));
        }
        LogFormat::Plain => {
            let b = builder.with_filter_reloading();
            let h = b.reload_handle();
            b.init();
            let _ = SET.set(Box::new(move |f| h.reload(f).is_ok()));
        }
    }
}

/// Swaps the running filter; unset until [`init`] ran.
static SET: OnceLock<Box<dyn Fn(EnvFilter) -> bool + Send + Sync>> = OnceLock::new();

/// Use another LOG_LEVEL from now on. False when it does not parse or logging is not set up.
pub fn set_level(level: &str) -> bool {
    let (Some(set), Ok(f)) = (SET.get(), EnvFilter::try_new(level)) else {
        return false;
    };
    set(f)
}
