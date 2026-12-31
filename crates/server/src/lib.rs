//! palisade library: everything except the process entry point.

// Handlers return axum Responses as errors by design.
#![allow(clippy::result_large_err)]

/// This build's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod agent;
pub mod api;
pub mod app;
pub mod appscan;
pub mod auditlog;
pub mod auth;
pub mod backup;
pub mod bait;
pub mod banset;
pub mod canary;
pub mod cancel;
pub mod cases;
pub mod clamdconf;
pub mod config;
pub mod cron;
pub mod crowdsec;
pub mod db;
pub mod decoyd;
pub mod digest;
pub mod drift;
pub mod falco;
pub mod firewall;
pub mod fsevents;
pub mod health;
pub mod healthcheck;
pub mod heartbeat;
pub mod hostchecks;
pub mod hostsetup;
pub mod i18n;
pub mod install;
pub mod integrity;
pub mod logging;
pub mod metrics;
pub mod mirror;
pub mod outage;
pub mod quarantine;
pub mod response;
pub mod safefs;
pub mod scan;
pub mod schedule;
pub mod settings;
pub mod signature;
pub mod sigsets;
pub mod skip;
pub mod timefmt;
pub mod timeline;
pub mod tls;
pub mod update;
pub mod update_notes;
pub mod updates;
pub mod watch;
pub mod web;
pub mod webhook;
