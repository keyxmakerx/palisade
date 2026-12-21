//! palisade-decoy: the decoy service (`decoyd`) and what Palisade shares with it.
//!
//! `decoyd` runs alone in a hardened container, under gVisor where the host has
//! it. It serves bait files, a fake admin sign-in, a crawler maze and a puzzle made from a per-host
//! persona, and reports every touch to Palisade. It holds no real data, runs
//! no shell, fetches nothing, and its token can only fetch its own config and
//! post events. Palisade's server uses [`persona`], [`content`], [`maze`], [`panel`] and [`proto`]
//! without the `daemon` feature. See docs/decoy-service.md.

pub mod content;
pub mod maze;
pub mod panel;
pub mod persona;
pub mod proto;

#[cfg(feature = "daemon")]
pub mod daemon;
