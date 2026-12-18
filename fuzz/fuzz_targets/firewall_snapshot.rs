//! A host's firewall snapshot, as an agent (or a root unit's odd output) sends it:
//! parsing must never panic, and kept text stays bounded.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    let s = palisade::firewall::parse(&raw);
    assert!(s.listening.len() <= 500);
    for t in &s.tables {
        assert!(t.chains.len() <= 200 && t.name.chars().count() <= 64);
    }
    for l in &s.listening {
        assert!(l.process.chars().count() <= 64 && l.addr.chars().count() <= 64);
    }
    let _ = s.backend();
});
