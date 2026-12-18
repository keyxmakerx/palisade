//! clamd's z-mode scan reply, as a hostile or broken clamd could send it.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first byte picks the scanned base, so ERROR lines get split against a real prefix.
    let (base, reply) = match data.split_first() {
        Some((b, rest)) => (
            ["stream", "/scan", "/scan/a b", ""][usize::from(*b) % 4],
            rest,
        ),
        None => ("stream", data),
    };
    let Ok(r) = clamd::parse_scan(reply, base) else {
        return;
    };
    assert!(r.detections.len() + r.errors.len() <= clamd::MAX_REPORT_LINES + 1);
    // Results are split on NUL, so none can carry one into a path or a signature.
    for d in &r.detections {
        assert!(!d.path.contains('\0') && !d.signature.contains('\0'));
    }
    for e in &r.errors {
        assert!(!e.path.contains('\0') && !e.message.contains('\0'));
    }
    if r.is_clean() {
        assert!(r.detections.is_empty() && r.errors.is_empty());
    }
});
