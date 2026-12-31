//! What clamd calls clean without having read all of it.
//!
//! clamd stops at its limits, and says so only with `AlertExceedsMax yes`. A `clamd.conf`
//! Palisade can see tells; otherwise a small archive, nested deeper than any clamd goes,
//! shows it. Where clamd keeps quiet, files that may be over a limit are not remembered.

use std::time::Duration;

use crate::clamdconf::{ConfFile, size_bytes};

/// The deepest `MaxRecursion` clamd accepts is 100.
const LAYERS: usize = 130;
/// clamd reads no file of 2 GiB or more, whatever its limits say.
pub(super) const NEVER: u64 = i32::MAX as u64 - 1;

/// The limits clamd keeps quiet about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Quiet {
    /// Larger files may pass unread.
    pub size: u64,
    /// So may files whose scan took this long.
    pub time: Duration,
    /// `size` is clamd's default, because nobody told Palisade.
    pub guessed: bool,
}

/// From a clamd.conf; `None` when it has clamd report files over its limits.
pub(super) fn from_conf(c: &ConfFile, version: &str) -> Option<Quiet> {
    (!c.alerts_limits()).then(|| {
        let (file, all) = defaults(version);
        let size = |key: &str, default: u64| match c.get(key).map(size_bytes) {
            Some(Some(0)) => NEVER,
            Some(Some(n)) => n,
            _ => default,
        };
        Quiet {
            size: size("MaxFileSize", file)
                .min(size("MaxScanSize", all))
                .min(NEVER),
            time: match c.get("MaxScanTime").map(|v| v.trim().parse::<u64>()) {
                Some(Ok(0)) => Duration::MAX,
                Some(Ok(ms)) => Duration::from_millis(ms),
                _ => SCAN_TIME,
            },
            guessed: false,
        }
    })
}

const SCAN_TIME: Duration = Duration::from_secs(120);

/// clamd's own `MaxFileSize` and `MaxScanSize`; 1.0 raised them.
fn defaults(version: &str) -> (u64, u64) {
    const MB: u64 = 1024 * 1024;
    let major = version
        .strip_prefix("ClamAV ")
        .and_then(|v| v.split('.').next())
        .and_then(|v| v.parse::<u32>().ok());
    if major.is_some_and(|m| m >= 1) {
        (100 * MB, 400 * MB)
    } else {
        (25 * MB, 100 * MB)
    }
}

/// No clamd.conf to look at: ask clamd. `max` is what the operator says its limit is.
pub(super) async fn ask(clamd: &clamd::Client, version: &str, max: Option<u64>) -> Option<Quiet> {
    let told = clamd.instream(&nested()[..]).await;
    if told.is_ok_and(|r| r.detections.iter().any(clamd::Detection::is_limit_exceeded)) {
        return None;
    }
    Some(Quiet {
        size: max.unwrap_or_else(|| defaults(version).0).min(NEVER),
        time: SCAN_TIME,
        guessed: max.is_none(),
    })
}

/// A harmless text file in a zip in a zip and so on, uncompressed: about 14 kB.
fn nested() -> Vec<u8> {
    let mut data = b"Palisade asks whether clamd reports its limits.".to_vec();
    for _ in 0..LAYERS {
        data = zip(&data);
    }
    data
}

fn zip(data: &[u8]) -> Vec<u8> {
    const NAME: &[u8] = b"a.zip";
    let mut crc = flate2::Crc::new();
    crc.update(data);
    let len = (data.len() as u32).to_le_bytes();
    // Version, flags, method (stored), time, date, CRC, both sizes, name and extra length.
    let mut head = vec![10, 0, 0, 0, 0, 0, 0, 0, 0x21, 0];
    head.extend(crc.sum().to_le_bytes());
    head.extend(len);
    head.extend(len);
    head.extend([NAME.len() as u8, 0, 0, 0]);

    let mut out = b"PK\x03\x04".to_vec();
    out.extend(&head);
    out.extend(NAME);
    out.extend(data);
    let dir = out.len() as u32;
    out.extend(b"PK\x01\x02\x0a\x00");
    out.extend(&head);
    // Comment length, disk, attributes, and where the file starts.
    out.extend([0u8; 14]);
    out.extend(NAME);
    let size = out.len() as u32 - dir;
    out.extend(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    out.extend(size.to_le_bytes());
    out.extend(dir.to_le_bytes());
    out.extend([0, 0]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(text: &str) -> Option<Quiet> {
        let c = crate::clamdconf::parse(std::path::Path::new("clamd.conf"), text.into(), None);
        from_conf(&c, "ClamAV 1.5.5")
    }

    #[test]
    fn limits_come_from_the_conf_or_the_defaults() {
        const MB: u64 = 1024 * 1024;
        assert_eq!(conf("AlertExceedsMax yes\nMaxFileSize 10M\n"), None);
        let q = conf("").expect("quiet by default");
        assert_eq!((q.size, q.time, q.guessed), (100 * MB, SCAN_TIME, false));
        assert_eq!(conf("MaxFileSize 900M\n").map(|q| q.size), Some(400 * MB));
        assert_eq!(
            conf("MaxFileSize 900M\nMaxScanSize 1G\n").map(|q| q.size),
            Some(900 * MB)
        );
        assert_eq!(
            conf("MaxFileSize 0\nMaxScanSize 0\nMaxScanTime 0\n").map(|q| (q.size, q.time)),
            Some((NEVER, Duration::MAX))
        );
        assert_eq!(conf("MaxFileSize what\n").map(|q| q.size), Some(100 * MB));
        assert_eq!(
            conf("MaxScanTime 5000\n").map(|q| q.time),
            Some(Duration::from_secs(5))
        );
        assert_eq!(defaults("ClamAV 0.103.8").0, 25 * MB);
        assert_eq!(defaults("odd").0, 25 * MB);
    }

    #[test]
    fn the_probe_is_a_small_zip() {
        let z = nested();
        assert!(
            z.starts_with(b"PK\x03\x04") && z.len() < 20_000,
            "{}",
            z.len()
        );
    }
}
