//! Which server keys an agent trusts when it pins the server's certificate.
//!
//! The host sets one pin: the SHA-256 of the server's certificate. Over a connection that
//! pin (or a key learned the same way) already proved, the server names the key it uses now
//! and the key it changes to next, so its key can change without enrolling every agent again.
//! Nothing is ever learned over a connection this pin set did not check.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::proto::ServerPins;

/// File in DATA_DIR where an agent keeps the keys it learned.
pub const FILE: &str = "server_pins.json";

/// In the TLS error when the server is back on a key it had replaced.
pub const RETIRED: &str = "server certificate uses a replaced key";

/// What was learned. It only counts for the pin the host had set at that time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Learned {
    /// The host's own pin, 64 hex digits.
    configured: String,
    /// The server has moved off the certificate in `configured`, so that one is refused.
    retired: bool,
    current: String,
    next: Option<String>,
}

#[derive(Debug, Default)]
struct State {
    learned: Option<Learned>,
    /// `learned` is on disk, so it survives a restart.
    saved: bool,
}

/// The pins of one agent, shared by all its connections.
#[derive(Debug)]
pub struct Pins {
    configured: String,
    /// Where learned keys are kept; None for a one-off connection that learns nothing.
    file: Option<PathBuf>,
    state: RwLock<State>,
}

fn configured(fp: &str) -> anyhow::Result<String> {
    crate::db::enrollments::normalise_fingerprint(fp)
        .ok_or_else(|| anyhow::anyhow!("AGENT_SERVER_FINGERPRINT must be a SHA-256 in hex"))
}

/// A key hash exactly as the server sends it: 64 lowercase hex digits.
pub fn valid(pin: &str) -> bool {
    pin.len() == 64
        && pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Pins {
    /// Trust exactly the certificate with this SHA-256 and learn nothing.
    pub fn fixed(fp: &str) -> anyhow::Result<Self> {
        Ok(Self {
            configured: configured(fp)?,
            file: None,
            state: RwLock::default(),
        })
    }

    /// The host's pin plus what this agent learned under it before.
    pub fn load(fp: &str, data_dir: &Path) -> anyhow::Result<Self> {
        let configured = configured(fp)?;
        let file = data_dir.join(FILE);
        let learned = match std::fs::read_to_string(&file) {
            Ok(s) => match serde_json::from_str::<Learned>(&s) {
                Ok(l) if !valid(&l.current) || l.next.as_deref().is_some_and(|n| !valid(n)) => {
                    tracing::warn!(event = "agent.pins_unreadable", file = %file.display(), "the learned server keys are damaged; using only AGENT_SERVER_FINGERPRINT");
                    None
                }
                // The host was given another pin since: that is a new decision, start over.
                Ok(l) => (l.configured == configured).then_some(l),
                Err(e) => {
                    tracing::warn!(event = "agent.pins_unreadable", file = %file.display(), error = %e, "the learned server keys are damaged; using only AGENT_SERVER_FINGERPRINT");
                    None
                }
            },
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(event = "agent.pins_unreadable", file = %file.display(), error = %e, "cannot read the learned server keys; using only AGENT_SERVER_FINGERPRINT");
                }
                None
            }
        };
        Ok(Self {
            configured,
            file: Some(file),
            state: RwLock::new(State {
                saved: learned.is_some(),
                learned,
            }),
        })
    }

    /// Whether the server may use this certificate (DER), or why not.
    pub fn check(&self, cert: &[u8]) -> Result<(), &'static str> {
        const WRONG: &str = "server certificate does not match AGENT_SERVER_FINGERPRINT";
        let is_configured = sha256_hex(cert) == self.configured;
        let g = self.state.read().map_err(|_| WRONG)?;
        let Some(l) = &g.learned else {
            return if is_configured { Ok(()) } else { Err(WRONG) };
        };
        if is_configured && !l.retired {
            return Ok(());
        }
        match crate::tls::spki_sha256(cert) {
            Some(k) if k == l.current || l.next.as_ref() == Some(&k) => Ok(()),
            _ if is_configured => Err(RETIRED),
            _ => Err(WRONG),
        }
    }

    /// Take the keys the server named in an answer that came over a connection using the
    /// certificate `peer`. Ignored unless this pin set trusts `peer`. True when the keys
    /// changed and `peer` is not the key the server uses now: the next request should then
    /// open a new connection, so the old key is dropped soon.
    pub fn learn(&self, peer: &[u8], named: &ServerPins) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        if self.check(peer).is_err()
            || !valid(&named.current)
            || named.next.as_deref().is_some_and(|n| !valid(n))
        {
            return false;
        }
        let on_current = crate::tls::spki_sha256(peer).as_ref() == Some(&named.current);
        let Ok(mut g) = self.state.write() else {
            return false;
        };
        let was_retired = g.learned.as_ref().is_some_and(|l| l.retired);
        let new = Learned {
            configured: self.configured.clone(),
            // Only once a connection with the new key worked is the old certificate refused.
            retired: was_retired || (on_current && sha256_hex(peer) != self.configured),
            current: named.current.clone(),
            next: named.next.clone(),
        };
        let changed = g.learned.as_ref() != Some(&new);
        if !changed && g.saved {
            return false;
        }
        let was_saved = g.saved;
        let saved = serde_json::to_vec(&new)
            .map_err(std::io::Error::other)
            .and_then(|b| super::client::write_atomic(file, &b, 0o600));
        g.saved = saved.is_ok();
        if let Err(e) = saved
            && (was_saved || g.learned.is_none())
        {
            tracing::warn!(event = "agent.pins_not_saved", file = %file.display(), error = %e, "cannot keep the server's next key, so a key change would cut this agent off after a restart; make DATA_DIR writable");
        }
        if new.retired && !was_retired {
            tracing::info!(event = "agent.server_key_changed", key = %new.current, "the server changed its key to one this agent had learned; the old certificate is no longer accepted");
        }
        g.learned = Some(new);
        changed && !on_current
    }

    /// The next server key this agent would accept, also after a restart.
    pub fn kept_next(&self) -> Option<String> {
        let g = self.state.read().ok()?;
        g.learned
            .as_ref()
            .filter(|_| g.saved)
            .and_then(|l| l.next.clone())
    }
}

/// Forget learned keys: this host was just enrolled again, which proved the certificate itself.
pub fn forget(data_dir: &Path) {
    let file = data_dir.join(FILE);
    if let Err(e) = std::fs::remove_file(&file)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(event = "agent.pins_not_removed", file = %file.display(), error = %e, "cannot remove the old learned server keys");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Key(rcgen::KeyPair);

    impl Key {
        fn new() -> Self {
            Self(rcgen::KeyPair::generate().expect("key"))
        }
        fn cert(&self) -> Vec<u8> {
            rcgen::CertificateParams::new(vec!["nas".into()])
                .expect("params")
                .self_signed(&self.0)
                .expect("cert")
                .der()
                .to_vec()
        }
        fn pin(&self) -> String {
            crate::tls::spki_sha256(&self.cert()).expect("spki")
        }
    }

    fn named(current: &Key, next: &Key) -> ServerPins {
        ServerPins {
            current: current.pin(),
            next: Some(next.pin()),
        }
    }

    fn dir() -> PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-pins-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    #[test]
    fn the_next_key_is_learned_then_the_old_certificate_is_refused() {
        let d = dir();
        let (a, b, c, stranger) = (Key::new(), Key::new(), Key::new(), Key::new());
        let cert_a = a.cert();
        let fp = sha256_hex(&cert_a);
        let p = Pins::load(&fp, &d).expect("load");
        assert!(p.check(&cert_a).is_ok());
        assert!(p.check(&b.cert()).is_err(), "not known yet");
        assert_eq!(p.kept_next(), None);

        assert!(!p.learn(&cert_a, &named(&a, &b)), "same connection is fine");
        assert_eq!(p.kept_next(), Some(b.pin()));
        assert!(p.check(&cert_a).is_ok() && p.check(&b.cert()).is_ok());
        assert!(p.check(&a.cert()).is_ok(), "same key, new certificate");
        assert!(p.check(&stranger.cert()).is_err());

        // The server moved to b; an old connection still open names b and c.
        assert!(
            p.learn(&cert_a, &named(&b, &c)),
            "asks for a new connection"
        );
        assert!(p.check(&cert_a).is_ok(), "until the new key was seen");
        assert!(!p.learn(&b.cert(), &named(&b, &c)));
        assert_eq!(p.check(&cert_a), Err(RETIRED));
        assert!(p.check(&b.cert()).is_ok() && p.check(&c.cert()).is_ok());

        // The same after a restart with the same AGENT_SERVER_FINGERPRINT.
        let p = Pins::load(&fp, &d).expect("load");
        assert_eq!(p.check(&cert_a), Err(RETIRED));
        assert!(p.check(&b.cert()).is_ok());
        assert_eq!(p.kept_next(), Some(c.pin()));
        // The replaced key can no longer teach anything.
        assert!(!p.learn(&cert_a, &named(&stranger, &stranger)));
        assert!(p.check(&stranger.cert()).is_err());

        // Another pin set on the host starts over, and so does a new enrollment.
        let q = Pins::load(&sha256_hex(&stranger.cert()), &d).expect("load");
        assert!(q.check(&b.cert()).is_err());
        forget(&d);
        assert!(Pins::load(&fp, &d).expect("load").check(&cert_a).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_is_learned_from_an_unpinned_peer_or_bad_values() {
        let d = dir();
        let (a, b, stranger) = (Key::new(), Key::new(), Key::new());
        let cert_a = a.cert();
        let fp = sha256_hex(&cert_a);
        let p = Pins::load(&fp, &d).expect("load");
        assert!(!p.learn(&stranger.cert(), &named(&stranger, &b)));
        assert!(!p.learn(b"", &named(&a, &b)));
        let mut bad = named(&a, &b);
        bad.next = Some("zz".into());
        assert!(!p.learn(&cert_a, &bad));
        assert_eq!(p.kept_next(), None);
        assert!(!d.join(FILE).exists());
        let one_off = Pins::fixed(&fp).expect("fixed");
        assert!(!one_off.learn(&cert_a, &named(&a, &b)));
        assert!(one_off.check(&b.cert()).is_err());
        // A damaged file falls back to the host's own pin.
        std::fs::write(d.join(FILE), b"{").expect("write");
        let p = Pins::load(&fp, &d).expect("load");
        assert!(p.check(&cert_a).is_ok() && p.check(&b.cert()).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_next_key_that_cannot_be_kept_is_not_reported() {
        let d = dir();
        let (a, b) = (Key::new(), Key::new());
        let cert_a = a.cert();
        // DATA_DIR is a file: nothing can be written there.
        let blocked = d.join("file");
        std::fs::write(&blocked, b"").expect("write");
        let p = Pins::load(&sha256_hex(&cert_a), &blocked).expect("load");
        p.learn(&cert_a, &named(&a, &b));
        assert!(p.check(&b.cert()).is_ok(), "used while the agent runs");
        assert_eq!(p.kept_next(), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
