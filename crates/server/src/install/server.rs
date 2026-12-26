//! One script for the host Palisade itself runs on: it installs the ticked tools and
//! `host-setup`'s units, then gives Palisade's own container the mounts they need.
//!
//! The admin's compose file is never changed. The script writes a small override file
//! next to it, backs Palisade up, starts it again and goes back if it isn't healthy.
//! It holds no secret.

use super::{
    AIDE, AUDITD, CHECKS, FALCO, HOST_SETUP, NFTABLES, PLAN, PRELUDE, RKHUNTER, STEPS, UNINSTALL,
    excludes, sq, vital,
};

/// Where the script keeps its notes and `uninstall.sh`.
pub const DIR: &str = "/opt/palisade-server";
/// What the script is called where an agent has its name.
pub const NAME: &str = "server";

/// The form as posted; checkboxes are present or absent.
#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct Form {
    pub aide: Option<String>,
    #[serde(default)]
    pub aide_exclude: String,
    pub aide_rebuild: Option<String>,
    pub rkhunter: Option<String>,
    pub timers: Option<String>,
    pub firewall: Option<String>,
    pub auditd: Option<String>,
    pub falco: Option<String>,
}

impl Form {
    /// The ticks a fresh page starts with.
    pub fn defaults() -> Self {
        let on = || Some("1".to_owned());
        Self {
            aide: on(),
            rkhunter: on(),
            timers: on(),
            ..Self::default()
        }
    }
}

/// What the server's host gets. Build it with [`Plan::from_form`].
#[derive(Debug, Clone)]
pub struct Plan {
    pub aide: bool,
    pub aide_exclude: Vec<String>,
    pub aide_rebuild: bool,
    pub rkhunter: bool,
    pub timers: bool,
    pub firewall: bool,
    pub auditd: bool,
    pub falco: bool,
}

impl Plan {
    pub fn from_form(f: &Form) -> Result<Self, String> {
        let aide = f.aide.is_some();
        let p = Self {
            aide,
            aide_exclude: if aide {
                excludes(&f.aide_exclude)?
            } else {
                Vec::new()
            },
            aide_rebuild: aide && f.aide_rebuild.is_some(),
            rkhunter: f.rkhunter.is_some(),
            timers: f.timers.is_some(),
            firewall: f.firewall.is_some(),
            auditd: f.auditd.is_some(),
            falco: f.falco.is_some(),
        };
        if !(p.managed() || p.auditd || p.falco) {
            return Err("Tick at least one thing to set up.".into());
        }
        Ok(p)
    }

    /// Whether the host needs Palisade's units (`host-setup`).
    fn managed(&self) -> bool {
        self.aide || self.rkhunter || self.firewall
    }

    /// What the script installs, for the audit log.
    pub fn components(&self) -> String {
        [
            (self.aide, "aide"),
            (self.rkhunter, "rkhunter"),
            (self.firewall, "nftables"),
            (self.auditd, "auditd"),
            (self.falco, "falco"),
            (self.managed() && self.timers, "daily checks"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(",")
    }

    /// The mounts Palisade's container needs for the ticks, as compose lines.
    fn volumes(&self) -> Vec<&'static str> {
        [
            (
                self.managed(),
                "/run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro  # starts Palisade's host units",
            ),
            (
                self.managed(),
                "/var/log/palisade:/var/log/palisade:ro  # reports of the AIDE, rkhunter, package and drift checks",
            ),
            (
                self.managed(),
                "/var/lib/palisade/timers:/var/lib/palisade/timers  # daily check times",
            ),
            (
                self.firewall,
                "/var/lib/palisade/firewall:/var/lib/palisade/firewall  # firewall snapshots and plans",
            ),
            (self.aide, "/var/log/aide:/var/log/aide:ro  # AIDE reports"),
            (
                self.rkhunter,
                "/var/log/rkhunter.log:/var/log/rkhunter.log:ro  # rkhunter report",
            ),
            (
                self.auditd,
                "/var/log/audit:/var/log/audit:ro  # names who touched a canary",
            ),
            (self.falco, "/var/log/falco:/var/log/falco:ro  # Falco JSON alerts"),
        ]
        .into_iter()
        .filter_map(|(on, l)| on.then_some(l))
        .collect()
    }

    /// The whole script.
    pub fn script(&self) -> String {
        let quoted = |v: &[&str]| v.iter().map(|p| sq(p)).collect::<Vec<_>>().join(" ");
        let extra: Vec<&str> = self.aide_exclude.iter().map(String::as_str).collect();
        let mut s = String::with_capacity(32 * 1024);
        s.push_str(HEAD);
        s.push_str(&format!(
            "main() {{\n\
             set -euo pipefail\n\
             umask 022\n\
             NEEDS_PACKAGES=1\n\
             DIR={}\n\
             SCAN_ROOTS=() CANARY_DIRS=() WITH_CROWDSEC=0\n\
             AIDE_EXTRA=({})\n\
             VOLUMES=({})\n\
             APPARMOR={}\n\
             UNCONFINED={}\n",
            sq(DIR),
            quoted(&extra),
            quoted(&self.volumes()),
            sq(crate::hostchecks::APPARMOR_OPT),
            sq(crate::hostchecks::APPARMOR_UNCONFINED),
        ));
        for (name, on) in [
            ("WITH_AIDE", self.aide),
            ("AIDE_REBUILD", self.aide_rebuild),
            ("WITH_RKHUNTER", self.rkhunter),
            ("WITH_FIREWALL", self.firewall),
            ("WITH_AUDITD", self.auditd),
            ("WITH_FALCO", self.falco),
            ("WITH_TIMERS", self.managed() && self.timers),
            ("MANAGED", self.managed()),
        ] {
            s.push_str(&format!("{name}={}\n", u8::from(on)));
        }
        s.push_str(&vital());
        s.push_str(PRELUDE);
        s.push_str(PLAN);
        s.push_str(SERVER_PLAN);
        s.push_str("options \"$@\"\nserver_plan\naide_plan\nshow_plan\nconfirm\n");
        s.push_str(STEPS);
        s.push_str(&format!(
            "put 700 \"$DIR/uninstall.sh\" <<'PALISADE_UNINSTALL'\n{}PALISADE_UNINSTALL\n",
            uninstall()
        ));
        for (on, title, body) in [
            (self.aide, "AIDE (file integrity)", AIDE),
            (self.rkhunter, "rkhunter (rootkit checks)", RKHUNTER),
            (self.firewall, "nftables (firewall)", NFTABLES),
            (self.auditd, "auditd (who touched a canary)", AUDITD),
            (self.falco, "Falco (runtime alerts)", FALCO),
            (self.managed(), "Palisade host units", HOST_SETUP),
            (true, "Palisade's own container", START),
            (self.managed(), "Daily checks and AIDE's baseline", CHECKS),
        ] {
            if on {
                s.push_str(&format!("step {}\n{body}", sq(title)));
                if title == "Palisade host units" {
                    s.push_str(UNITS_NEEDED);
                }
            }
        }
        s.push_str(FINISH);
        s.push_str("}\nmain \"$@\" </dev/null\n");
        s
    }
}

/// The same `uninstall.sh` an agent's host has, told that it stands on the server's.
pub fn uninstall() -> String {
    UNINSTALL.replacen("\nFOR=agent\n", "\nFOR=server\n", 1)
}

const HEAD: &str = r#"#!/usr/bin/env bash
# Palisade server setup: installs what was ticked in Setup > Set up this server on the machine Palisade itself runs on,
# and gives Palisade's container the mounts it needs through a file of its own next to your compose file.
# It says what it will do and asks first; --plan stops there, --yes doesn't ask.
# Safe to run again, and it holds no secret. /opt/palisade-server/uninstall.sh takes it all away.
"#;

/// Finding Palisade's container and its compose project, and what would be added.
const SERVER_PLAN: &str = include_str!("server-plan.sh");
/// Without the units there is nothing to mount: the folders would be made up by Docker.
const UNITS_NEEDED: &str = r#"[ "$UNITS" -eq 1 ] || die "Palisade's host units are not in place (see above), so Palisade was left as it is. The packages stay; run this again once that is fixed"
"#;
/// The backup, the added file, and the way back.
const START: &str = include_str!("server-start.sh");

const FINISH: &str = r#"printf '\n'
if [ "$MODE" = manual ]; then
  echo "One step is left, because $WHY."
  echo "Add these lines to Palisade's service there and start it again; its own lines stay as they are:"
  echo
  sed -n '3,$p' "$TMP/override.yml"
  echo
fi
if [ -n "${KEEP:-}" ]; then
  echo "Important: start Palisade like this from now on. Without the last file it loses the lines this script added:"
  echo "  $KEEP"
fi
if [ "$WARNINGS" -eq 0 ]; then echo "Done. Setup and Host checks in Palisade show the result."
else echo "Done with $WARNINGS warning(s) above. Setup and Host checks in Palisade show the result."
fi
echo "To take it off this host again: sudo $DIR/uninstall.sh"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Option<String> {
        Some("1".to_owned())
    }

    fn everything() -> Plan {
        Plan::from_form(&Form {
            aide_exclude: "/srv/media".into(),
            aide_rebuild: on(),
            firewall: on(),
            auditd: on(),
            falco: on(),
            ..Form::defaults()
        })
        .expect("plan")
    }

    #[test]
    fn the_script_parses_with_any_tick() {
        super::super::tests::lint(&everything().script());
        super::super::tests::lint(&uninstall());
        let only = Plan::from_form(&Form {
            falco: on(),
            ..Form::default()
        })
        .expect("plan");
        let s = only.script();
        super::super::tests::lint(&s);
        assert!(s.contains("MANAGED=0") && !s.contains("host-setup;"));
        assert_eq!(
            only.volumes(),
            ["/var/log/falco:/var/log/falco:ro  # Falco JSON alerts"]
        );
    }

    #[test]
    fn it_never_updates_or_rewrites_what_the_admin_has() {
        let s = everything().script();
        assert!(!s.contains("docker pull") && !s.contains("compose pull"));
        assert!(!s.contains(":latest host-setup"));
        for l in s.lines().filter(|l| l.contains(" up -d --no-deps")) {
            assert!(l.contains("--pull never"), "{l}");
        }
        assert!(s.contains("palisade backup"));
        assert!(s.contains("AIDE_EXTRA=('/srv/media')"));
    }

    #[test]
    fn the_uninstaller_knows_where_it_stands() {
        let u = uninstall();
        assert!(u.contains("\nFOR=server\nDIR=/opt/palisade-$FOR\n"));
        assert!(UNINSTALL.contains("\nFOR=agent\nDIR=/opt/palisade-$FOR\n"));
        assert_eq!(DIR, "/opt/palisade-server");
        assert_eq!(super::super::DIR, "/opt/palisade-agent");
    }

    #[test]
    fn empty_or_odd_forms_are_refused() {
        assert!(Plan::from_form(&Form::default()).is_err());
        for bad in ["/", "/etc", "/srv/$(id)", "srv"] {
            let f = Form {
                aide_exclude: bad.into(),
                ..Form::defaults()
            };
            assert!(Plan::from_form(&f).is_err(), "{bad}");
        }
    }

    /// The Setup page's guides and the script ask for the same mounts.
    #[test]
    fn mounts_match_the_setup_guides() {
        let path = |l: &str| l.split_whitespace().next().unwrap_or_default().to_owned();
        let ours: Vec<String> = everything().volumes().iter().map(|l| path(l)).collect();
        for g in crate::web::setup::GUIDES
            .iter()
            .filter(|g| ["integrity", "host-setup", "falco", "auditd"].contains(&g.key))
        {
            for v in g.volumes {
                assert!(ours.contains(&path(v)), "{}: {v}", g.key);
            }
        }
    }
}
