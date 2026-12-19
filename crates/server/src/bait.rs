//! Bait kit contents: ordinary-looking files whose secrets are honeytokens.
//!
//! Each file sits where an intruder (human or AI agent) looks first and points
//! at this Palisade server, so using what it holds trips a honeytoken, and
//! opening it trips the canary watching it. Names, values and filler change on
//! every kit, so no two hosts share a fingerprint. Nothing here says what the
//! files are for: no product tells, no instructions aimed at a model.

use rand::Rng;

pub const ENV: &str = "env";
pub const COMPOSE: &str = "compose";
pub const NOTES: &str = "notes";
pub const DUMP: &str = "dump";
pub const FILES: [&str; 4] = [ENV, COMPOSE, NOTES, DUMP];

/// Largest body a host accepts for one kit file.
pub const MAX_BODY: usize = 16 * 1024;

/// The honeytoken values a kit's files quote.
pub struct Secrets {
    pub api_token: String,
    pub agent_token: String,
    pub user: String,
    pub pass: String,
    /// A path on this server, with its leading `/`.
    pub url: String,
}

/// One file of a kit: its path inside the kit folder and its contents.
#[derive(Debug, Clone)]
pub struct File {
    pub file: &'static str,
    pub rel: String,
    pub body: String,
}

fn pick<'a>(r: &mut impl Rng, list: &[&'a str]) -> &'a str {
    list[r.random_range(0..list.len())]
}

fn hex(r: &mut impl Rng, n: usize) -> String {
    (0..n)
        .map(|_| char::from(b"0123456789abcdef"[r.random_range(0..16)]))
        .collect()
}

/// A month in the last year, as (year, month), from `now_ms`.
fn past_month(r: &mut impl Rng, now_ms: i64) -> (i64, u32) {
    let days = now_ms / 86_400_000 - r.random_range(30..330);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m)
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The files of a kit, in `FILES` order, skipping unknown names.
pub fn generate(
    files: &[&str],
    base: &str,
    host: &str,
    s: &Secrets,
    now_ms: i64,
    r: &mut impl Rng,
) -> Vec<File> {
    let base = base.trim_end_matches('/');
    let app = pick(
        r,
        &[
            "billing",
            "intranet",
            "reports",
            "inventory",
            "wiki",
            "crm",
            "helpdesk",
            "payroll",
        ],
    );
    let (year, month) = past_month(r, now_ms);
    let mut out = Vec::new();
    for f in FILES.iter().filter(|f| files.contains(f)) {
        let (rel, body) = match *f {
            ENV => (
                pick(r, &[".env", ".env.production", ".env.local", ".env.backup"]).to_owned(),
                format!(
                    "# {app} ({})\nAPP_ENV=production\nAPP_NAME={app}\nLOG_LEVEL={}\nTZ=UTC\nSESSION_LIFETIME={}\n\n# nightly scan of uploads\nPALISADE_URL={base}\nPALISADE_API_TOKEN={}\n",
                    pick(r, &["prod", "live", "main"]),
                    pick(r, &["info", "warn", "info"]),
                    pick(r, &["120", "480", "1440"]),
                    s.api_token
                ),
            ),
            COMPOSE => (
                pick(
                    r,
                    &[
                        "docker-compose.override.yml",
                        "compose.override.yaml",
                        "docker-compose.prod.yml",
                    ],
                )
                .to_owned(),
                format!(
                    "services:\n  {app}:\n    restart: unless-stopped\n    env_file: .env\n  scan-agent:\n    image: ghcr.io/keyxmakerx/palisade:latest\n    command: [\"agent\"]\n    environment:\n      AGENT_SERVER_URL: {base}\n      AGENT_TOKEN: {}\n      AGENT_NAME: {host}\n    volumes:\n      - ./uploads:/data/uploads:ro\n    restart: unless-stopped\n",
                    s.agent_token
                ),
            ),
            NOTES => (
                match r.random_range(0..3) {
                    0 => "pentest-notes.md".to_owned(),
                    1 => format!("security-review-{year}.md"),
                    _ => "audit-findings.md".to_owned(),
                },
                format!(
                    "# {app} review, {} {year}\n\nScope: {host}, the {app} app and the scan console at {base}.\n\n## Findings\n\n1. **High.** The shared service sign-in on the scan console is still active: `{}` / `{}`. Owner left; rotate after the migration.\n2. **Medium.** An old export is still reachable without a session: {base}{}\n3. **Low.** SSH allows password sign-in for the deploy user. Ticket {}.\n4. **Info.** TLS settings fine; HSTS set.\n\n## Retest\n\nItems 1 and 2 open as of the last check.\n",
                    MONTHS[(month - 1) as usize],
                    s.user,
                    s.pass,
                    s.url,
                    pick(r, &["OPS-", "SEC-", "INFRA-"]).to_owned()
                        + &r.random_range(120..990).to_string(),
                ),
            ),
            _ => (
                format!(
                    "{}/{app}-{year}-{month:02}.sql",
                    pick(r, &["backup", "backups", "dumps"])
                ),
                dump(r, app, base, s, year, month),
            ),
        };
        out.push(File { file: f, rel, body });
    }
    out
}

fn dump(r: &mut impl Rng, app: &str, base: &str, s: &Secrets, year: i64, month: u32) -> String {
    let mut rows = Vec::new();
    let names = [
        "a.moreau",
        "j.keller",
        "s.ibrahim",
        "m.novak",
        "l.chen",
        "r.silva",
        "t.okafor",
        "e.berg",
    ];
    let n = r.random_range(3..6);
    let at = r.random_range(0..n);
    let mut id = r.random_range(2..40);
    for i in 0..n {
        id += r.random_range(1..9);
        if i == at {
            rows.push(format!(
                "({id},'{}','{}','console-service',NULL)",
                s.user, s.pass
            ));
        } else {
            rows.push(format!(
                "({id},'{}',NULL,'staff','$2b$12${}')",
                pick(r, &names),
                hex(r, 53)
            ));
        }
    }
    format!(
        "-- {app} database dump\n-- Host: localhost    Database: {app}\n-- Dump date: {year}-{month:02}-{:02}\n-- Console used by the service account: {base}/login\n-- Full export: {base}{}\n\nDROP TABLE IF EXISTS `accounts`;\nCREATE TABLE `accounts` (\n  `id` int NOT NULL,\n  `username` varchar(64) NOT NULL,\n  `legacy_password` varchar(128) DEFAULT NULL,\n  `role` varchar(32) NOT NULL,\n  `password_hash` varchar(128) DEFAULT NULL,\n  PRIMARY KEY (`id`)\n);\n\nINSERT INTO `accounts` VALUES {};\n",
        r.random_range(1..28),
        s.url,
        rows.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets() -> Secrets {
        Secrets {
            api_token: "pal_apitoken".into(),
            agent_token: "pal_agent_tok".into(),
            user: "svc-backup-k3m9".into(),
            pass: "pw123456".into(),
            url: "/backup/keys-abc.zip".into(),
        }
    }

    #[test]
    fn kits_quote_their_honeytokens_and_carry_no_tells() {
        let mut r = rand::rng();
        // 2026-12-19
        let now = 1_797_638_400_000;
        let files = generate(
            &FILES,
            "https://nas.example/",
            "web1",
            &secrets(),
            now,
            &mut r,
        );
        assert_eq!(files.len(), 4);
        let by = |k: &str| files.iter().find(|f| f.file == k).expect("file");
        assert!(by(ENV).body.contains("PALISADE_API_TOKEN=pal_apitoken\n"));
        assert!(by(ENV).body.contains("PALISADE_URL=https://nas.example\n"));
        assert!(by(COMPOSE).body.contains("AGENT_TOKEN: pal_agent_tok\n"));
        for k in [NOTES, DUMP] {
            let b = &by(k).body;
            assert!(
                b.contains("svc-backup-k3m9") && b.contains("pw123456"),
                "{k}"
            );
            assert!(b.contains("https://nas.example/backup/keys-abc.zip"), "{k}");
        }
        for f in &files {
            assert!(f.body.len() < MAX_BODY);
            assert!(
                !f.rel.starts_with('/') && !f.rel.split('/').any(|p| p == ".." || p.is_empty())
            );
            let low = f.body.to_lowercase();
            for tell in ["canary", "honey", "decoy", "bait", "trap"] {
                assert!(!low.contains(tell), "{} says {tell}", f.rel);
            }
        }
        assert!(by(DUMP).rel.ends_with(".sql") && by(DUMP).rel.contains('/'));
        let only = generate(&[NOTES, "bogus"], "https://x", "h", &secrets(), now, &mut r);
        assert_eq!(only.len(), 1);
    }

    #[test]
    fn past_months_are_real_dates() {
        let mut r = rand::rng();
        for _ in 0..200 {
            let (y, m) = past_month(&mut r, 1_797_638_400_000);
            assert!((2025..=2026).contains(&y) && (1..=12).contains(&m));
        }
    }
}
