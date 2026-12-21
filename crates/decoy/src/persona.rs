//! The per-host persona: everything a decoy shows comes from one 32-byte seed.
//!
//! Central makes the seed when an admin adds a decoy and keeps it sealed; the
//! decoy gets it over its link at start. Each field reads its own labelled HKDF
//! output, so changing how one field is drawn never shifts the others, and no
//! two installs share a name, path, cookie, form field or credential. Palisade
//! derives the same credentials from the seed to recognise them anywhere.
//! The design assumes attackers read this code: the secret is the seed.

use ring::{hkdf, hmac};

pub const SEED_LEN: usize = 32;

/// A decoy's seed. Never shown in a page or a log.
#[derive(Clone)]
pub struct Seed([u8; SEED_LEN]);

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seed(..)")
    }
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

impl Seed {
    pub fn new(bytes: [u8; SEED_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(b: &[u8]) -> Option<Self> {
        <[u8; SEED_LEN]>::try_from(b).ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// The labelled HKDF-SHA256 output for `label`.
    pub fn derive(&self, label: &str) -> [u8; 32] {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"palisade-decoy v1").extract(&self.0);
        let info = [label.as_bytes()];
        let mut out = [0u8; 32];
        // Expanding 32 bytes from SHA-256 cannot fail.
        if let Ok(okm) = prk.expand(&info, Len32) {
            let _ = okm.fill(&mut out);
        }
        out
    }

    /// A stream of bytes for `label`, the same on every call.
    pub fn rng(&self, label: &str) -> Rng {
        Rng::new(&self.derive(label))
    }

    /// HMAC-SHA256 of `msg` under the key labelled `label`.
    pub fn mac(&self, label: &str, msg: &[u8]) -> [u8; 32] {
        let k = hmac::Key::new(hmac::HMAC_SHA256, &self.derive(label));
        let mut out = [0u8; 32];
        out.copy_from_slice(hmac::sign(&k, msg).as_ref());
        out
    }
}

/// HMAC-SHA256 in counter mode: deterministic, and unpredictable without the seed.
pub struct Rng {
    key: hmac::Key,
    ctr: u64,
    buf: [u8; 32],
    pos: usize,
}

impl Rng {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            ctr: 0,
            buf: [0; 32],
            pos: 32,
        }
    }

    fn byte(&mut self) -> u8 {
        if self.pos == 32 {
            self.buf
                .copy_from_slice(hmac::sign(&self.key, &self.ctr.to_be_bytes()).as_ref());
            self.ctr += 1;
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    pub fn u64(&mut self) -> u64 {
        (0..8).fold(0u64, |a, _| (a << 8) | u64::from(self.byte()))
    }

    /// A number in `0..n` (`n` > 0); the bias is far below anything visible.
    pub fn below(&mut self, n: usize) -> usize {
        (self.u64() % n.max(1) as u64) as usize
    }

    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi.saturating_sub(lo) + 1)
    }

    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }

    pub fn chars(&mut self, alphabet: &[u8], n: usize) -> String {
        (0..n)
            .map(|_| alphabet[self.below(alphabet.len())] as char)
            .collect()
    }
}

pub const LOWER_DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
pub const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
pub const HEX: &[u8] = b"0123456789abcdef";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const AWS_SECRET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BCRYPT: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// What kind of internal app the decoy pretends to be. Never a named real product.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Wiki,
    Files,
    Builds,
    Storage,
}

impl Product {
    pub fn noun(self) -> &'static str {
        match self {
            Self::Wiki => "knowledge base",
            Self::Files => "file portal",
            Self::Builds => "build server",
            Self::Storage => "storage console",
        }
    }
}

/// Where a credential was planted. Its id names it in alerts and in Palisade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaitId {
    Env,
    Git,
    Compose,
    Aws,
    PhpBak,
    SqlDump,
    Notes,
}

impl BaitId {
    pub const ALL: [BaitId; 7] = [
        Self::Env,
        Self::Git,
        Self::Compose,
        Self::Aws,
        Self::PhpBak,
        Self::SqlDump,
        Self::Notes,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Git => "git",
            Self::Compose => "compose",
            Self::Aws => "aws",
            Self::PhpBak => "phpbak",
            Self::SqlDump => "sqldump",
            Self::Notes => "notes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredKind {
    /// A user name and password for the fake sign-in.
    Login,
    /// A key or token sent as a bearer or API key.
    Key,
}

/// One honeytoken the decoy plants. Used anywhere, it means that file leaked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cred {
    pub kind: CredKind,
    /// A bait id, "dashboard" for keys shown after a fake sign-in, or "panel" for the puzzle's key.
    pub source: &'static str,
    /// Login: the user name. Key: empty.
    pub user: String,
    pub secret: String,
}

#[derive(Debug, Clone)]
pub struct Bait {
    pub id: BaitId,
    /// The path, with `{ym}` standing for the current year and month where it has one.
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct Persona {
    pub product: Product,
    pub org: String,
    pub slug: String,
    pub domain: String,
    /// The page title: org plus the app's name.
    pub app: String,
    pub hue: u16,
    pub font: &'static str,
    pub cookie: String,
    pub user_field: &'static str,
    pub pass_field: &'static str,
    pub csrf_field: &'static str,
    pub login_path: &'static str,
    /// The signed-in area, without a trailing slash.
    pub home: String,
    pub api: &'static str,
    /// The crawler maze's docs root, without a trailing slash.
    pub maze_root: &'static str,
    /// The puzzle's folder, without a trailing slash (see [`crate::panel`]).
    pub panel_root: &'static str,
    pub frame_header: bool,
    pub bait: Vec<Bait>,
    pub creds: Vec<Cred>,
    /// Fake people for the user list and the dump.
    pub people: Vec<(String, String)>,
    pub db_name: String,
    pub db_password: String,
    pub repo: String,
}

const ORG_A: &[&str] = &[
    "Harbor", "Cedar", "North", "Granite", "Willow", "Copper", "Blue", "Summit", "River", "Oak",
    "Pine", "Iron", "Silver", "Maple", "Stone", "Bright", "Lake", "Fox", "Elm", "Hollow", "Amber",
    "Birch", "Coral", "Delta",
];
const ORG_B: &[&str] = &[
    "Ridge",
    "Field",
    "Works",
    "Point",
    "Labs",
    "Creek",
    "Valley",
    "Bay",
    "Systems",
    "Studio",
    "Group",
    "Partners",
    "Logistics",
    "Supply",
    "Dental",
    "Print",
    "Freight",
    "Solar",
    "Media",
    "Analytics",
];
const FIRST: &[&str] = &[
    "anna", "ben", "carla", "dev", "elena", "farid", "greta", "hugo", "ines", "jonas", "kai",
    "lena", "marco", "nora", "omar", "petra", "rui", "sara", "tomas", "uma", "viktor", "wen",
    "yara", "zoe", "liam", "maya", "noah", "iris",
];
const LAST: &[&str] = &[
    "meyer", "okafor", "silva", "novak", "berg", "haas", "lund", "costa", "ivanova", "kim",
    "moreau", "patel", "reyes", "schulz", "tanaka", "weber", "nilsen", "brandt", "romero", "chen",
];
const SERVICE: &[&str] = &[
    "svc-backup",
    "deploy",
    "ops",
    "admin-ro",
    "sysadmin",
    "it-admin",
    "automation",
    "monitor",
    "svc-sync",
    "maint",
];
const WORDS: &[&str] = &[
    "copper", "lantern", "river", "orbit", "maple", "falcon", "harbor", "quartz", "meadow",
    "cobalt", "ember", "glacier", "willow", "summit", "tundra", "violet", "canyon", "pixel",
    "anchor", "breeze", "cinder", "dune", "fjord", "garnet",
];

fn title(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| {
        f.to_uppercase().collect::<String>() + c.as_str()
    })
}

impl Persona {
    pub fn derive(seed: &Seed) -> Self {
        let mut r = seed.rng("product");
        let product = *r.pick(&[
            Product::Wiki,
            Product::Files,
            Product::Builds,
            Product::Storage,
        ]);
        let mut r = seed.rng("org");
        let org = format!("{} {}", r.pick(ORG_A), r.pick(ORG_B));
        let slug = org.to_lowercase().replace(' ', "-");
        let initials: String = org
            .split(' ')
            .filter_map(|w| w.chars().next())
            .collect::<String>()
            .to_lowercase();
        let mut r = seed.rng("domain");
        let domain = format!(
            "{slug}{}",
            r.pick(&[".lan", ".internal", ".corp", ".intra"])
        );
        let mut r = seed.rng("app");
        let name = match product {
            Product::Wiki => *r.pick(&["Knowledge Base", "Team Wiki", "Handbook", "Docs"]),
            Product::Files => *r.pick(&["File Portal", "Share", "Transfer", "Drive"]),
            Product::Builds => *r.pick(&["Build Server", "CI", "Deploy Console", "Pipelines"]),
            Product::Storage => *r.pick(&["Storage Manager", "NAS", "Backup Console", "Vault"]),
        };
        let app = format!("{org} {name}");
        let hue = (seed.rng("hue").below(360)) as u16;
        let font = *seed.rng("font").pick(&[
            "system-ui, sans-serif",
            "Helvetica, Arial, sans-serif",
            "\"Segoe UI\", Roboto, sans-serif",
            "Verdana, Geneva, sans-serif",
        ]);
        let mut r = seed.rng("cookie");
        let cookie = match r.below(5) {
            0 => format!("{initials}_session"),
            1 => "sid".to_owned(),
            2 => "session_id".to_owned(),
            3 => format!("_{initials}_sess"),
            _ => format!("{}_auth", slug.replace('-', "_")),
        };
        let mut r = seed.rng("fields");
        let user_field = *r.pick(&["username", "user", "login", "email"]);
        let pass_field = *r.pick(&["password", "pass", "passwd"]);
        let csrf_field = *r.pick(&["_token", "csrf_token", "authenticity_token", "_csrf"]);
        let mut r = seed.rng("paths");
        let login_path = *r.pick(&[
            "/login",
            "/signin",
            "/auth/login",
            "/account/login",
            "/admin/login",
            "/user/login",
        ]);
        let home = match product {
            Product::Wiki => *r.pick(&["/wiki", "/kb", "/app", "/space"]),
            Product::Files => *r.pick(&["/files", "/share", "/app", "/drive"]),
            Product::Builds => *r.pick(&["/builds", "/ci", "/console", "/jobs"]),
            Product::Storage => *r.pick(&["/storage", "/nas", "/console", "/admin"]),
        }
        .to_owned();
        let api = *r.pick(&["/api/v1", "/api/v2", "/api", "/rest/api/1"]);
        let frame_header = seed.rng("headers").chance(60);
        let maze_root = crate::maze::root_for(product, &mut seed.rng("maze:root"));

        let mut r = seed.rng("bait");
        let backup_dir = *r.pick(&["/backup", "/backups", "/db", "/dump", "/export"]);
        let mut bait = vec![
            Bait {
                id: BaitId::Env,
                path: "/.env".into(),
            },
            Bait {
                id: BaitId::Git,
                path: "/.git/config".into(),
            },
            Bait {
                id: BaitId::Notes,
                path: (*r.pick(&[
                    "/pentest-notes.md",
                    "/docs/pentest-notes.md",
                    "/notes/pentest.md",
                    "/security/pentest-report.md",
                ]))
                .into(),
            },
        ];
        // Four of the rest, so the set differs between installs too.
        let mut rest = vec![
            Bait {
                id: BaitId::Compose,
                path: (*r.pick(&[
                    "/docker-compose.yml",
                    "/docker-compose.yaml",
                    "/compose.yml",
                ]))
                .into(),
            },
            Bait {
                id: BaitId::Aws,
                path: "/.aws/credentials".into(),
            },
            Bait {
                id: BaitId::PhpBak,
                path: (*r.pick(&[
                    "/config.php.bak",
                    "/config.inc.php.bak",
                    "/settings.php.bak",
                    "/config.old",
                ]))
                .into(),
            },
            Bait {
                id: BaitId::SqlDump,
                path: format!("{backup_dir}/{{db}}-{{ym}}.sql.gz"),
            },
        ];
        let drop = r.below(rest.len() + 1);
        if drop < rest.len() {
            rest.remove(drop);
        }
        bait.extend(rest);

        let mut r = seed.rng("people");
        let mut people: Vec<(String, String)> = Vec::new();
        while people.len() < 12 {
            let (f, l) = (*r.pick(FIRST), *r.pick(LAST));
            let user = match r.below(3) {
                0 => format!("{f}.{l}"),
                1 => format!("{}{l}", &f[..1]),
                _ => format!("{f}{}", &l[..1]),
            };
            if !people.iter().any(|(u, _)| *u == user) {
                people.push((user, format!("{} {}", title(f), title(l))));
            }
        }
        let mut r = seed.rng("db");
        let db_name = format!(
            "{}_{}",
            initials,
            r.pick(&["prod", "app", "main", "portal", "data"])
        );
        let db_password = r.chars(ALNUM, 24);
        let repo = (*r.pick(&["infra", "deploy", "platform", "ops", "portal", "config"])).into();

        let creds = derive_creds(seed, &bait, &people);
        Self {
            product,
            org,
            slug,
            domain,
            app,
            hue,
            font,
            cookie,
            user_field,
            pass_field,
            csrf_field,
            login_path,
            home,
            api,
            maze_root,
            panel_root: crate::panel::root_for(seed),
            frame_header,
            bait,
            creds,
            people,
            db_name,
            db_password,
            repo,
        }
    }

    /// The credential planted in `source` of `kind`, if there is one.
    pub fn cred(&self, source: &str, kind: CredKind) -> Option<&Cred> {
        self.creds
            .iter()
            .find(|c| c.source == source && c.kind == kind)
    }

    pub fn keys_in(&self, source: &str) -> impl Iterator<Item = &Cred> {
        self.creds
            .iter()
            .filter(move |c| c.source == source && c.kind == CredKind::Key)
    }

    /// The bait served at `path` this month (or last month, so a link copied
    /// at the turn of the month still works), if any.
    pub fn bait_at(&self, path: &str, days: i64) -> Option<&Bait> {
        let (y, m, _) = civil(days);
        let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
        self.bait.iter().find(|b| {
            if b.path.contains("{ym}") {
                [(y, m), (py, pm)]
                    .iter()
                    .any(|&(y, m)| self.bait_path(b, y, m) == path)
            } else {
                b.path == path
            }
        })
    }

    /// A bait's path for one year and month.
    pub fn bait_path(&self, b: &Bait, y: i64, m: u32) -> String {
        b.path
            .replace("{db}", &self.db_name.replace('_', "-"))
            .replace("{ym}", &format!("{y:04}-{m:02}"))
    }

    /// Paths to list as "Disallow" in robots.txt: the hints that lead to bait.
    pub fn robots_hints(&self) -> Vec<String> {
        let mut v = vec![
            format!("{}/", self.home),
            format!("{}/", self.api),
            format!("{}/", self.maze_root),
        ];
        for b in &self.bait {
            if let Some((dir, _)) = b.path.rsplit_once('/')
                && !dir.is_empty()
                && !dir.starts_with("/.")
                && !v.iter().any(|x| x == &format!("{dir}/"))
            {
                v.push(format!("{dir}/"));
            }
        }
        v
    }
}

fn password(r: &mut Rng) -> String {
    if r.chance(50) {
        // Looks typed by a person, but has 60+ bits.
        format!(
            "{}-{}-{}{}{}",
            r.pick(WORDS),
            r.pick(WORDS),
            r.pick(WORDS),
            r.range(10, 99),
            r.pick(&["!", "#", "$", "%", "&", "*", "?"])
        )
    } else {
        r.chars(ALNUM, 18)
    }
}

fn derive_creds(seed: &Seed, bait: &[Bait], people: &[(String, String)]) -> Vec<Cred> {
    let mut r = seed.rng("creds");
    let key_prefix = *r.pick(&["", "sk_", "api_", "pat_", "tok_", "key-"]);
    let mut users: Vec<String> = Vec::new();
    let mut user = |r: &mut Rng| loop {
        let u = if r.chance(50) {
            (*r.pick(SERVICE)).to_owned()
        } else {
            people[r.below(people.len())].0.clone()
        };
        let u = if users.contains(&u) {
            format!("{u}{}", r.range(2, 9))
        } else {
            u
        };
        if !users.contains(&u) {
            users.push(u.clone());
            return u;
        }
    };
    let mut out = Vec::new();
    for b in bait {
        let src = b.id.id();
        let mut login = |r: &mut Rng, out: &mut Vec<Cred>| {
            let u = user(r);
            out.push(Cred {
                kind: CredKind::Login,
                source: src,
                user: u,
                secret: password(r),
            });
        };
        match b.id {
            BaitId::Env => {
                login(&mut r, &mut out);
                out.push(Cred {
                    kind: CredKind::Key,
                    source: src,
                    user: String::new(),
                    secret: format!("{key_prefix}{}", r.chars(LOWER_DIGITS, 32)),
                });
            }
            BaitId::Compose | BaitId::PhpBak | BaitId::Notes => login(&mut r, &mut out),
            BaitId::Git => out.push(Cred {
                kind: CredKind::Key,
                source: src,
                user: String::new(),
                secret: r.chars(HEX, 40),
            }),
            BaitId::Aws => out.push(Cred {
                kind: CredKind::Key,
                source: src,
                user: format!("AKIA{}", r.chars(BASE32, 16)),
                secret: r.chars(AWS_SECRET, 40),
            }),
            BaitId::SqlDump => out.push(Cred {
                kind: CredKind::Key,
                source: src,
                user: String::new(),
                secret: format!("{key_prefix}{}", r.chars(LOWER_DIGITS, 32)),
            }),
        }
    }
    for _ in 0..2 {
        out.push(Cred {
            kind: CredKind::Key,
            source: "dashboard",
            user: String::new(),
            secret: format!("{key_prefix}{}", r.chars(LOWER_DIGITS, 32)),
        });
    }
    // Its own label, so decoys made before the puzzle keep every other credential.
    out.push(Cred {
        kind: CredKind::Key,
        source: "panel",
        user: String::new(),
        secret: format!(
            "{key_prefix}{}",
            seed.rng("panel:key").chars(LOWER_DIGITS, 32)
        ),
    });
    out
}

/// A fake bcrypt hash: right shape, matches nothing.
pub fn fake_bcrypt(r: &mut Rng) -> String {
    format!("$2y$10${}", r.chars(BCRYPT, 53))
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(b: u8) -> Seed {
        Seed::new([b; SEED_LEN])
    }

    #[test]
    fn same_seed_same_persona_and_creds() {
        let a = Persona::derive(&seed(7));
        let b = Persona::derive(&seed(7));
        assert_eq!(a.app, b.app);
        assert_eq!(a.creds, b.creds);
        assert_eq!(a.login_path, b.login_path);
    }

    #[test]
    fn seeds_differ_in_what_a_scanner_sees() {
        let mut apps = std::collections::HashSet::new();
        let mut cookies = std::collections::HashSet::new();
        for i in 0..40u8 {
            let p = Persona::derive(&seed(i));
            apps.insert(p.app.clone());
            cookies.insert(p.cookie.clone());
            // Every credential is unique within a persona.
            let mut s = std::collections::HashSet::new();
            for c in &p.creds {
                assert!(s.insert(c.secret.clone()));
                assert!(c.secret.len() >= 16, "{c:?}");
            }
            let users: Vec<_> = p
                .creds
                .iter()
                .filter(|c| c.kind == CredKind::Login)
                .map(|c| &c.user)
                .collect();
            let unique: std::collections::HashSet<_> = users.iter().collect();
            assert_eq!(users.len(), unique.len());
            assert!(p.bait.len() >= 6 && p.bait.len() <= 7);
        }
        assert!(apps.len() > 25 && cookies.len() > 10);
    }

    #[test]
    fn labelled_outputs_are_independent() {
        let s = seed(1);
        assert_ne!(s.derive("org"), s.derive("hue"));
        assert_eq!(s.derive("org"), s.derive("org"));
    }

    #[test]
    fn dump_path_follows_the_month() {
        let p = (0..50u8)
            .map(|i| Persona::derive(&seed(i)))
            .find(|p| p.bait.iter().any(|b| b.id == BaitId::SqlDump))
            .expect("some persona has a dump");
        let b = p
            .bait
            .iter()
            .find(|b| b.id == BaitId::SqlDump)
            .expect("dump");
        // 2026-12-19 is day 20806.
        assert_eq!(civil(20_806), (2026, 12, 19));
        let now = p.bait_path(b, 2026, 12);
        let last = p.bait_path(b, 2026, 11);
        assert!(now.ends_with("-2026-12.sql.gz"));
        assert!(p.bait_at(&now, 20_806).is_some());
        assert!(p.bait_at(&last, 20_806).is_some());
        assert!(p.bait_at(&p.bait_path(b, 2026, 10), 20_806).is_none());
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_783), (2024, 3, 1));
    }
}
