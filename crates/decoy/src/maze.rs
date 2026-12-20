//! The crawler maze: an internal docs site that is huge, finite and the same on every visit.
//!
//! Built the way iocaine and Nepenthes build theirs (a Markov chain over a
//! corpus, links to more generated pages), but inside decoyd and keyed by the
//! persona's seed, so pages are a pure function of `HMAC(seed, path)` and no
//! two installs share a URL or a sentence order. There is no state and no
//! disk: a page is a few KB of text drawn from tables built once.
//!
//! The URL grammar is strict, like a real CMS: `{root}/{section}/{year}/{n}-{slug}`,
//! with year listings paged as `.../{year}/page/{k}`. Anything off the grammar,
//! a wrong slug for an id, or an item not "published" yet is a 404, so a scanner
//! can't tell the maze from a site by asking for nonsense. The site grows: items
//! of the current year appear as their date passes, and the front page's
//! "Latest" list moves weekly.
//!
//! Pages link to 5 to 15 other pages and to one or two lures (the sign-in or a
//! bait file), never to anything outside the decoy. No visitor text is echoed.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::OnceLock;

use crate::persona::{BaitId, Persona, Product, Rng, Seed, civil};

/// The first "founding" year is counted back from this, so a site's age never shifts.
const BASE_YEAR: i64 = 2026;
/// Most items in one section and year.
const MAX_ITEMS: usize = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DateFmt {
    Iso,
    Long,
    Slash,
}

#[derive(Debug, Clone)]
pub struct Section {
    pub slug: &'static str,
    pub name: &'static str,
}

/// The maze's shape for one persona.
#[derive(Debug, Clone)]
pub struct Maze {
    /// The docs root, without a trailing slash (also in [`Persona::maze_root`]).
    pub root: &'static str,
    pub sections: Vec<Section>,
    /// The first year with pages.
    pub founded: i64,
    product: Product,
    date_fmt: DateFmt,
    crumbs: bool,
    related: &'static str,
    per_page: usize,
}

/// What the maze answers for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A page: its title and the HTML for inside `<main>`.
    Page {
        title: String,
        body: String,
    },
    Redirect(String),
    NotFound,
}

/// One item page's identity.
struct Item {
    title: String,
    slug: String,
    day: i64,
    author: usize,
}

const WIKI: &[(&str, &str)] = &[
    ("ops", "Operations"),
    ("it", "IT"),
    ("onboarding", "Onboarding"),
    ("security", "Security"),
    ("network", "Network"),
    ("finance", "Finance"),
    ("people", "People"),
    ("engineering", "Engineering"),
    ("facilities", "Facilities"),
    ("projects", "Projects"),
    ("support", "Support"),
    ("policies", "Policies"),
];
const FILES: &[(&str, &str)] = &[
    ("shared", "Shared"),
    ("clients", "Clients"),
    ("templates", "Templates"),
    ("contracts", "Contracts"),
    ("reports", "Reports"),
    ("marketing", "Marketing"),
    ("finance", "Finance"),
    ("it", "IT"),
    ("training", "Training"),
    ("archive", "Archive"),
];
const BUILDS: &[(&str, &str)] = &[
    ("services", "Services"),
    ("deploy", "Deployments"),
    ("incidents", "Incidents"),
    ("infra", "Infrastructure"),
    ("releases", "Releases"),
    ("oncall", "On-call"),
    ("testing", "Testing"),
    ("security", "Security"),
    ("database", "Databases"),
    ("monitoring", "Monitoring"),
];
const STORAGE: &[(&str, &str)] = &[
    ("backups", "Backups"),
    ("volumes", "Volumes"),
    ("network", "Network"),
    ("hardware", "Hardware"),
    ("maintenance", "Maintenance"),
    ("replication", "Replication"),
    ("shares", "Users and shares"),
    ("security", "Security"),
    ("monitoring", "Monitoring"),
    ("recovery", "Recovery"),
];

const TOPICS: &[&str] = &[
    "Backup",
    "VPN access",
    "Firewall rules",
    "Printer setup",
    "Password rotation",
    "Mail relay",
    "DNS changes",
    "Laptop setup",
    "Badge access",
    "Database restore",
    "Certificate renewal",
    "Patch window",
    "Storage quota",
    "Guest Wi-Fi",
    "On-call handover",
    "Single sign-on",
    "Log retention",
    "Offsite copy",
    "Access review",
    "Vendor contacts",
    "Network map",
    "Shared calendar",
    "Server room",
    "Phone system",
    "Remote desktop",
    "Antivirus",
    "Account cleanup",
    "Monitoring alerts",
];
const TOPICS_WIKI: &[&str] = &[
    "New starter",
    "Expense claims",
    "Meeting rooms",
    "Holiday requests",
    "Office move",
    "Leaver",
    "Team charter",
];
const TOPICS_FILES: &[&str] = &[
    "Client folder",
    "Shared links",
    "Sync client",
    "Contract storage",
    "Brand assets",
    "Quarterly report",
    "Upload limits",
];
const TOPICS_BUILDS: &[&str] = &[
    "Release",
    "Rollback",
    "Build agent",
    "Registry cleanup",
    "Staging refresh",
    "Flaky tests",
    "Deploy key",
    "Schema migration",
];
const TOPICS_STORAGE: &[&str] = &[
    "Snapshot schedule",
    "Disk replacement",
    "Array rebuild",
    "Replication lag",
    "UPS test",
    "Volume archive",
    "Firmware update",
    "Share permissions",
];
const KINDS: &[&str] = &[
    "runbook",
    "checklist",
    "notes",
    "how-to",
    "FAQ",
    "overview",
    "policy",
    "review",
    "plan",
    "guide",
    "known issues",
    "meeting notes",
    "postmortem",
];
const QUALIFIERS: &[&str] = &["Quarterly", "Updated", "Old", "New", "Weekly", "Draft"];
const LONG_MON: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 for 1 January of `y`.
fn jan1(y: i64) -> i64 {
    // Inverse of `civil` for the first of January (Howard Hinnant's days_from_civil).
    let y = y - 1;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = 306; // 1 January counted from 1 March of the year before.
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn year_len(y: i64) -> i64 {
    jan1(y + 1) - jan1(y)
}

/// Escape for HTML text and attribute values.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    for w in s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
    {
        if !out.is_empty() {
            out.push('-');
        }
        out.push_str(&w.to_ascii_lowercase());
    }
    out
}

/// The docs root for a persona: never the signed-in area, the API or a bait directory.
pub fn root_for(product: Product, rng: &mut Rng) -> &'static str {
    rng.pick(match product {
        Product::Wiki => &["/docs", "/articles", "/pages", "/handbook", "/library"][..],
        Product::Files => &["/docs", "/help", "/library", "/guides", "/articles"][..],
        Product::Builds => &["/docs", "/runbooks", "/reports", "/handbook", "/changelog"][..],
        Product::Storage => &["/docs", "/kb", "/runbooks", "/guides", "/help"][..],
    })
}

// ---- text ----

/// An order-2 word Markov chain over the corpus, built once per product.
struct Chain {
    words: Vec<&'static str>,
    next: HashMap<(u32, u32), Vec<u32>>,
    starts: Vec<(u32, u32)>,
}

const COMMON: &str = include_str!("../corpus/common.txt");

impl Chain {
    fn build(extra: &'static str) -> Self {
        let mut words: Vec<&'static str> = Vec::new();
        let mut index: HashMap<&'static str, u32> = HashMap::new();
        let mut next: HashMap<(u32, u32), Vec<u32>> = HashMap::new();
        let mut starts = Vec::new();
        for line in COMMON.lines().chain(extra.lines()) {
            let ids: Vec<u32> = line
                .split_whitespace()
                .map(|w| {
                    *index.entry(w).or_insert_with(|| {
                        words.push(w);
                        u32::try_from(words.len() - 1).unwrap_or(0)
                    })
                })
                .collect();
            if ids.len() < 3 {
                continue;
            }
            starts.push((ids[0], ids[1]));
            for w in ids.windows(3) {
                next.entry((w[0], w[1])).or_default().push(w[2]);
            }
        }
        Self {
            words,
            next,
            starts,
        }
    }

    fn get(product: Product) -> &'static Chain {
        static C: OnceLock<[Chain; 4]> = OnceLock::new();
        let all = C.get_or_init(|| {
            [
                Chain::build(include_str!("../corpus/wiki.txt")),
                Chain::build(include_str!("../corpus/files.txt")),
                Chain::build(include_str!("../corpus/builds.txt")),
                Chain::build(include_str!("../corpus/storage.txt")),
            ]
        });
        &all[match product {
            Product::Wiki => 0,
            Product::Files => 1,
            Product::Builds => 2,
            Product::Storage => 3,
        }]
    }

    /// One sentence, at most 32 words, with the `@` slots filled from the persona.
    fn sentence(&self, r: &mut Rng, p: &Persona, days: i64, fmt: DateFmt) -> String {
        let (mut a, mut b) = *r.pick(&self.starts);
        let mut out: Vec<String> = Vec::new();
        let fill = |w: &str, r: &mut Rng| -> String {
            let (core, tail) = match w.find(|c: char| !c.is_ascii_alphanumeric() && c != '@') {
                Some(i) => w.split_at(i),
                None => (w, ""),
            };
            let v = match core {
                "@org" => p.org.clone(),
                "@app" => p.app.clone(),
                "@person" => p.people[r.below(p.people.len())].1.clone(),
                "@host" => format!(
                    "{}.{}",
                    r.pick(&["files", "db", "backup", "mail", "nas", "git", "registry"]),
                    p.domain
                ),
                "@num" => r.range(2, 14).to_string(),
                "@day" => fmt_day(days - r.range(3, 120) as i64, fmt),
                _ => return w.to_owned(),
            };
            v + tail
        };
        out.push(fill(self.words[a as usize], r));
        out.push(fill(self.words[b as usize], r));
        while out.len() < 32 {
            let Some(n) = self.next.get(&(a, b)) else {
                break;
            };
            let c = *r.pick(n);
            out.push(fill(self.words[c as usize], r));
            (a, b) = (b, c);
        }
        let mut s = out.join(" ");
        if !s.ends_with(['.', '?', '!']) {
            s.push('.');
        }
        s
    }
}

fn fmt_day(days: i64, fmt: DateFmt) -> String {
    let (y, m, d) = civil(days);
    match fmt {
        DateFmt::Iso => format!("{y:04}-{m:02}-{d:02}"),
        DateFmt::Long => format!("{d} {} {y}", LONG_MON[(m as usize - 1).min(11)]),
        DateFmt::Slash => format!("{d:02}/{m:02}/{y:04}"),
    }
}

// ---- the site ----

impl Maze {
    pub fn new(p: &Persona, seed: &Seed) -> Self {
        let all = match p.product {
            Product::Wiki => WIKI,
            Product::Files => FILES,
            Product::Builds => BUILDS,
            Product::Storage => STORAGE,
        };
        let mut r = seed.rng("maze:sections");
        let mut pool: Vec<(&'static str, &'static str)> = all.to_vec();
        let n = r.range(4, 7);
        let mut sections = Vec::new();
        while sections.len() < n && !pool.is_empty() {
            let (slug, name) = pool.remove(r.below(pool.len()));
            sections.push(Section { slug, name });
        }
        let mut r = seed.rng("maze:style");
        Self {
            root: p.maze_root,
            sections,
            founded: BASE_YEAR - r.range(1, 5) as i64,
            product: p.product,
            date_fmt: *r.pick(&[DateFmt::Iso, DateFmt::Long, DateFmt::Slash]),
            crumbs: r.chance(70),
            related: *r.pick(&["Related", "See also", "Related pages", "More in this space"]),
            per_page: *r.pick(&[20, 25, 30, 50]),
        }
    }

    /// True for paths the maze answers (or 404s) itself.
    pub fn owns(&self, path: &str) -> bool {
        path == self.root
            || path
                .strip_prefix(self.root)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Items in one section and year, ever.
    fn count(&self, seed: &Seed, s: usize, year: i64) -> usize {
        seed.rng(&format!("maze:count:{}:{year}", self.sections[s].slug))
            .range(24, MAX_ITEMS)
    }

    /// Items of one section and year published by `days`.
    fn visible(&self, seed: &Seed, s: usize, year: i64, days: i64) -> usize {
        let (cur, _, _) = civil(days);
        if year < self.founded || year > cur {
            return 0;
        }
        let total = self.count(seed, s, year);
        if year < cur {
            return total;
        }
        let into = days - jan1(year);
        let n = (into * total as i64) / year_len(year) + 1;
        usize::try_from(n).unwrap_or(0).min(total)
    }

    /// The day item `n` (from 1) was published.
    fn item_day(&self, seed: &Seed, s: usize, year: i64, n: usize) -> i64 {
        let total = self.count(seed, s, year) as i64;
        jan1(year) + ((n as i64 - 1) * year_len(year)) / total.max(1)
    }

    fn item(&self, p: &Persona, seed: &Seed, s: usize, year: i64, n: usize) -> Item {
        let mut r = seed.rng(&format!("maze:item:{}:{year}:{n}", self.sections[s].slug));
        let extra = match self.product {
            Product::Wiki => TOPICS_WIKI,
            Product::Files => TOPICS_FILES,
            Product::Builds => TOPICS_BUILDS,
            Product::Storage => TOPICS_STORAGE,
        };
        let topic = if r.chance(40) {
            *r.pick(extra)
        } else {
            *r.pick(TOPICS)
        };
        let kind = *r.pick(KINDS);
        let mut title = format!("{topic} {kind}");
        if r.chance(15) {
            title = format!("{} {}", r.pick(QUALIFIERS), title.to_lowercase());
        }
        let slug = slugify(&title);
        Item {
            title,
            slug,
            day: self.item_day(seed, s, year, n),
            author: r.below(p.people.len()),
        }
    }

    fn item_path(&self, s: usize, year: i64, n: usize, it: &Item) -> String {
        format!(
            "{}/{}/{year}/{n}-{}",
            self.root, self.sections[s].slug, it.slug
        )
    }

    fn pages_in(&self, visible: usize) -> usize {
        visible.div_ceil(self.per_page).max(1)
    }

    /// Item pages that exist on `days`: the size a crawler could walk.
    pub fn size(&self, seed: &Seed, days: i64) -> usize {
        let (cur, _, _) = civil(days);
        (0..self.sections.len())
            .flat_map(|s| (self.founded..=cur).map(move |y| (s, y)))
            .map(|(s, y)| self.visible(seed, s, y, days))
            .sum()
    }

    /// The newest item's path on `days`, for previews.
    pub fn sample_path(&self, p: &Persona, seed: &Seed, days: i64) -> Option<String> {
        let (cur, _, _) = civil(days);
        let (s, y, n) = (0..self.sections.len())
            .filter_map(|s| {
                let n = self.visible(seed, s, cur, days);
                (n > 0).then_some((s, cur, n))
            })
            .max_by_key(|&(s, y, n)| self.item_day(seed, s, y, n))?;
        let it = self.item(p, seed, s, y, n);
        Some(self.item_path(s, y, n, &it))
    }

    /// The answer for `path` (which [`Maze::owns`]) on day `days`.
    pub fn answer(&self, p: &Persona, seed: &Seed, path: &str, days: i64) -> Answer {
        let Some(rest) = path.strip_prefix(self.root) else {
            return Answer::NotFound;
        };
        if rest.is_empty() {
            return Answer::Redirect(format!("{}/", self.root));
        }
        let parts: Vec<&str> = rest[1..].split('/').collect();
        let (cur, _, _) = civil(days);
        let section = |slug: &str| self.sections.iter().position(|s| s.slug == slug);
        let year = |y: &str| {
            y.parse::<i64>()
                .ok()
                .filter(|v| v.to_string() == y && (self.founded..=cur).contains(v))
        };
        match parts.as_slice() {
            [""] => self.front(p, seed, days),
            [sec] => match section(sec) {
                Some(_) => Answer::Redirect(format!("{}/{sec}/", self.root)),
                None => Answer::NotFound,
            },
            [sec, ""] => match section(sec) {
                Some(s) => self.section_page(seed, s, days),
                None => Answer::NotFound,
            },
            [sec, y] => match (section(sec), year(y)) {
                (Some(_), Some(_)) => Answer::Redirect(format!("{}/{sec}/{y}/", self.root)),
                _ => Answer::NotFound,
            },
            [sec, y, ""] => match (section(sec), year(y)) {
                (Some(s), Some(y)) => self.year_page(p, seed, s, y, 1, days),
                _ => Answer::NotFound,
            },
            [sec, y, "page", k] => {
                let (Some(s), Some(yv)) = (section(sec), year(y)) else {
                    return Answer::NotFound;
                };
                let Some(k) = k
                    .parse::<usize>()
                    .ok()
                    .filter(|v| v.to_string() == *k && *v >= 1)
                else {
                    return Answer::NotFound;
                };
                if k == 1 {
                    return Answer::Redirect(format!("{}/{sec}/{y}/", self.root));
                }
                if k > self.pages_in(self.visible(seed, s, yv, days)) {
                    return Answer::NotFound;
                }
                self.year_page(p, seed, s, yv, k, days)
            }
            [sec, y, leaf] => {
                let (Some(s), Some(yv)) = (section(sec), year(y)) else {
                    return Answer::NotFound;
                };
                let Some((n, slug)) = leaf.split_once('-') else {
                    return Answer::NotFound;
                };
                let Some(n) = n
                    .parse::<usize>()
                    .ok()
                    .filter(|v| v.to_string() == n && *v >= 1)
                else {
                    return Answer::NotFound;
                };
                if n > self.visible(seed, s, yv, days) {
                    return Answer::NotFound;
                }
                let it = self.item(p, seed, s, yv, n);
                if it.slug != slug {
                    return Answer::NotFound;
                }
                self.item_page(p, seed, s, yv, n, &it, days)
            }
            _ => Answer::NotFound,
        }
    }

    fn crumbs(&self, trail: &[(String, String)]) -> String {
        if !self.crumbs {
            return String::new();
        }
        let mut s = format!(
            "<p class=\"muted\"><a href=\"{}/\">Docs</a>",
            esc(self.root)
        );
        for (href, label) in trail {
            let _ = write!(s, " / <a href=\"{}\">{}</a>", esc(href), esc(label));
        }
        s.push_str("</p>");
        s
    }

    fn front(&self, p: &Persona, seed: &Seed, days: i64) -> Answer {
        let (cur, _, _) = civil(days);
        let mut b = String::from("<section class=\"card\"><h1>Documentation</h1>");
        let _ = write!(
            b,
            "<p>How-to pages, notes and reviews for {}. Pick a section, or start with the newest pages below.</p><ul>",
            esc(&p.org)
        );
        for (s, sec) in self.sections.iter().enumerate() {
            let n: usize = (self.founded..=cur)
                .map(|y| self.visible(seed, s, y, days))
                .sum();
            let _ = write!(
                b,
                "<li><a href=\"{}/{}/\">{}</a> <span class=\"muted\">{n} pages</span></li>",
                esc(self.root),
                sec.slug,
                esc(sec.name)
            );
        }
        b.push_str("</ul></section>");
        // "Latest" moves once a week, like a site someone keeps.
        let week = days - days.rem_euclid(7);
        let mut latest: Vec<(i64, usize, i64, usize)> = Vec::new();
        for s in 0..self.sections.len() {
            for y in [cur, cur - 1] {
                let v = self.visible(seed, s, y, week);
                for n in (v.saturating_sub(2) + 1..=v).rev() {
                    latest.push((self.item_day(seed, s, y, n), s, y, n));
                }
                if v > 0 {
                    break;
                }
            }
        }
        latest.sort_by(|a, b| b.cmp(a));
        b.push_str("<section class=\"card\"><h2>Latest</h2><table><tbody>");
        for &(day, s, y, n) in latest.iter().take(8) {
            let it = self.item(p, seed, s, y, n);
            let _ = write!(
                b,
                "<tr><td><a href=\"{}\">{}</a></td><td>{}</td><td>{}</td></tr>",
                esc(&self.item_path(s, y, n, &it)),
                esc(&it.title),
                esc(self.sections[s].name),
                fmt_day(day, self.date_fmt)
            );
        }
        b.push_str("</tbody></table></section>");
        Answer::Page {
            title: "Documentation".into(),
            body: b,
        }
    }

    fn section_page(&self, seed: &Seed, s: usize, days: i64) -> Answer {
        let (cur, _, _) = civil(days);
        let sec = &self.sections[s];
        let mut b = self.crumbs(&[]);
        let _ = write!(b, "<section class=\"card\"><h1>{}</h1><ul>", esc(sec.name));
        for y in (self.founded..=cur).rev() {
            let n = self.visible(seed, s, y, days);
            if n > 0 {
                let _ = write!(
                    b,
                    "<li><a href=\"{}/{}/{y}/\">{y}</a> <span class=\"muted\">{n} pages</span></li>",
                    esc(self.root),
                    sec.slug
                );
            }
        }
        b.push_str("</ul></section>");
        Answer::Page {
            title: sec.name.into(),
            body: b,
        }
    }

    fn year_page(&self, p: &Persona, seed: &Seed, s: usize, y: i64, k: usize, days: i64) -> Answer {
        let sec = &self.sections[s];
        let v = self.visible(seed, s, y, days);
        let pages = self.pages_in(v);
        let mut b = self.crumbs(&[(format!("{}/{}/", self.root, sec.slug), sec.name.into())]);
        let _ = write!(
            b,
            "<section class=\"card\"><h1>{} · {y}</h1><table><thead><tr><th>Page</th><th>Author</th><th>Date</th></tr></thead><tbody>",
            esc(sec.name)
        );
        // Newest first, like most CMS listings.
        let hi = v.saturating_sub((k - 1) * self.per_page);
        let lo = hi.saturating_sub(self.per_page);
        for n in (lo + 1..=hi).rev() {
            let it = self.item(p, seed, s, y, n);
            let _ = write!(
                b,
                "<tr><td><a href=\"{}\">{}</a></td><td>{}</td><td>{}</td></tr>",
                esc(&self.item_path(s, y, n, &it)),
                esc(&it.title),
                esc(&p.people[it.author].1),
                fmt_day(it.day, self.date_fmt)
            );
        }
        b.push_str("</tbody></table>");
        if pages > 1 {
            b.push_str("<p>");
            let base = format!("{}/{}/{y}/", self.root, sec.slug);
            if k > 1 {
                let prev = if k == 2 {
                    base.clone()
                } else {
                    format!("{base}page/{}", k - 1)
                };
                let _ = write!(b, "<a href=\"{}\">Newer</a> ", esc(&prev));
            }
            let _ = write!(b, "<span class=\"muted\">Page {k} of {pages}</span>");
            if k < pages {
                let _ = write!(b, " <a href=\"{}page/{}\">Older</a>", esc(&base), k + 1);
            }
            b.push_str("</p>");
        }
        b.push_str("</section>");
        Answer::Page {
            title: format!("{} {y}", sec.name),
            body: b,
        }
    }

    /// A lure on the attacker's path: the sign-in or a bait file the persona serves.
    fn lure(&self, p: &Persona, r: &mut Rng, days: i64) -> (String, &'static str) {
        let (y, m, _) = civil(days);
        let choices: Vec<(String, &'static str)> = p
            .bait
            .iter()
            .filter_map(|b| {
                let text = match b.id {
                    BaitId::Notes => "the last security review",
                    BaitId::Compose => "the compose file",
                    BaitId::SqlDump => "this month's export",
                    BaitId::PhpBak => "the old config",
                    BaitId::Env | BaitId::Git | BaitId::Aws => return None,
                };
                Some((p.bait_path(b, y, m), text))
            })
            .collect();
        if choices.is_empty() || r.chance(45) {
            (p.login_path.to_owned(), "Sign in to edit this page")
        } else {
            r.pick(&choices).clone()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn item_page(
        &self,
        p: &Persona,
        seed: &Seed,
        s: usize,
        y: i64,
        n: usize,
        it: &Item,
        days: i64,
    ) -> Answer {
        let sec = &self.sections[s];
        let path = self.item_path(s, y, n, it);
        let mut r = Rng::new(&seed.mac("maze:page", path.as_bytes()));
        let chain = Chain::get(self.product);
        let mut b = self.crumbs(&[
            (format!("{}/{}/", self.root, sec.slug), sec.name.into()),
            (format!("{}/{}/{y}/", self.root, sec.slug), y.to_string()),
        ]);
        let updated = (it.day + r.range(0, 200) as i64).min(days);
        let _ = write!(
            b,
            "<article class=\"card\"><h1>{}</h1><p class=\"muted\">{} · {} · updated {}</p>",
            esc(&it.title),
            esc(&p.people[it.author].1),
            fmt_day(it.day, self.date_fmt),
            fmt_day(updated, self.date_fmt)
        );
        let paras = r.range(3, 6);
        let steps_at = (it.title.contains("runbook")
            || it.title.contains("checklist")
            || it.title.contains("how-to"))
        .then(|| r.range(1, paras - 1));
        let (lure_href, lure_text) = self.lure(p, &mut r, days);
        let lure_at = r.range(0, paras - 1);
        for i in 0..paras {
            b.push_str("<p>");
            let k = r.range(2, 5);
            for j in 0..k {
                if j > 0 {
                    b.push(' ');
                }
                b.push_str(&esc(&chain.sentence(&mut r, p, days, self.date_fmt)));
            }
            if i == lure_at {
                let _ = write!(
                    b,
                    " See <a href=\"{}\">{}</a>.",
                    esc(&lure_href),
                    esc(lure_text)
                );
            }
            b.push_str("</p>");
            if steps_at == Some(i) {
                b.push_str("<ol>");
                for _ in 0..r.range(3, 6) {
                    let _ = write!(
                        b,
                        "<li>{}</li>",
                        esc(&chain.sentence(&mut r, p, days, self.date_fmt))
                    );
                }
                b.push_str("</ol>");
            }
        }
        b.push_str("</article>");
        // Links: neighbours in the same year, then related pages anywhere.
        let v = self.visible(seed, s, y, days);
        let mut links: Vec<(String, String)> = Vec::new();
        if n > 1 {
            let prev = self.item(p, seed, s, y, n - 1);
            links.push((self.item_path(s, y, n - 1, &prev), prev.title));
        }
        if n < v {
            let next = self.item(p, seed, s, y, n + 1);
            links.push((self.item_path(s, y, n + 1, &next), next.title));
        }
        let (cur, _, _) = civil(days);
        let want = r.range(5, 13);
        let mut tries = 0;
        while links.len() < want && tries < 40 {
            tries += 1;
            let rs = r.below(self.sections.len());
            let ry = self.founded + r.below((cur - self.founded + 1) as usize) as i64;
            let rv = self.visible(seed, rs, ry, days);
            if rv == 0 {
                continue;
            }
            let rn = r.range(1, rv);
            if (rs, ry, rn) == (s, y, n) {
                continue;
            }
            let other = self.item(p, seed, rs, ry, rn);
            let href = self.item_path(rs, ry, rn, &other);
            if !links.iter().any(|(h, _)| *h == href) {
                links.push((href, other.title));
            }
        }
        let _ = write!(
            b,
            "<section class=\"card\"><h2>{}</h2><ul>",
            esc(self.related)
        );
        for (href, title) in &links {
            let _ = write!(b, "<li><a href=\"{}\">{}</a></li>", esc(href), esc(title));
        }
        b.push_str("</ul></section>");
        Answer::Page {
            title: it.title.clone(),
            body: b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::SEED_LEN;

    // 2026-12-19.
    const TODAY: i64 = 20_806;

    fn maze(b: u8) -> (Persona, Seed, Maze) {
        let seed = Seed::new([b; SEED_LEN]);
        let p = Persona::derive(&seed);
        let m = Maze::new(&p, &seed);
        (p, seed, m)
    }

    fn links(body: &str) -> Vec<String> {
        body.split("href=\"")
            .skip(1)
            .filter_map(|s| s.split('"').next())
            .map(|s| s.replace("&amp;", "&"))
            .collect()
    }

    #[test]
    fn jan1_matches_civil() {
        for y in 1970..2100 {
            assert_eq!(civil(jan1(y)), (y, 1, 1), "{y}");
        }
        assert_eq!(year_len(2024), 366);
        assert_eq!(year_len(2026), 365);
    }

    #[test]
    fn pages_are_stable_and_differ_between_installs() {
        let (p, s, m) = maze(3);
        let path = m.sample_path(&p, &s, TODAY).expect("sample");
        let a = m.answer(&p, &s, &path, TODAY);
        assert_eq!(a, m.answer(&p, &s, &path, TODAY));
        let Answer::Page { body, .. } = a else {
            panic!("not a page: {path}");
        };
        assert!(body.len() > 400 && body.len() < 32 * 1024);
        let (p2, s2, m2) = maze(4);
        assert_ne!(
            m2.sample_path(&p2, &s2, TODAY),
            Some(path.clone()),
            "another seed, another site"
        );
        assert!(m.size(&s, TODAY) > 500);
    }

    #[test]
    fn every_link_resolves_and_stays_inside() {
        for b in 0..12u8 {
            let (p, s, m) = maze(b);
            let mut todo = vec![format!("{}/", m.root)];
            let mut seen = std::collections::HashSet::new();
            while let Some(path) = todo.pop() {
                if !seen.insert(path.clone()) || seen.len() > 60 {
                    continue;
                }
                match m.answer(&p, &s, &path, TODAY) {
                    Answer::Page { body, .. } => {
                        for l in links(&body) {
                            assert!(l.starts_with('/'), "only local links: {l}");
                            if l == p.login_path || p.bait_at(&l, TODAY).is_some() {
                                continue;
                            }
                            assert!(m.owns(&l), "a link leaves the maze: {l}");
                            todo.push(l);
                        }
                    }
                    other => panic!("{path} answered {other:?}"),
                }
            }
            assert!(seen.len() > 20);
        }
    }

    #[test]
    fn bogons_are_404_and_dirs_redirect() {
        let (p, s, m) = maze(5);
        let sample = m.sample_path(&p, &s, TODAY).expect("sample");
        let (dir, leaf) = sample.rsplit_once('/').expect("leaf");
        let (n, _) = leaf.split_once('-').expect("id");
        let sec = m.sections[0].slug;
        let nf = |path: &str| m.answer(&p, &s, path, TODAY) == Answer::NotFound;
        assert!(nf(&format!("{dir}/{n}-wrong-slug")));
        assert!(nf(&format!("{dir}/0{n}-x")));
        assert!(nf(&format!("{sample}/")));
        assert!(nf(&format!("{}/nope/", m.root)));
        assert!(nf(&format!("{}/{sec}/1999/", m.root)));
        assert!(nf(&format!("{}/{sec}/2027/", m.root)));
        assert!(nf(&format!("{}/{sec}/2026/page/999", m.root)));
        assert!(nf(&format!("{}/{sec}/2026/page/02", m.root)));
        assert!(nf(&format!("{}/a/b/c/d/e", m.root)));
        assert_eq!(
            m.answer(&p, &s, m.root, TODAY),
            Answer::Redirect(format!("{}/", m.root))
        );
        assert_eq!(
            m.answer(&p, &s, &format!("{}/{sec}", m.root), TODAY),
            Answer::Redirect(format!("{}/{sec}/", m.root))
        );
        assert!(m.owns(m.root) && m.owns(&sample));
        assert!(!m.owns(&format!("{}x", m.root)));
    }

    #[test]
    fn the_site_grows_with_the_calendar() {
        let (p, s, m) = maze(6);
        let early = m.size(&s, TODAY - 60);
        assert!(m.size(&s, TODAY) > early);
        // A page published today does not exist yesterday.
        let path = m.sample_path(&p, &s, TODAY).expect("sample");
        let then = (0..400)
            .map(|d| TODAY - d)
            .find(|&d| m.answer(&p, &s, &path, d) == Answer::NotFound)
            .expect("unpublished once");
        assert!(then < TODAY);
    }

    #[test]
    fn roots_never_hit_other_faces() {
        for b in 0..60u8 {
            let (p, _, m) = maze(b);
            assert!(!m.owns(&p.home) && !m.owns(p.api) && !m.owns(p.login_path));
            assert!(p.robots_hints().contains(&format!("{}/", m.root)));
        }
    }
}
