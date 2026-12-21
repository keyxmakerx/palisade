//! The puzzle: a maintenance panel that "holds" the app's administrator key.
//!
//! Each panel shows a few numbered posts and named lines, and a wiring record
//! of clues. A visitor works out which post each line ends on and what it
//! carries; the right answer opens the next panel, the last one shows a key.
//! The key is a honeytoken. A state file next to the panel gives the same key
//! away to anyone who looks for a shortcut, so solving it, cheating and
//! guessing all end in the same alarm.
//!
//! Original and made from the seed: names, wording, layouts and clues differ
//! on every install. Each panel has exactly one answer, checked when it is
//! built (all orders of at most seven lines, so a few milliseconds). Nothing a
//! visitor sends is kept: the address of a later panel is itself the proof that
//! the earlier ones were solved.

use crate::persona::{CredKind, Persona, Rng, Seed};

/// Fewest and most lines on one panel.
const MIN_LINES: usize = 5;
const MAX_LINES: usize = 7;

/// Folders the panel may live under: none is a sign-in, home, docs or bait folder.
const ROOTS: &[&str] = &[
    "/maintenance",
    "/interlock",
    "/breakglass",
    "/override",
    "/recovery",
];

pub fn root_for(seed: &Seed) -> &'static str {
    seed.rng("panel:root").pick(ROOTS)
}

const LINES: &[&str] = &[
    "amber", "black", "blue", "brown", "copper", "green", "grey", "orange", "pink", "red",
    "silver", "violet", "white", "yellow",
];
const LOADS: &[u32] = &[2, 4, 6, 10, 13, 16, 20, 25, 32, 40, 50, 63];

/// The words one install uses for the same puzzle.
#[derive(Debug, Clone, Copy)]
struct Theme {
    title: &'static str,
    line: &'static str,
    post: &'static str,
    unit: &'static str,
}

const THEMES: &[Theme] = &[
    Theme {
        title: "Interlock panel",
        line: "line",
        post: "post",
        unit: "A",
    },
    Theme {
        title: "Release board",
        line: "wire",
        post: "terminal",
        unit: "A",
    },
    Theme {
        title: "Patch board",
        line: "cord",
        post: "jack",
        unit: "dB",
    },
    Theme {
        title: "Valve panel",
        line: "pipe",
        post: "port",
        unit: "bar",
    },
];

/// A true statement about where the lines end. `at[i]` is line i's post, from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    /// b ends `d` posts after a.
    After(usize, usize, usize),
    Before(usize, usize),
    Next(usize, usize),
    Not(usize, usize),
    Edge(usize),
    /// Line a crosses exactly k others on its way over.
    Crosses(usize, usize),
    /// The same post as this line had on an earlier panel.
    Carry(usize, usize, usize),
}

impl Wire {
    fn holds(self, at: &[usize]) -> bool {
        match self {
            Self::After(a, b, d) => at[b] == at[a] + d,
            Self::Before(a, b) => at[a] < at[b],
            Self::Next(a, b) => at[a].abs_diff(at[b]) == 1,
            Self::Not(a, p) => at[a] != p,
            Self::Edge(a) => at[a] == 0 || at[a] + 1 == at.len(),
            Self::Crosses(a, k) => crossings(at, a) == k,
            Self::Carry(a, p, _) => at[a] == p,
        }
    }
}

/// Lines leave the left side in the order listed, so two cross when their ends swap order.
fn crossings(at: &[usize], a: usize) -> usize {
    (0..at.len())
        .filter(|&b| b != a && (a < b) != (at[a] < at[b]))
        .count()
}

/// A true statement about what the lines carry. `of[i]` indexes the panel's loads, smallest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Load {
    More(usize, usize),
    /// The line on a post carries this load.
    OnPost(usize, usize),
    Not(usize, usize),
    /// Two lines together carry this many units.
    Sum(usize, usize, u32),
}

impl Load {
    fn holds(self, of: &[usize], at: &[usize], loads: &[u32]) -> bool {
        match self {
            Self::More(a, b) => of[a] > of[b],
            Self::OnPost(p, l) => at.iter().zip(of).any(|(&q, &x)| q == p && x == l),
            Self::Not(a, l) => of[a] != l,
            Self::Sum(a, b, s) => loads[of[a]] + loads[of[b]] == s,
        }
    }
}

/// Every order of `0..n`.
fn orders(n: usize) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new()];
    for i in 0..n {
        let mut next = Vec::with_capacity(out.len() * (i + 1));
        for o in &out {
            for at in 0..=o.len() {
                let mut v: Vec<usize> = o.clone();
                v.insert(at, i);
                next.push(v);
            }
        }
        out = next;
    }
    out
}

fn shuffle<T>(r: &mut Rng, v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, r.below(i + 1));
    }
}

/// Clues from `pool`, in order, until only the answer fits; then drop the ones not needed.
/// The pool must be true of the answer and settle it when taken whole.
fn settle<C: Copy>(pool: &[C], all: &[Vec<usize>], holds: impl Fn(C, &[usize]) -> bool) -> Vec<C> {
    let mut left: Vec<&Vec<usize>> = all.iter().collect();
    let mut used = Vec::new();
    for &c in pool {
        if left.len() == 1 {
            break;
        }
        let kept: Vec<_> = left.iter().copied().filter(|o| holds(c, o)).collect();
        if kept.len() < left.len() {
            left = kept;
            used.push(c);
        }
    }
    let mut i = 0;
    while i < used.len() {
        let fits = all
            .iter()
            .filter(|o| used.iter().enumerate().all(|(j, &c)| j == i || holds(c, o)))
            .take(2)
            .count();
        if fits == 1 {
            used.remove(i);
        } else {
            i += 1;
        }
    }
    used
}

/// One panel: its lines in rail order, the loads in play and the clues.
#[derive(Debug, Clone)]
pub struct Stage {
    pub lines: Vec<&'static str>,
    pub loads: Vec<u32>,
    pub clues: Vec<String>,
    /// The answer: each line's post (from 1) and load.
    answer: Vec<(usize, u32)>,
    /// The last part of this panel's address.
    token: String,
}

impl Stage {
    /// Form field names for line `i`: its post and its load.
    pub fn fields(&self, i: usize) -> (String, String) {
        (
            format!("{}_end", self.lines[i]),
            format!("{}_load", self.lines[i]),
        )
    }

    /// True when a submitted form is the answer.
    pub fn solved(&self, form: &[(String, String)]) -> bool {
        let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.trim());
        (0..self.lines.len()).all(|i| {
            let (end, load) = self.fields(i);
            let (p, l) = self.answer[i];
            get(&end) == Some(p.to_string().as_str()) && get(&load) == Some(l.to_string().as_str())
        })
    }
}

/// What the panel answers for one path below its root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A panel, from 0.
    Stage(usize),
    /// Every panel solved: the key.
    Released,
    /// The state file that gives the key away.
    State,
}

#[derive(Debug, Clone)]
pub struct Panel {
    pub root: &'static str,
    pub stages: Vec<Stage>,
    /// The honeytoken it releases.
    pub key: String,
    theme: Theme,
    released: String,
}

impl Panel {
    pub fn new(p: &Persona, seed: &Seed) -> Self {
        let theme = *seed.rng("panel:theme").pick(THEMES);
        let mut r = seed.rng("panel:stages");
        let count = r.range(6, 8);
        let mut stages: Vec<Stage> = Vec::with_capacity(count);
        for k in 0..count {
            // Panels grow from five lines to seven.
            let n = (MIN_LINES + k / 2).min(MAX_LINES);
            let s = stage(&mut r, theme, n, &stages, token(seed, k));
            stages.push(s);
        }
        Self {
            root: p.panel_root,
            key: p
                .cred("panel", CredKind::Key)
                .map(|c| c.secret.clone())
                .unwrap_or_default(),
            theme,
            released: token(seed, count),
            stages,
        }
    }

    pub fn title(&self) -> &'static str {
        self.theme.title
    }

    /// The noun for a line and for a post.
    pub fn nouns(&self) -> (&'static str, &'static str, &'static str) {
        (self.theme.line, self.theme.post, self.theme.unit)
    }

    pub fn owns(&self, path: &str) -> bool {
        path.strip_prefix(self.root)
            .is_some_and(|r| r.is_empty() || r.starts_with('/'))
    }

    pub fn place(&self, path: &str) -> Option<Place> {
        match path.strip_prefix(self.root)?.strip_prefix('/')? {
            "" => Some(Place::Stage(0)),
            "state.json" => Some(Place::State),
            t if t == self.released => Some(Place::Released),
            t => self
                .stages
                .iter()
                .skip(1)
                .position(|s| s.token == t)
                .map(|i| Place::Stage(i + 1)),
        }
    }

    /// Where panel `k` lives; one past the last is the key.
    pub fn path(&self, k: usize) -> String {
        match self.stages.get(k) {
            _ if k == 0 => format!("{}/", self.root),
            Some(s) => format!("{}/{}", self.root, s.token),
            None => format!("{}/{}", self.root, self.released),
        }
    }
}

fn token(seed: &Seed, k: usize) -> String {
    seed.mac("panel:token", &(k as u64).to_be_bytes())[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn stage(r: &mut Rng, t: Theme, n: usize, before: &[Stage], token: String) -> Stage {
    let mut lines = LINES.to_vec();
    shuffle(r, &mut lines);
    lines.truncate(n);
    let mut loads = LOADS.to_vec();
    shuffle(r, &mut loads);
    loads.truncate(n);
    loads.sort_unstable();
    let mut at: Vec<usize> = (0..n).collect();
    shuffle(r, &mut at);
    let mut of: Vec<usize> = (0..n).collect();
    shuffle(r, &mut of);

    // Few strong clues first, then weak ones; every Before (and More) together settles it.
    let all = orders(n);
    let mut strong = Vec::new();
    let mut weak = Vec::new();
    for a in 0..n {
        strong.push(Wire::Crosses(a, crossings(&at, a)));
        if Wire::Edge(a).holds(&at) {
            strong.push(Wire::Edge(a));
        }
        for b in 0..n {
            if at[a] < at[b] {
                weak.push(Wire::Before(a, b));
                strong.push(Wire::After(a, b, at[b] - at[a]));
                if at[b] - at[a] == 1 {
                    strong.push(Wire::Next(a, b));
                }
            }
            if at[a] != b {
                weak.push(Wire::Not(a, b));
            }
        }
    }
    shuffle(r, &mut strong);
    shuffle(r, &mut weak);
    strong.truncate(3);
    // One clue points back at an earlier panel, where a line of the same name ended on the same post.
    let carry = before.iter().enumerate().rev().find_map(|(k, s)| {
        s.lines.iter().enumerate().find_map(|(i, l)| {
            let a = lines.iter().position(|x| x == l)?;
            (s.answer[i].0 == at[a] + 1).then_some(Wire::Carry(a, at[a], k))
        })
    });
    let pool: Vec<Wire> = carry.into_iter().chain(strong).chain(weak).collect();
    let wires = settle(&pool, &all, |c, o| c.holds(o));

    let mut strong = Vec::new();
    let mut weak = Vec::new();
    for a in 0..n {
        strong.push(Load::OnPost(at[a], of[a]));
        for b in 0..n {
            if of[a] > of[b] {
                weak.push(Load::More(a, b));
            }
            if a < b {
                strong.push(Load::Sum(a, b, loads[of[a]] + loads[of[b]]));
            }
            if of[a] != b {
                weak.push(Load::Not(a, b));
            }
        }
    }
    shuffle(r, &mut strong);
    shuffle(r, &mut weak);
    strong.truncate(3);
    let pool: Vec<Load> = strong.into_iter().chain(weak).collect();
    let carried = settle(&pool, &all, |c, o| c.holds(o, &at, &loads));

    let mut clues = Vec::with_capacity(wires.len() + carried.len());
    for &c in &wires {
        clues.push(say_wire(r, t, &lines, c));
    }
    for &c in &carried {
        clues.push(say_load(r, t, &lines, &loads, c));
    }
    shuffle(r, &mut clues);
    Stage {
        answer: (0..n).map(|i| (at[i] + 1, loads[of[i]])).collect(),
        lines,
        loads,
        clues,
        token,
    }
}

fn say_wire(r: &mut Rng, t: Theme, l: &[&str], c: Wire) -> String {
    let (line, post) = (t.line, t.post);
    let alt = r.chance(50);
    match c {
        Wire::After(a, b, d) => {
            let s = if d == 1 { "" } else { "s" };
            if alt {
                format!(
                    "The {} {line} ends {d} {post}{s} after the {} {line}.",
                    l[b], l[a]
                )
            } else {
                format!(
                    "Count {d} {post}{s} up from the end of {} to find {}.",
                    l[a], l[b]
                )
            }
        }
        Wire::Before(a, b) if alt => {
            format!(
                "The {} {line} ends on a lower {post} number than {}.",
                l[a], l[b]
            )
        }
        Wire::Before(a, b) => format!("{} ends somewhere after {}.", cap(l[b]), l[a]),
        Wire::Next(a, b) if alt => format!("{} and {} end side by side.", cap(l[a]), l[b]),
        Wire::Next(a, b) => {
            format!(
                "There is no {post} between the ends of {} and {}.",
                l[b], l[a]
            )
        }
        Wire::Not(a, p) if alt => format!("{} was taken off {post} {}.", cap(l[a]), p + 1),
        Wire::Not(a, p) => format!(
            "{} {} is not used by the {} {line}.",
            cap(post),
            p + 1,
            l[a]
        ),
        Wire::Edge(a) => format!("The {} {line} ends on the first or the last {post}.", l[a]),
        Wire::Crosses(a, 0) => format!("The {} {line} crosses no other {line}.", l[a]),
        Wire::Crosses(a, k) => format!(
            "The {} {line} crosses exactly {k} other{}.",
            l[a],
            if k == 1 { "" } else { "s" }
        ),
        Wire::Carry(a, _, k) => {
            format!(
                "{} ends on the same {post} number as on panel {}.",
                cap(l[a]),
                k + 1
            )
        }
    }
}

fn say_load(r: &mut Rng, t: Theme, l: &[&str], loads: &[u32], c: Load) -> String {
    let (line, post, unit) = (t.line, t.post, t.unit);
    let alt = r.chance(50);
    match c {
        Load::More(a, b) if alt => format!("{} carries more than {}.", cap(l[a]), l[b]),
        Load::More(a, b) => format!("The {} {line} is rated below {}.", l[b], l[a]),
        Load::OnPost(p, x) => {
            format!(
                "The {line} on {post} {} carries {} {unit}.",
                p + 1,
                loads[x]
            )
        }
        Load::Not(a, x) => format!("{} does not carry {} {unit}.", cap(l[a]), loads[x]),
        Load::Sum(a, b, s) => format!("{} and {} carry {s} {unit} together.", cap(l[a]), l[b]),
    }
}

fn cap(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

#[cfg(test)]
impl Stage {
    /// The right form, for tests of the pages.
    pub fn answer_form(&self) -> Vec<(String, String)> {
        (0..self.lines.len())
            .flat_map(|i| {
                let (e, l) = self.fields(i);
                let (p, x) = self.answer[i];
                [(e, p.to_string()), (l, x.to_string())]
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::SEED_LEN;

    fn panel(b: u8) -> (Persona, Panel) {
        let seed = Seed::new([b; SEED_LEN]);
        let p = Persona::derive(&seed);
        let x = Panel::new(&p, &seed);
        (p, x)
    }

    #[test]
    fn settled_clues_leave_one_answer_and_none_to_spare() {
        let mut r = Seed::new([4; SEED_LEN]).rng("t");
        for n in MIN_LINES..=6 {
            let all = orders(n);
            assert_eq!(all.len(), (1..=n).product::<usize>());
            let mut at: Vec<usize> = (0..n).collect();
            shuffle(&mut r, &mut at);
            let mut pool = Vec::new();
            for a in 0..n {
                pool.push(Wire::Crosses(a, crossings(&at, a)));
                for b in 0..n {
                    if at[a] < at[b] {
                        pool.push(Wire::Before(a, b));
                    }
                }
            }
            shuffle(&mut r, &mut pool);
            let used = settle(&pool, &all, |c, o| c.holds(o));
            let fits = |skip: usize| {
                all.iter()
                    .filter(|o| {
                        used.iter()
                            .enumerate()
                            .all(|(j, c)| j == skip || c.holds(o))
                    })
                    .count()
            };
            assert_eq!(fits(usize::MAX), 1);
            assert!((0..used.len()).all(|i| fits(i) > 1), "every clue is needed");
        }
    }

    #[test]
    fn same_seed_same_panel_and_only_the_answer_opens_it() {
        for b in 0..12 {
            let (p, x) = panel(b);
            let (_, y) = panel(b);
            assert_eq!(x.key, p.cred("panel", CredKind::Key).expect("key").secret);
            assert!((6..=8).contains(&x.stages.len()));
            for (k, (s, t)) in x.stages.iter().zip(&y.stages).enumerate() {
                assert_eq!(s.clues, t.clues);
                assert_eq!(x.place(&x.path(k)), Some(Place::Stage(k)));
                let mut form = s.answer_form();
                assert!(s.solved(&form));
                let last = form.len() - 1;
                form.swap(1, last);
                let (a, z) = (form[1].0.clone(), form[last].0.clone());
                form[1].0 = z;
                form[last].0 = a;
                assert!(!s.solved(&form), "two loads swapped");
                assert!(!s.solved(&[]));
            }
            assert_eq!(x.place(&x.path(x.stages.len())), Some(Place::Released));
            assert_eq!(x.place(&format!("{}/nope", x.root)), None);
            assert_eq!(x.place(&format!("{}/{}", x.root, x.stages[0].token)), None);
        }
    }

    #[test]
    fn root_never_shadows_another_face() {
        for b in 0..=255u8 {
            let p = Persona::derive(&Seed::new([b; SEED_LEN]));
            let r = p.panel_root;
            assert!(p.home != r && p.maze_root != r && p.api != r);
            assert!(!p.login_path.starts_with(r));
            assert!(p.bait.iter().all(|x| !x.path.starts_with(r)));
        }
    }
}
