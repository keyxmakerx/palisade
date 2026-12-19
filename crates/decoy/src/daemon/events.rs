//! Events waiting for the link: deduped per address and face each minute,
//! bounded, oldest dropped first. A flood fills nothing.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::proto::{Event, MAX_TEXT, Signal, clean};

/// Events held while central is away.
pub const SPOOL: usize = 1000;
const DEDUP: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Spool {
    q: Mutex<VecDeque<Event>>,
    seen: Mutex<HashMap<(String, String, Signal, String), Instant>>,
    dropped: Mutex<u64>,
}

impl Spool {
    /// Queue an event unless the same address did the same thing this minute.
    pub fn push(&self, mut e: Event) {
        let key = (e.ip.clone(), e.face.clone(), e.signal, e.source.clone());
        {
            let mut s = self.seen.lock().unwrap_or_else(|p| p.into_inner());
            if s.len() > 20_000 {
                s.retain(|_, t| t.elapsed() < DEDUP);
            }
            if s.get(&key).is_some_and(|t| t.elapsed() < DEDUP) {
                return;
            }
            s.insert(key, Instant::now());
        }
        e.path = clean(&e.path, MAX_TEXT);
        e.user_agent = clean(&e.user_agent, MAX_TEXT);
        e.detail = clean(&e.detail, MAX_TEXT);
        e.user = clean(&e.user, 64);
        e.method = clean(&e.method, 16);
        let mut q = self.q.lock().unwrap_or_else(|p| p.into_inner());
        if q.len() >= SPOOL {
            q.pop_front();
            *self.dropped.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        }
        q.push_back(e);
    }

    /// Up to `n` events to send; [`Spool::sent`] removes them once central has them.
    pub fn peek(&self, n: usize) -> (Vec<Event>, u64) {
        let q = self.q.lock().unwrap_or_else(|p| p.into_inner());
        let d = *self.dropped.lock().unwrap_or_else(|p| p.into_inner());
        (q.iter().take(n).cloned().collect(), d)
    }

    pub fn sent(&self, n: usize, dropped: u64) {
        let mut q = self.q.lock().unwrap_or_else(|p| p.into_inner());
        let n = n.min(q.len());
        q.drain(..n);
        let mut d = self.dropped.lock().unwrap_or_else(|p| p.into_inner());
        *d = d.saturating_sub(dropped);
    }

    pub fn dropped(&self) -> u64 {
        *self.dropped.lock().unwrap_or_else(|p| p.into_inner())
    }
}

const SCRIPTS: &[&str] = &[
    "curl/",
    "wget/",
    "python-requests",
    "python-httpx",
    "python-urllib",
    "aiohttp",
    "go-http-client",
    "node-fetch",
    "axios/",
    "undici",
    "okhttp",
    "libwww-perl",
    "java/",
    "ruby",
    "powershell",
    "httpie",
    "nuclei",
    "zgrab",
    "masscan",
];
const AGENTS: &[&str] = &[
    "gptbot",
    "chatgpt",
    "oai-searchbot",
    "openai",
    "claudebot",
    "claude-user",
    "claude-web",
    "anthropic",
    "perplexity",
    "ccbot",
    "bytespider",
    "amazonbot",
    "google-extended",
    "cohere",
    "meta-externalagent",
    "diffbot",
    "youbot",
    "mistral",
];

/// Labels for an event. Never a reason to ban on their own.
pub fn tags(ua: &str, sec_fetch: bool, fast: bool) -> Vec<String> {
    let l = ua.to_ascii_lowercase();
    let mut t = Vec::new();
    if fast {
        t.push("fast".to_owned());
    }
    if l.is_empty() || SCRIPTS.iter().any(|s| l.contains(s)) {
        t.push("script".to_owned());
    }
    if AGENTS.iter().any(|s| l.contains(s)) {
        t.push("ai-agent".to_owned());
    }
    if l.starts_with("mozilla/") && !sec_fetch {
        t.push("no-sec-fetch".to_owned());
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ip: &str, face: &str) -> Event {
        Event {
            at: 1,
            ip: ip.into(),
            face: face.into(),
            signal: Signal::Medium,
            method: "GET".into(),
            path: "/.env\u{1b}".into(),
            user_agent: String::new(),
            detail: String::new(),
            source: String::new(),
            user: String::new(),
            key: String::new(),
            pw: String::new(),
            tags: Vec::new(),
        }
    }

    #[test]
    fn dedup_bound_and_ack() {
        let s = Spool::default();
        s.push(ev("192.0.2.1", "bait"));
        s.push(ev("192.0.2.1", "bait"));
        s.push(ev("192.0.2.1", "login"));
        let (v, _) = s.peek(10);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, "/.env");
        s.sent(1, 0);
        assert_eq!(s.peek(10).0.len(), 1);
        for i in 0..(SPOOL + 5) {
            s.push(ev(&format!("10.0.{}.{}", i / 250, i % 250), "bait"));
        }
        assert_eq!(s.peek(SPOOL * 2).0.len(), SPOOL);
        assert!(s.dropped() >= 5);
    }

    #[test]
    fn tags_label_tools_and_agents() {
        assert_eq!(tags("curl/8.5.0", false, false), ["script"]);
        assert!(
            tags("Mozilla/5.0 (compatible; GPTBot/1.2)", false, true).contains(&"ai-agent".into())
        );
        assert_eq!(
            tags("Mozilla/5.0 Firefox", true, false),
            Vec::<String>::new()
        );
        assert_eq!(tags("Mozilla/5.0 Firefox", false, false), ["no-sec-fetch"]);
    }
}
