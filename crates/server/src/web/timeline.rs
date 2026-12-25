//! Timeline page: every sensor's events, with correlated incidents on top.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;

use super::admin::fmt_ts;
use super::session::Auth;
use super::{Nav, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::timeline::Item;

/// Rows per page, incidents shown, events listed in each, and events read per sensor.
const PAGE_SIZE: usize = 100;
const INCIDENTS: usize = 20;
const INCIDENT_ROWS: usize = 25;
const READ: i64 = 10_000;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/timeline", get(page))
}

pub struct Row {
    at: String,
    host: String,
    sensor: &'static str,
    title: String,
    detail: String,
    href: String,
    linked: bool,
}

pub struct IncidentView {
    host: String,
    span: String,
    sensors: String,
    rows: Vec<Row>,
    /// Older events of it that are only in the list below.
    more: usize,
}

#[derive(Template)]
#[template(path = "timeline.html")]
struct TimelinePage {
    nav: Nav,
    q: Q,
    range: &'static str,
    /// Hosts with events in the range, and the chosen one.
    hosts: Vec<String>,
    /// Each sensor with its events under the other filters.
    sensors: Vec<(&'static str, usize)>,
    warnings: Vec<String>,
    /// Sensors with more events than the page reads.
    cut: String,
    incidents: Vec<IncidentView>,
    rows: Vec<Row>,
    total: usize,
    page: usize,
    pages: usize,
}

/// The badge colour for a sensor.
pub(super) fn sensor_class(s: &str) -> &'static str {
    match s {
        "ClamAV" => "badge-danger",
        "Canary" => "badge-warn",
        "Honeytoken" => "badge-danger",
        "Integrity" => "badge-info",
        "CrowdSec" => "badge-accent",
        _ => "badge-muted",
    }
}

impl TimelinePage {
    fn sensor_class(&self, s: &str) -> &'static str {
        sensor_class(s)
    }

    /// This page for another range, with the filters kept.
    fn ranged(&self, range: &str) -> String {
        self.q.link(range, 0)
    }

    fn link(&self, page: usize) -> String {
        self.q.link(self.range, page)
    }

    fn filtered(&self) -> bool {
        !(self.q.host.is_empty() && self.q.sensor.is_empty() && self.q.q.is_empty())
    }
}

#[derive(Deserialize, Default)]
struct Q {
    #[serde(default)]
    range: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    sensor: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: usize,
}

impl Q {
    fn link(&self, range: &str, page: usize) -> String {
        let mut out = format!("/timeline?range={range}");
        for (k, v) in [
            ("host", &self.host),
            ("sensor", &self.sensor),
            ("q", &self.q),
        ] {
            if !v.is_empty() {
                out.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        if page > 0 {
            out.push_str(&format!("&page={page}"));
        }
        out
    }
}

/// The search box: words every event must (or, with `-`, must not) contain,
/// and dates. `field:value` for any other field is searched as it stands, so
/// addresses and rule names with a colon still match.
#[derive(Default, Debug, PartialEq)]
struct Search {
    words: Vec<(String, bool)>,
    since: Option<i64>,
    until: Option<i64>,
}

impl Search {
    fn parse(q: &str, now: i64, offset: i64) -> (Self, Vec<String>) {
        let mut out = Self::default();
        let mut warnings = Vec::new();
        for t in super::search::parse(q) {
            let date = || super::search::date(&t.value, now, offset);
            match t.field.as_deref() {
                Some("after" | "since") => match date() {
                    Some(d) => out.since = Some(d),
                    None => warnings.push(format!("Not a date: {}", t.value)),
                },
                Some("before" | "until") => match date() {
                    Some(d) => out.until = Some(d),
                    None => warnings.push(format!("Not a date: {}", t.value)),
                },
                Some(f) => {
                    let sep = if t.exact { '=' } else { ':' };
                    let word = format!("{f}{sep}{}", t.value);
                    out.words.push((word.to_lowercase(), t.negate));
                }
                None => out.words.push((t.value.to_lowercase(), t.negate)),
            }
        }
        (out, warnings)
    }

    fn matches(&self, i: &Item) -> bool {
        if self.since.is_some_and(|d| i.at < d) || self.until.is_some_and(|d| i.at >= d) {
            return false;
        }
        if self.words.is_empty() {
            return true;
        }
        let text = format!("{}\n{}\n{}\n{}", i.host, i.sensor, i.title, i.detail).to_lowercase();
        self.words.iter().all(|(w, not)| text.contains(w) != *not)
    }
}

pub(super) fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn row(i: &Item, linked: bool) -> Row {
    Row {
        at: fmt_ts(i.at),
        host: i.host.clone(),
        sensor: i.sensor,
        title: i.title.clone(),
        detail: i.detail.clone(),
        href: i.href.clone(),
        linked,
    }
}

async fn page(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    Query(mut q): Query<Q>,
) -> Response {
    let (s, u) = match auth.require(Role::Operator) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (range, days) = match q.range.as_str() {
        "24h" => ("24h", 1),
        "30d" => ("30d", 30),
        _ => ("7d", 7),
    };
    if !crate::timeline::SENSORS.contains(&q.sensor.as_str()) {
        q.sensor.clear();
    }
    let now = crate::db::now_ms();
    let (search, warnings) = Search::parse(&q.q, now, super::tz_offset_ms(&headers));
    let (mut items, cut) = crate::timeline::collect_up_to(&st, now - days * 86_400_000, READ).await;
    let mut hosts: Vec<String> = items.iter().map(|i| i.host.clone()).collect();
    if !q.host.is_empty() {
        hosts.push(q.host.clone());
        items.retain(|i| i.host == q.host);
    }
    hosts.sort();
    hosts.dedup();
    // Incidents come from every sensor's events, then only those with a match are shown.
    let incidents = crate::timeline::incidents(&items);
    items.retain(|i| search.matches(i));
    let sensors = crate::timeline::SENSORS
        .iter()
        .map(|n| (*n, items.iter().filter(|i| i.sensor == *n).count()))
        .collect();
    if !q.sensor.is_empty() {
        items.retain(|i| i.sensor == q.sensor);
    }
    let total = items.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = q.page.min(pages - 1);
    let rows = items
        .iter()
        .skip(page * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|i| row(i, incidents.iter().any(|x| x.holds(i))))
        .collect();
    let incidents = if page == 0 {
        incidents
            .iter()
            .filter(|x| items.iter().any(|i| x.holds(i)))
            .take(INCIDENTS)
            .map(|x| IncidentView {
                host: x.host.clone(),
                span: format!("{} to {}", fmt_ts(x.first), fmt_ts(x.last)),
                sensors: x.sensors.join(" + "),
                rows: x
                    .items
                    .iter()
                    .rev()
                    .take(INCIDENT_ROWS)
                    .map(|i| row(i, true))
                    .collect(),
                more: x.items.len().saturating_sub(INCIDENT_ROWS),
            })
            .collect()
    } else {
        Vec::new()
    };
    render(
        axum::http::StatusCode::OK,
        &TimelinePage {
            nav: Nav::new("timeline", &s, &u),
            q,
            range,
            hosts,
            sensors,
            warnings,
            cut: cut.join(", "),
            incidents,
            rows,
            total,
            page,
            pages,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(at: i64, title: &str, detail: &str) -> Item {
        Item {
            at,
            host: "nas".into(),
            sensor: "Falco",
            title: title.into(),
            detail: detail.into(),
            href: String::new(),
        }
    }

    #[test]
    fn words_dates_and_colons() {
        let m = |q: &str, i: &Item| Search::parse(q, 10 * 86_400_000, 0).0.matches(i);
        let i = item(9 * 86_400_000, "Terminal shell", "user=root ip=fe:80");
        assert!(m("", &i));
        assert!(m("SHELL root", &i), "every word, any case");
        assert!(!m("shell alice", &i));
        assert!(m("nas falco", &i), "host and sensor count as text");
        assert!(!m("shell -root", &i));
        assert!(m("user=root", &i), "an unknown field is plain text");
        assert!(m("fe:80", &i));
        assert!(m("since:2d", &i) && !m("since:12h", &i));
        assert!(m("before:1970-01-11", &i) && !m("before:1970-01-10", &i));
        assert_eq!(Search::parse("after:soon", 0, 0).1.len(), 1);
    }

    #[test]
    fn links_keep_the_filters() {
        let q = Q {
            host: "nas 2".into(),
            q: "a&b".into(),
            ..Q::default()
        };
        assert_eq!(
            q.link("30d", 2),
            "/timeline?range=30d&host=nas+2&q=a%26b&page=2"
        );
        assert_eq!(Q::default().link("7d", 0), "/timeline?range=7d");
    }
}
