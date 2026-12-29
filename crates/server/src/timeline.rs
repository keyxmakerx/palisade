//! One timeline across sensors: ClamAV detections, canary hits, AIDE and
//! rkhunter findings, Falco alerts and CrowdSec alerts. Events on the same host from two or
//! more different sensors within an hour of each other form an incident.
//! Alerts for them come from [`crate::cases`], or from here when CrowdSec is one of the two.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::app::AppState;

pub const WINDOW_MS: i64 = 3_600_000;

/// CrowdSec alerts put on the timeline; they are already in memory.
const MAX_CROWDSEC: usize = 20_000;

/// Every sensor with events here, as shown.
pub const SENSORS: [&str; 6] = [
    "ClamAV",
    "Canary",
    "Honeytoken",
    "Integrity",
    "Falco",
    "CrowdSec",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub at: i64,
    pub host: String,
    /// One of [`SENSORS`].
    pub sensor: &'static str,
    pub title: String,
    pub detail: String,
    pub href: String,
}

#[derive(Debug, Clone)]
pub struct Incident {
    pub host: String,
    pub first: i64,
    pub last: i64,
    pub sensors: Vec<&'static str>,
    pub items: Vec<Item>,
}

impl Incident {
    /// Whether `i` is one of this incident's events: a chain holds every event
    /// on its host between its first and last.
    pub fn holds(&self, i: &Item) -> bool {
        i.host == self.host && (self.first..=self.last).contains(&i.at)
    }

    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = self
            .items
            .iter()
            .map(|i| format!("{}: {}", i.sensor, i.title))
            .collect();
        parts.dedup();
        let n = parts.len();
        let mut s = parts.into_iter().take(5).collect::<Vec<_>>().join("; ");
        if n > 5 {
            s.push_str(&format!("; and {} more", n - 5));
        }
        s
    }
}

/// The host names CrowdSec machines are linked to. One without a link counts for the host that
/// has its name.
pub async fn crowdsec_names(
    st: &AppState,
    agents: &[crate::db::agents::Agent],
) -> BTreeMap<String, String> {
    let links = match st.db.crowdsec_hosts().await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "could not read which hosts CrowdSec's machines are");
            return BTreeMap::new();
        }
    };
    links
        .into_iter()
        .filter_map(|(machine, agent)| {
            let name = match agent {
                None => crate::canary::hostname(),
                Some(id) => agents.iter().find(|a| a.id == id)?.name.clone(),
            };
            Some((machine, name))
        })
        .collect()
}

/// Events read per sensor for the background check and the host page.
const READ: i64 = 2000;

/// Everything every sensor saw since `since`, newest first.
pub async fn collect(st: &AppState, since: i64) -> Vec<Item> {
    collect_up_to(st, since, READ).await.0
}

/// Like `collect`, reading at most `cap` events per sensor. The second value
/// names the sensors that had more, whose oldest events are left out.
pub async fn collect_up_to(st: &AppState, since: i64, cap: i64) -> (Vec<Item>, Vec<&'static str>) {
    let most = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut cut = Vec::new();
    let agents = st.db.list_agents().await.unwrap_or_default();
    let server = crate::canary::hostname();
    let host = |id: Option<i64>| {
        id.map_or_else(
            || server.clone(),
            |id| {
                agents
                    .iter()
                    .find(|a| a.id == id)
                    .map_or_else(|| format!("agent {id}"), |a| a.name.clone())
            },
        )
    };
    let mut out = Vec::new();
    let f = crate::db::stats::DetectionFilter {
        since: Some(since),
        ..Default::default()
    };
    let list = st.db.list_detections(&f, 0, cap).await.unwrap_or_default();
    if list.len() >= most {
        cut.push("ClamAV");
    }
    for d in list {
        out.push(Item {
            at: d.found_at,
            host: host(d.agent_id),
            sensor: "ClamAV",
            title: d.signature,
            detail: d
                .path
                .split(crate::watch::RAW_MARK)
                .next()
                .unwrap_or(&d.path)
                .to_owned(),
            href: format!("/jobs/{}", d.job_id),
        });
    }
    for (at, details) in st
        .db
        .audit_by_action("CANARY_TRIPPED", since)
        .await
        .unwrap_or_default()
    {
        let (h, rest) = details.split_once(": ").unwrap_or(("?", details.as_str()));
        out.push(Item {
            at,
            host: h.to_owned(),
            sensor: "Canary",
            title: "canary touched".into(),
            detail: rest.to_owned(),
            href: "/admin/canaries".into(),
        });
    }
    for (at, details) in st
        .db
        .audit_by_action("HONEYTOKEN_TRIPPED", since)
        .await
        .unwrap_or_default()
    {
        let (h, rest) = details.split_once(": ").unwrap_or(("?", details.as_str()));
        out.push(Item {
            at,
            host: h.to_owned(),
            sensor: "Honeytoken",
            title: "honeytoken used".into(),
            detail: rest.to_owned(),
            href: "/admin/decoys".into(),
        });
    }
    // Reports carry their findings, so fewer of them are read.
    let reports = (cap / 4).max(500);
    let list = st.db.recent_integrity(reports).await.unwrap_or_default();
    // Newest first over all time: cut only if the oldest one read is still in range.
    if list.len() >= usize::try_from(reports).unwrap_or(usize::MAX)
        && list.last().is_some_and(|r| r.report.ran_at >= since)
    {
        cut.push("Integrity");
    }
    for r in list {
        if r.report.ok || r.report.ran_at < since {
            continue;
        }
        out.push(Item {
            at: r.report.ran_at,
            host: host(r.agent_id),
            sensor: "Integrity",
            title: format!("{} found changes", r.report.tool),
            detail: r.report.summary,
            href: "/integrity".into(),
        });
    }
    let list = st.db.falco_since(since, cap).await.unwrap_or_default();
    if list.len() >= most {
        cut.push("Falco");
    }
    for a in list {
        out.push(Item {
            at: a.alert.at,
            host: host(a.agent_id),
            sensor: "Falco",
            title: a.alert.rule,
            detail: a.alert.output,
            href: "/integrity".into(),
        });
    }
    let linked = crowdsec_names(st, &agents).await;
    for (n, a) in st
        .crowdsec
        .alerts(since, |a| !a.simulated && a.seen_by_machine())
        .into_iter()
        .enumerate()
    {
        if n >= MAX_CROWDSEC {
            cut.push("CrowdSec");
            break;
        }
        out.push(Item {
            at: a.created_at,
            host: linked.get(&a.machine).unwrap_or(&a.machine).clone(),
            sensor: "CrowdSec",
            title: a.scenario.clone(),
            detail: format!("from {} {}", a.value, a.country),
            href: format!(
                "/crowdsec/alerts?q=ip%3D{}",
                url::form_urlencoded::byte_serialize(a.value.as_bytes()).collect::<String>()
            ),
        });
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.at));
    (out, cut)
}

/// Chains of events on one host, each within WINDOW_MS of the previous,
/// that involve at least two different sensors. Newest first.
pub fn incidents(items: &[Item]) -> Vec<Incident> {
    let mut by_host: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
    for i in items {
        by_host.entry(i.host.as_str()).or_default().push(i);
    }
    let mut out = Vec::new();
    for (host, mut list) in by_host {
        list.sort_by_key(|i| i.at);
        let mut chain: Vec<&Item> = Vec::new();
        let mut flush = |chain: &mut Vec<&Item>| {
            let mut sensors: Vec<&'static str> = chain.iter().map(|i| i.sensor).collect();
            sensors.sort_unstable();
            sensors.dedup();
            // Internet noise plus a chatty Falco rule is not an incident on its own.
            if sensors.len() >= 2 && sensors != ["CrowdSec", "Falco"] {
                out.push(Incident {
                    host: host.to_owned(),
                    first: chain[0].at,
                    last: chain[chain.len() - 1].at,
                    sensors,
                    items: chain.iter().map(|i| (*i).clone()).collect(),
                });
            }
            chain.clear();
        };
        for i in list {
            if chain.last().is_some_and(|p| i.at - p.at > WINDOW_MS) {
                flush(&mut chain);
            }
            chain.push(i);
        }
        flush(&mut chain);
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.last));
    out
}

/// Every 5 minutes: look for incidents that need CrowdSec to be one.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            check(&st).await;
        }
    });
}

/// Whether an earlier INCIDENT row (`<host>|<id> <sensors>`) already told of this one: written
/// during it, in the last day, and naming every sensor but CrowdSec.
fn told(inc: &Incident, rows: &[(i64, String)], now: i64) -> bool {
    let since = inc.first.max(now - 24 * WINDOW_MS);
    rows.iter().any(|(at, d)| {
        // A host name may hold spaces and bars.
        let Some((key, sensors)) = d.rsplit_once(' ') else {
            return false;
        };
        let named: Vec<&str> = sensors.split('+').collect();
        *at >= since
            && key.rsplit_once('|').is_some_and(|(h, _)| h == inc.host)
            && inc
                .sensors
                .iter()
                .all(|s| *s == "CrowdSec" || named.contains(s))
    })
}

/// Alert on incidents that CrowdSec is part of. The others are told of as their events arrive,
/// see [`crate::cases`], which CrowdSec's own alerts are not part of.
pub async fn check(st: &AppState) {
    let now = crate::db::now_ms();
    let items = collect(st, now - 4 * WINDOW_MS).await;
    let Ok(rows) = st
        .db
        .audit_by_action("INCIDENT", now - 24 * WINDOW_MS)
        .await
    else {
        return; // Without them every incident would look new. Look again in five minutes.
    };
    for inc in incidents(&items) {
        if !inc.sensors.contains(&"CrowdSec") || told(&inc, &rows, now) {
            continue;
        }
        crate::cases::incident(
            st,
            &inc.host,
            &inc.first.to_string(),
            &inc.sensors.join("+"),
            inc.summary(),
            inc.items.len(),
            inc.last,
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(at: i64, host: &str, sensor: &'static str) -> Item {
        Item {
            at,
            host: host.into(),
            sensor,
            title: format!("{sensor} event"),
            detail: String::new(),
            href: String::new(),
        }
    }

    #[test]
    fn two_sensors_within_an_hour_on_one_host() {
        let m = 60_000;
        let items = vec![
            item(0, "nas", "ClamAV"),
            item(50 * m, "nas", "Falco"), // joins: different sensor, 50 min later
            item(100 * m, "nas", "Falco"), // chain continues (50 min after previous)
            item(400 * m, "nas", "ClamAV"), // alone
            item(10 * m, "edge", "Falco"), // other host, same sensor twice
            item(20 * m, "edge", "Falco"),
            item(30 * m, "vps", "Canary"),
            item(95 * m, "vps", "Integrity"), // 65 min later: too far
        ];
        let inc = incidents(&items);
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].host, "nas");
        assert_eq!(inc[0].sensors, vec!["ClamAV", "Falco"]);
        assert_eq!(inc[0].items.len(), 3);
        for i in &items {
            assert_eq!(inc[0].holds(i), inc[0].items.contains(i), "{i:?}");
        }
    }

    #[test]
    fn crowdsec_pairs_with_findings_but_not_with_falco_alone() {
        let m = 60_000;
        let items = vec![
            item(0, "edge", "CrowdSec"),
            item(10 * m, "edge", "Falco"),
            item(0, "nas", "CrowdSec"),
            item(30 * m, "nas", "ClamAV"),
        ];
        let inc = incidents(&items);
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].host, "nas");
        assert_eq!(inc[0].sensors, vec!["ClamAV", "CrowdSec"]);
    }

    #[test]
    fn an_incident_with_crowdsec_is_told_once() {
        let (m, h) = (60_000, 60 * 60_000);
        let now = 100 * h;
        let inc = &incidents(&[
            item(now - 3 * h, "nas 2|b", "CrowdSec"),
            item(now - 3 * h + 5 * m, "nas 2|b", "ClamAV"),
        ])[0];
        let row = |ago: i64, d: &str| [(now - ago, d.to_owned())];
        assert!(!told(inc, &[], now));
        // The first event moves as the window does, so only the time of telling counts.
        assert!(told(inc, &row(2 * h, "nas 2|b|123 ClamAV+CrowdSec"), now));
        assert!(told(inc, &row(2 * h, "nas 2|b|c1 ClamAV+Falco"), now));
        assert!(!told(inc, &row(2 * h, "nas 2|b|c1 Canary+Falco"), now));
        assert!(!told(inc, &row(4 * h, "nas 2|b|1 ClamAV+CrowdSec"), now));
        assert!(!told(inc, &row(2 * h, "nas 2|1 ClamAV+CrowdSec"), now));
    }
}
