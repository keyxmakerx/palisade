//! The menu: every signed-in page, grouped into about ten sections.
//!
//! The sidebar shows one entry per section; a section with more than one page
//! the user may open shows them as tabs above the page. The command palette
//! still lists every page, and each user can pin up to [`MAX_PINS`] pages to
//! the top of the sidebar (stored in `users.nav_pins`, migration 0018).
//!
//! Labels here are translated like template text: the i18n test reads each
//! section label and the third string of each `p(` call, so every label
//! needs an entry in every `i18n/*.json` catalog.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use serde::Deserialize;

use super::session::Auth;
use super::{csrf, error_page};
use crate::app::AppState;
use crate::auth::Role;

/// One page the menu can link to.
pub struct Page {
    /// The key handlers pass to `Nav::new`.
    pub key: &'static str,
    pub href: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
    /// The least role that sees the link. The handler still checks on its own.
    pub min: Role,
}

/// A sidebar entry and the pages under it, in tab order.
pub struct Section {
    pub key: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
    /// Sidebar group: false is Operations, true is Administration.
    pub admin_group: bool,
    pub pages: &'static [Page],
}

/// The menu counts new detections up to this, then shows "99+".
pub const MAX_NEW: i64 = 99;

/// Most pages a user may pin.
pub const MAX_PINS: usize = 6;

const fn p(
    key: &'static str,
    href: &'static str,
    label: &'static str,
    icon: &'static str,
    min: Role,
) -> Page {
    Page {
        key,
        href,
        label,
        icon,
        min,
    }
}

use Role::{Admin, Operator, Viewer};

/// The whole menu. New pages join a section here; later decoy pages (bait
/// kits, the decoy container) go under "Traps".
pub static SECTIONS: &[Section] = &[
    Section {
        key: "dashboard",
        label: "Dashboard",
        icon: "fa-tachometer-alt",
        admin_group: false,
        pages: &[p(
            "dashboard",
            "/dashboard",
            "Dashboard",
            "fa-tachometer-alt",
            Viewer,
        )],
    },
    Section {
        key: "activity",
        label: "Activity",
        icon: "fa-stream",
        admin_group: false,
        pages: &[
            p("timeline", "/timeline", "Timeline", "fa-stream", Operator),
            p("cases", "/cases", "Cases", "fa-folder-open", Operator),
            p("jobs", "/jobs", "Jobs", "fa-tasks", Operator),
            p(
                "audit",
                "/admin/audit",
                "Audit Log",
                "fa-clipboard-list",
                Admin,
            ),
        ],
    },
    Section {
        key: "scanning",
        label: "Scan",
        icon: "fa-search",
        admin_group: false,
        pages: &[
            p("scan", "/scan", "Scan", "fa-search", Operator),
            p(
                "schedules",
                "/admin/schedules",
                "Schedules",
                "fa-calendar-alt",
                Admin,
            ),
            p("watch", "/admin/watch", "Watched Folders", "fa-eye", Admin),
        ],
    },
    Section {
        key: "threats",
        label: "Detections",
        icon: "fa-biohazard",
        admin_group: false,
        pages: &[
            p(
                "detections",
                "/detections",
                "Detections",
                "fa-biohazard",
                Operator,
            ),
            p(
                "quarantine",
                "/admin/quarantine",
                "Quarantine",
                "fa-box",
                Admin,
            ),
        ],
    },
    Section {
        key: "hosts",
        label: "Hosts",
        icon: "fa-network-wired",
        admin_group: false,
        pages: &[
            p(
                "agents",
                "/admin/agents",
                "Agents",
                "fa-network-wired",
                Admin,
            ),
            p("coverage", "/coverage", "Coverage", "fa-shield-alt", Viewer),
            p(
                "integrity",
                "/integrity",
                "Host Checks",
                "fa-fingerprint",
                Operator,
            ),
            p(
                "firewall",
                "/admin/firewall",
                "Firewall",
                "fa-fire-alt",
                Admin,
            ),
        ],
    },
    Section {
        key: "crowdsec",
        label: "CrowdSec",
        icon: "fa-user-shield",
        admin_group: false,
        pages: &[p(
            "crowdsec",
            "/crowdsec",
            "CrowdSec",
            "fa-user-shield",
            Operator,
        )],
    },
    Section {
        key: "traps",
        label: "Traps",
        icon: "fa-mask",
        admin_group: false,
        pages: &[
            p("canaries", "/admin/canaries", "Canaries", "fa-crow", Admin),
            p("decoys", "/admin/decoys", "Decoys", "fa-mask", Admin),
            p(
                "baitkits",
                "/admin/bait-kits",
                "Bait kits",
                "fa-box-open",
                Admin,
            ),
            p(
                "decoyd",
                "/admin/decoy-service",
                "Decoy service",
                "fa-box",
                Admin,
            ),
            p("response", "/admin/response", "Response", "fa-bolt", Admin),
        ],
    },
    Section {
        key: "scanners",
        label: "Scanners",
        icon: "fa-server",
        admin_group: false,
        pages: &[
            p("clamd", "/clamd", "clamd Status", "fa-server", Viewer),
            p(
                "endpoints",
                "/admin/endpoints",
                "clamd Endpoints",
                "fa-plug",
                Admin,
            ),
            p(
                "clamdconf",
                "/admin/clamd-config",
                "clamd Config",
                "fa-file-alt",
                Admin,
            ),
            p(
                "signatures",
                "/admin/signatures",
                "Extra signatures",
                "fa-fingerprint",
                Admin,
            ),
            p("apps", "/admin/apps", "Apps", "fa-cubes", Admin),
        ],
    },
    Section {
        key: "access",
        label: "Users",
        icon: "fa-users",
        admin_group: true,
        pages: &[
            p("users", "/admin/users", "Users", "fa-users", Admin),
            p("tokens", "/admin/api-tokens", "API Tokens", "fa-key", Admin),
        ],
    },
    Section {
        key: "settings",
        label: "Settings",
        icon: "fa-sliders-h",
        admin_group: true,
        pages: &[
            p(
                "setup",
                "/admin/setup",
                "Setup",
                "fa-clipboard-check",
                Admin,
            ),
            p(
                "settings",
                "/admin/settings",
                "Settings",
                "fa-sliders-h",
                Admin,
            ),
            p(
                "integrations",
                "/admin/integrations",
                "Integrations",
                "fa-plug",
                Admin,
            ),
        ],
    },
];

/// Whether CrowdSec is configured. Unconfigured, only admins see its entry
/// (so they can still find the setup guide on it).
static CROWDSEC_ON: AtomicBool = AtomicBool::new(true);

/// Called once at start-up with the loaded config.
pub fn set_crowdsec_configured(on: bool) {
    CROWDSEC_ON.store(on, Ordering::Relaxed);
}

/// Whether `role` sees `page` in the menu.
pub fn visible(page: &Page, role: Role) -> bool {
    role.allows(page.min)
        && (page.key != "crowdsec" || role.allows(Admin) || CROWDSEC_ON.load(Ordering::Relaxed))
}

/// The page with this key, if the menu has one.
pub fn page(key: &str) -> Option<&'static Page> {
    SECTIONS.iter().flat_map(|s| s.pages).find(|p| p.key == key)
}

/// The section holding the page with this key.
pub fn section_of(key: &str) -> Option<&'static Section> {
    SECTIONS
        .iter()
        .find(|s| s.pages.iter().any(|p| p.key == key))
}

/// The stored pin list as known page keys, in order, without repeats.
pub fn parse_pins(raw: Option<&str>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for k in raw.unwrap_or("").split(',') {
        if let Some(p) = page(k.trim())
            && !out.contains(&p.key)
            && out.len() < MAX_PINS
        {
            out.push(p.key);
        }
    }
    out
}

/// `pins` with `key` added at the end or taken out. Unknown keys and a full
/// list leave it as it was; the bool says whether anything changed.
pub fn toggle_pin(pins: &[&'static str], key: &str, on: bool) -> (Vec<&'static str>, bool) {
    let mut out = pins.to_vec();
    let Some(p) = page(key) else {
        return (out, false);
    };
    let had = out.contains(&p.key);
    if on && !had && out.len() < MAX_PINS {
        out.push(p.key);
        (out, true)
    } else if !on && had {
        out.retain(|k| *k != p.key);
        (out, true)
    } else {
        (out, false)
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/account/pins", post(pin))
}

#[derive(Deserialize)]
struct PinForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    page: String,
    /// "1" pins, anything else unpins.
    #[serde(default)]
    pin: String,
    /// Where to go after, a path on this site; else the page's own link.
    #[serde(default)]
    back: String,
}

/// A path on this site that is safe to redirect to, or None.
pub(super) fn local_path(p: &str) -> Option<&str> {
    let ok = p.starts_with('/')
        && !p.starts_with("//")
        && p.len() <= 512
        && !p
            .chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace());
    ok.then_some(p)
}

async fn pin(State(st): State<Arc<AppState>>, auth: Auth, Form(f): Form<PinForm>) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
        return error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    let Some(p) = page(&f.page).filter(|p| visible(p, u.role)) else {
        return error_page(StatusCode::BAD_REQUEST, "That page cannot be pinned.");
    };
    let to = local_path(&f.back).unwrap_or(p.href);
    let on = f.pin == "1";
    let (pins, changed) = toggle_pin(&parse_pins(u.nav_pins.as_deref()), p.key, on);
    if !changed {
        let msg = (on && !parse_pins(u.nav_pins.as_deref()).contains(&p.key))
            .then(|| format!("You can pin up to {MAX_PINS} pages. Unpin one first."));
        return super::ux::back(&s, to, msg, None);
    }
    if let Err(e) = st.db.set_nav_pins(&u.id, &pins.join(",")).await {
        tracing::error!(error = %e, "menu: saving pins failed");
        return error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not save that: the database did not answer. Try again in a moment.",
        );
    }
    super::ux::back(&s, to, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_ten_sections_and_every_key_once() {
        assert!(
            SECTIONS.len() <= 11,
            "the sidebar should stay near ten entries"
        );
        let mut keys: Vec<_> = SECTIONS
            .iter()
            .flat_map(|s| s.pages)
            .map(|p| p.key)
            .collect();
        let n = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(n, keys.len(), "a page key is listed twice");
        let mut sk: Vec<_> = SECTIONS.iter().map(|s| s.key).collect();
        sk.sort_unstable();
        sk.dedup();
        assert_eq!(sk.len(), SECTIONS.len(), "a section key is listed twice");
        // Every page the old sidebar linked to is still in the menu.
        for k in [
            "dashboard",
            "clamd",
            "scan",
            "jobs",
            "timeline",
            "cases",
            "integrity",
            "crowdsec",
            "detections",
            "coverage",
            "setup",
            "users",
            "endpoints",
            "schedules",
            "canaries",
            "decoys",
            "baitkits",
            "quarantine",
            "firewall",
            "watch",
            "clamdconf",
            "integrations",
            "settings",
            "agents",
            "apps",
            "signatures",
            "tokens",
            "audit",
        ] {
            assert!(page(k).is_some(), "{k} fell out of the menu");
        }
        for s in SECTIONS {
            assert!(!s.pages.is_empty(), "{} has no pages", s.key);
            for p in s.pages {
                assert!(p.href.starts_with('/') && !p.href.starts_with("//"));
            }
        }
    }

    #[test]
    fn a_viewer_sees_only_viewer_pages() {
        let seen: Vec<_> = SECTIONS
            .iter()
            .flat_map(|s| s.pages)
            .filter(|p| visible(p, Role::Viewer))
            .map(|p| p.key)
            .collect();
        assert_eq!(seen, ["dashboard", "coverage", "clamd"]);
    }

    #[test]
    fn pins_keep_only_known_pages_in_order() {
        assert_eq!(parse_pins(None), Vec::<&str>::new());
        assert_eq!(
            parse_pins(Some("scan,nope,,scan, jobs,/etc/passwd")),
            ["scan", "jobs"]
        );
        let many = "dashboard,clamd,scan,jobs,timeline,integrity,crowdsec,detections";
        assert_eq!(parse_pins(Some(many)).len(), MAX_PINS);
    }

    #[test]
    fn only_local_paths_are_followed() {
        assert_eq!(local_path("/scan?x=1"), Some("/scan?x=1"));
        for bad in [
            "",
            "scan",
            "//evil.example",
            "/\\evil",
            "https://x",
            "/a b",
            "/a\nb",
        ] {
            assert_eq!(local_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn toggling_pins() {
        let (v, ch) = toggle_pin(&[], "scan", true);
        assert!(ch);
        assert_eq!(v, ["scan"]);
        let (v, ch) = toggle_pin(&v, "scan", true);
        assert!(!ch, "pinning twice changes nothing");
        assert_eq!(v, ["scan"]);
        let (v2, ch) = toggle_pin(&v, "bogus", true);
        assert!(!ch);
        assert_eq!(v2, v);
        let (v, ch) = toggle_pin(&v, "scan", false);
        assert!(ch);
        assert!(v.is_empty());
        let full = parse_pins(Some("dashboard,clamd,scan,jobs,timeline,integrity"));
        let (v, ch) = toggle_pin(&full, "audit", true);
        assert!(!ch, "a full list stays as it is");
        assert_eq!(v, full);
    }
}
