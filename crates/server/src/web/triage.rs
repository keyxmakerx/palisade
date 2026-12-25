//! Changing detections: a state and a note for one, for the ticked ones or for every
//! match, and quarantining the ticked ones.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::post;

use super::admin::{admin_post, audit};
use super::detections::{DetQuery, parse};
use super::session::Auth;
use super::{RequestInfo, csrf, error_page, ux};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::triage::{ACKNOWLEDGED, FALSE_POSITIVE, NOTE_MAX, OPEN, RESOLVED};
use crate::db::users::User;

/// Most detections one form may name; a page shows 50.
const MAX_IDS: usize = 200;
/// Most detections "all matching" changes at once.
const MAX_ALL: i64 = 2000;
/// How long a quarantine request waits for its result before it answers "still working".
const WAIT: Duration = Duration::from_secs(15);

const NONE_TICKED: &str = "Tick at least one detection first.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/detections/triage", post(triage))
        .route("/detections/quarantine", post(quarantine))
}

/// The bulk form. Read by hand, because `id` repeats.
#[derive(Default, Debug, PartialEq, Eq)]
struct BulkForm {
    csrf: Option<String>,
    ids: Vec<i64>,
    state: String,
    note: String,
    /// The note is the whole new note, so an empty one removes the old.
    set_note: bool,
    /// Every match of the filters in `back`, up to the id the page was made with.
    all: bool,
    upto: Option<i64>,
    /// The list to go back to (`/detections?...` only).
    back: String,
}

impl BulkForm {
    fn read(body: &str) -> Self {
        let mut f = Self::default();
        for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
            match k.as_ref() {
                "_csrf" => f.csrf = Some(v.into_owned()),
                "id" => {
                    if let Ok(id) = v.parse()
                        && f.ids.len() < MAX_IDS
                        && !f.ids.contains(&id)
                    {
                        f.ids.push(id);
                    }
                }
                "state" => f.state = v.into_owned(),
                "note" => {
                    let clean: String = v.chars().filter(|c| !c.is_control()).collect();
                    f.note = clean.trim().chars().take(NOTE_MAX).collect();
                }
                "set_note" => f.set_note = true,
                "all" => f.all = true,
                "upto" => f.upto = v.parse().ok(),
                "back" => f.back = v.into_owned(),
                _ => {}
            }
        }
        f
    }
}

/// Where to return after a change: the detections list with its filters, nothing else.
fn back_to(raw: &str) -> &str {
    let ok = raw == "/detections"
        || (raw.starts_with("/detections?")
            && raw.len() <= 2048
            && !raw.contains("//")
            && !raw.chars().any(|c| c.is_control() || c == '\\'));
    if ok { raw } else { "/detections" }
}

/// The ids behind "all matching". The filters must be read exactly as the page read
/// them: anything unclear is refused, never widened.
async fn matching(st: &AppState, headers: &HeaderMap, f: &BulkForm) -> Result<Vec<i64>, String> {
    let unclear = || "Those filters could not be read. Reload the list and try again.".to_owned();
    if back_to(&f.back) != f.back {
        return Err(unclear());
    }
    let uri: Uri = f.back.parse().map_err(|_| unclear())?;
    let upto = f.upto.ok_or_else(unclear)?;
    let Query(q) = Query::<DetQuery>::try_from_uri(&uri).map_err(|_| unclear())?;
    let names = super::scan::endpoint_names(st).await;
    let mut p = parse(
        &q,
        &names,
        crate::db::now_ms(),
        super::tz_offset_ms(headers),
    );
    if !p.warnings.is_empty() {
        return Err(unclear());
    }
    p.filter.upto = Some(upto);
    st.db
        .detection_ids(&p.filter, MAX_ALL)
        .await
        .map_err(|_| "Service unavailable.".to_owned())
}

/// Give detections a state and a note. Nothing is rescanned, moved or silenced.
async fn triage(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    body: String,
) -> Response {
    let (s, u) = match auth.require(Role::Operator) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = BulkForm::read(&body);
    if !csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
        return error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    let back = back_to(&f.back).to_owned();
    let fail = |m: &str| ux::back(&s, &back, Some(m.to_owned()), None);
    let (state, action, done) = match f.state.as_str() {
        OPEN => (None, "DETECTION_REOPENED", "open again"),
        ACKNOWLEDGED => (Some(ACKNOWLEDGED), "DETECTION_ACKNOWLEDGED", "acknowledged"),
        RESOLVED => (Some(RESOLVED), "DETECTION_RESOLVED", "resolved"),
        FALSE_POSITIVE => (
            Some(FALSE_POSITIVE),
            "DETECTION_FALSE_POSITIVE",
            "marked as a false positive",
        ),
        _ => return fail("Pick a state."),
    };
    let ids = if f.all {
        match matching(&st, &headers, &f).await {
            Ok(v) => v,
            Err(m) => return fail(&m),
        }
    } else {
        f.ids.clone()
    };
    if ids.is_empty() {
        return fail(if f.all {
            "No detections match those filters."
        } else {
            NONE_TICKED
        });
    }
    let note = (f.set_note || !f.note.is_empty()).then_some(f.note.as_str());
    let Ok(r) = st
        .db
        .triage_detections(&ids, state, note, &u.username)
        .await
    else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let n = r.changed.len();
    if n == 0 {
        return fail("Those detections no longer exist.");
    }
    audit(&st, &u, &info, action, audit_text(&r, &f)).await;
    tracing::info!(event = "detection.triage", state = %f.state, count = n, repeats = r.repeats, by = %u.username, "detections marked");
    let mut msg = format!("{n} detection(s) {done}.");
    if r.repeats > 0 {
        msg.push_str(&format!(
            " {} older report(s) of the same file(s) too.",
            r.repeats
        ));
    }
    if state == Some(FALSE_POSITIVE) {
        msg.push_str(" It counts against the rule under Scanners > Extra signatures.");
    }
    if f.all && ids.len() as i64 == MAX_ALL {
        msg.push_str(&format!(
            " That is the most at once ({MAX_ALL}); repeat it for the rest."
        ));
    }
    ux::back(&s, &back, None, Some(msg))
}

/// One audit line for the whole change: which detections, how they were picked, the note.
fn audit_text(r: &crate::db::triage::Triaged, f: &BulkForm) -> String {
    let mut t = match r.changed.as_slice() {
        [(id, sig)] => format!("detection {id}: {sig}"),
        many => {
            let ids: Vec<String> = many.iter().take(50).map(|(id, _)| id.to_string()).collect();
            let more = many.len() - ids.len();
            let mut t = format!("{} detections: {}", many.len(), ids.join(", "));
            if more > 0 {
                t.push_str(&format!(" and {more} more"));
            }
            t
        }
    };
    if f.all {
        t.push_str(&format!("; all matching {}", f.back));
    }
    if r.repeats > 0 {
        t.push_str(&format!("; {} older repeats", r.repeats));
    }
    if !f.note.is_empty() {
        t.push_str(&format!("; note: {}", f.note));
    }
    t
}

/// What [`start_many`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Many {
    /// Quarantine entries made: files moved here, or on their way on an agent.
    started: usize,
    /// Chosen detections left out because someone marked them as false positives.
    false_positives: usize,
    /// Why files were not moved, and how many for each reason.
    refused: Vec<(String, usize)>,
}

/// `quarantine::start` for several detections, one after another: every file gets the same checks
/// as a single one. Files reported more than once are moved once.
async fn start_many(st: &AppState, me: &User, info: &RequestInfo, detections: &[i64]) -> Many {
    // One batch at a time, so two clicks can't both copy the same file or flood clamd.
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _turn = TURN.lock().await;
    let mut out = Many::default();
    let mut seen = std::collections::HashSet::new();
    for id in detections {
        let d = st.db.detection(*id).await.ok().flatten();
        if let Some(d) = &d {
            if d.triage.as_deref() == Some(FALSE_POSITIVE) {
                out.false_positives += 1;
                continue;
            }
            if !seen.insert((d.agent_id, d.path.clone())) {
                continue;
            }
        }
        match crate::quarantine::start(st, *id, &me.username).await {
            Ok(id) => {
                audit(st, me, info, "QUARANTINE", id).await;
                out.started += 1;
            }
            Err(why) => match out.refused.iter_mut().find(|(w, _)| *w == why) {
                Some((_, n)) => *n += 1,
                None => out.refused.push((why, 1)),
            },
        }
    }
    out
}

/// Quarantine the ticked detections. Each file passes the same checks as a single one.
async fn quarantine(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    body: String,
) -> Response {
    let f = BulkForm::read(&body);
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let back = back_to(&f.back).to_owned();
    if f.all {
        let m = "Quarantine only takes ticked detections, not every match.";
        return ux::back(&s, &back, Some(m.into()), None);
    }
    if f.ids.is_empty() {
        return ux::back(&s, &back, Some(NONE_TICKED.into()), None);
    }
    // Its own task: large files take a while, and a closed tab must not stop it half way.
    let task = tokio::spawn(async move {
        let r = start_many(&st, &me, &info, &f.ids).await;
        tracing::info!(event = "quarantine.bulk", started = r.started, refused = r.refused.iter().map(|(_, n)| n).sum::<usize>(), false_positives = r.false_positives, by = %me.username, "bulk quarantine finished");
        r
    });
    match tokio::time::timeout(WAIT, task).await {
        Ok(Ok(r)) => {
            let (error, success) = summary(&r);
            ux::back(&s, &back, error, success)
        }
        Ok(Err(_)) => ux::back(&s, &back, Some("Quarantine stopped early; see the log.".into()), None),
        Err(_) => ux::back(
            &s,
            &back,
            None,
            Some("Still moving files. Results show under Quarantine as they finish; files that could not be moved stay open here.".into()),
        ),
    }
}

/// (error, success) for the page, from what a bulk quarantine did.
fn summary(r: &Many) -> (Option<String>, Option<String>) {
    let mut bad: Vec<String> = r
        .refused
        .iter()
        .map(|(why, n)| format!("{n} not moved: {why}"))
        .collect();
    if r.false_positives > 0 {
        bad.push(format!(
            "{} skipped: marked as a false positive. Open it again first to quarantine it.",
            r.false_positives
        ));
    }
    let n = r.started;
    let good = (n > 0).then(|| {
        format!(
            "Quarantine started for {n} file(s). Files on agents move when the agent picks it up."
        )
    });
    ((!bad.is_empty()).then(|| bad.join(" ")), good)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_only_to_the_detections_list() {
        assert_eq!(
            back_to("/detections?range=7d&q=x"),
            "/detections?range=7d&q=x"
        );
        assert_eq!(back_to("/detections"), "/detections");
        for bad in [
            "https://evil.example/",
            "//evil.example",
            "/detections?//x",
            "/admin",
            "",
        ] {
            assert_eq!(back_to(bad), "/detections", "{bad}");
        }
    }

    #[test]
    fn the_form_takes_repeated_ids_once_and_cleans_the_note() {
        let f =
            BulkForm::read("_csrf=t&id=3&id=4&id=3&id=x&state=resolved&note=+a%0Ab+&all=1&upto=9");
        assert_eq!(f.ids, [3, 4]);
        assert_eq!((f.note.as_str(), f.state.as_str()), ("ab", "resolved"));
        assert!(f.all && !f.set_note);
        assert_eq!(f.upto, Some(9));
        let many: String = (0..500).map(|n| format!("id={n}&")).collect();
        assert_eq!(BulkForm::read(&many).ids.len(), MAX_IDS);
        let long = format!("note={}", "ä".repeat(900));
        assert_eq!(BulkForm::read(&long).note.chars().count(), NOTE_MAX);
    }

    #[test]
    fn a_bulk_quarantine_says_what_it_left_out() {
        let r = Many {
            started: 2,
            false_positives: 1,
            refused: vec![("Too big.".into(), 2)],
        };
        let (bad, good) = summary(&r);
        let bad = bad.expect("bad");
        assert!(bad.contains("2 not moved: Too big.") && bad.contains("1 skipped"));
        assert!(good.expect("good").contains("2 file(s)"));
        assert_eq!(summary(&Default::default()), (None, None));
    }
}
