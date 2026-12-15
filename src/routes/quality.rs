//! The quality page — the SIP code composition per member.
//!
//! The dashboard answers "how is the traffic"; this page answers "who
//! is failing". It groups the same filtered CDR set by member — a
//! phone number or a signalling IP — and shows how the final SIP
//! response codes are composed for each of them, both as a total and
//! as a timeline, so an incident shows up as a change rather than as
//! a number nobody was watching.
//!
//! Three ideas shape the page:
//!
//!   * **The answer rate is the headline.** "4xx share" is noisy on a
//!     small sample; 2xx/total is what operators alert on, and the
//!     code split below it says *why* it moved.
//!   * **The state and the change are two columns.** "How bad is it
//!     now" and "did it just move" are different questions — a member
//!     that has been broken for a week must not read as "steady".
//!   * **Nothing is judged below the volume floor.** One failed call
//!     is not an outage, so red is reserved for a real shift.

use std::collections::BTreeMap;
use std::collections::HashMap;

use askama::Template;
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use chrono::{Duration, NaiveDateTime};

use crate::auth::session::SessionUser;
use crate::chart::{self, MixCell};
use crate::error::AppResult;
use crate::routes::cdr::filters_from_query;
use crate::state::AppState;
use crate::stats::{self, MemberDimension, NumberSide};

/// The windows the page offers, in minutes. Fifteen minutes is the
/// floor: below that a single burst of calls *is* the window.
const WINDOWS: [u32; 6] = [15, 30, 60, 180, 360, 1440];
const DEFAULT_WINDOW: u32 = 60;

/// The bucket sizes the matrix can cut the window into.
const BUCKETS: [u32; 3] = [15, 30, 60];
const DEFAULT_BUCKET: u32 = 15;

/// How many members the page works with right now.
const TOP_MEMBERS: u32 = 12;

/// How many members the page takes from the baseline window. A member
/// whose traffic collapsed is no longer busy, so it would fall off
/// the page — these are the members that keep it on the page.
const TOP_MEMBERS_BASELINE: u32 = 6;

/// How many rows the "what changed" panel shows.
const MAX_CHANGES: usize = 8;

/// The number of calls a member needs before its numbers are judged.
const MIN_CALLS: i64 = 20;

/// A drop of this many percentage points in the answer rate is worth a
/// mention.
const DROP_NOTICE_PP: f64 = 5.0;

/// A drop of this many percentage points is worth a red arrow.
const DROP_ALARM_PP: f64 = 15.0;

/// The auto-refresh intervals, in seconds.
const REFRESH: [u32; 4] = [15, 30, 60, 0];
const DEFAULT_REFRESH: u32 = 30;

/// The query parameters that belong to this page alone. They are
/// dropped when the page links into the CDR list or the dashboard.
const PAGE_KEYS: [&str; 7] = [
    "dim", "side", "window", "bucket", "baseline", "refresh", "member",
];

/// Which window the change is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Baseline {
    /// The same length, immediately before.
    Prev,
    /// The same length, one day earlier.
    Yesterday,
    /// No baseline — the page shows the numbers and nothing else.
    None,
}

/// How a member is doing right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// No calls at all — there is nothing to judge.
    Idle,
    /// Had traffic in the baseline window, none now.
    Stopped,
    /// Answer rate below 50%.
    Failing,
    /// Answer rate below 90%.
    Degraded,
    /// Answer rate 90% and above.
    Ok,
}

impl Health {
    /// The badge text.
    pub fn label(self) -> &'static str {
        match self {
            Health::Idle => "idle",
            Health::Stopped => "stopped",
            Health::Failing => "failing",
            Health::Degraded => "degraded",
            Health::Ok => "ok",
        }
    }

    /// The CSS class of the badge.
    pub fn css(self) -> &'static str {
        match self {
            Health::Idle => "muted",
            Health::Stopped => "danger",
            Health::Failing => "danger",
            Health::Degraded => "warn",
            Health::Ok => "ok",
        }
    }
}

/// The code classes of a member's calls.
///
/// A call with no recorded SIP response counts as a failure: it was
/// not answered, whatever the sniffer managed to capture.
#[derive(Debug, Clone, Copy, Default)]
struct Mix {
    answered: i64,
    redirect: i64,
    client: i64,
    server: i64,
    none: i64,
}

impl Mix {
    /// Add the calls of one SIP response code.
    fn add(&mut self, code: u16, calls: i64) {
        match code {
            100..=299 => self.answered += calls,
            300..=399 => self.redirect += calls,
            400..=499 => self.client += calls,
            500..=699 => self.server += calls,
            _ => self.none += calls,
        }
    }

    /// Every call of the member.
    fn total(&self) -> i64 {
        self.answered + self.redirect + self.client + self.server + self.none
    }

    /// The share of calls that were answered (2xx).
    fn answer_rate(&self) -> f64 {
        let t = self.total();
        if t == 0 {
            0.0
        } else {
            self.answered as f64 / t as f64
        }
    }
}

/// What happened to a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeKind {
    /// The traffic stopped.
    Stopped,
    /// The traffic collapsed but did not stop.
    VolumeDrop,
    /// The answer rate fell.
    RateDrop,
    /// New traffic that is failing.
    NewFailing,
}

/// A change worth the operator's attention.
#[derive(Debug, Clone, Copy)]
struct Change {
    severity: f64,
    kind: ChangeKind,
}

/// How a member is doing — the badge and the movement.
fn health(current: &Mix, baseline: &Mix) -> Health {
    let calls = current.total();
    if calls == 0 {
        return if baseline.total() > 0 {
            Health::Stopped
        } else {
            Health::Idle
        };
    }
    let rate = current.answer_rate();
    if rate < 0.5 {
        Health::Failing
    } else if rate < 0.9 {
        Health::Degraded
    } else {
        Health::Ok
    }
}

/// The change in the answer rate, in percentage points. Positive means
/// it got worse.
fn delta_pp(current: &Mix, baseline: &Mix) -> Option<f64> {
    if baseline.total() == 0 {
        return None;
    }
    Some((baseline.answer_rate() - current.answer_rate()) * 100.0)
}

/// What happened to a member — and whether it is worth mentioning.
///
/// The volume floor guards the answer rate: three calls cannot tell
/// you anything about an answer rate. A collapse in the volume is a
/// signal on its own, so it is reported even for a member that is
/// below the floor.
fn change(current: &Mix, baseline: &Mix) -> Option<Change> {
    let calls = current.total();
    let base_calls = baseline.total();
    if calls == 0 {
        return if base_calls > 0 {
            Some(Change {
                severity: 1000.0 + base_calls as f64,
                kind: ChangeKind::Stopped,
            })
        } else {
            None
        };
    }
    if calls < MIN_CALLS {
        return if base_calls >= MIN_CALLS {
            Some(Change {
                severity: 50.0 + (base_calls - calls) as f64 / 10.0,
                kind: ChangeKind::VolumeDrop,
            })
        } else {
            None
        };
    }
    if base_calls == 0 {
        // New traffic: worth a look only when it is failing.
        let rate = current.answer_rate();
        return if rate < 0.5 {
            Some(Change {
                severity: 50.0 + (1.0 - rate) * 100.0,
                kind: ChangeKind::NewFailing,
            })
        } else {
            None
        };
    }
    let drop = (baseline.answer_rate() - current.answer_rate()) * 100.0;
    if drop >= DROP_NOTICE_PP {
        Some(Change {
            severity: drop,
            kind: ChangeKind::RateDrop,
        })
    } else {
        None
    }
}

/// Everything the page knows about one member.
struct MemberStat {
    member: String,
    current: Mix,
    baseline: Mix,
    /// The mix of each time bucket of the current window.
    buckets: BTreeMap<NaiveDateTime, Mix>,
}

impl MemberStat {
    fn new(member: String) -> Self {
        Self {
            member,
            current: Mix::default(),
            baseline: Mix::default(),
            buckets: BTreeMap::new(),
        }
    }
}

/// One control in the top bar of the page.
#[derive(Debug, Clone)]
pub struct Choice {
    pub label: String,
    pub url: String,
    /// True when this is the current setting.
    pub active: bool,
}

/// One row of the "what changed" panel.
#[derive(Debug, Clone)]
pub struct ChangeRow {
    pub member: String,
    pub state: &'static str,
    pub state_class: &'static str,
    pub calls: i64,
    /// The sentence that says what happened.
    pub note: String,
    pub note_class: &'static str,
    pub drill_url: String,
}

/// One row of the composition table.
#[derive(Debug, Clone)]
pub struct MemberRow {
    pub member: String,
    pub state: &'static str,
    pub state_class: &'static str,
    pub calls: i64,
    /// The answer rate, as a percentage.
    pub answer_pct: String,
    /// The change against the baseline.
    pub delta_text: String,
    pub delta_class: &'static str,
    /// The share of the volume that changed.
    pub volume_text: String,
    pub c2xx: i64,
    pub c3xx: i64,
    pub c4xx: i64,
    pub c5xx: i64,
    pub cnone: i64,
    /// False when the member has too few calls to be judged.
    pub judged: bool,
    pub drill_url: String,
    pub list_url: String,
}

/// One code of the drill-down.
#[derive(Debug, Clone)]
pub struct DrillCode {
    pub code: String,
    pub calls: i64,
    pub share: String,
    pub css: &'static str,
}

/// One termination reason of the drill-down.
#[derive(Debug, Clone)]
pub struct DrillReason {
    pub reason: String,
    pub calls: i64,
}

/// The drill-down of one member.
#[derive(Debug, Clone)]
pub struct Drill {
    pub member: String,
    pub codes: Vec<DrillCode>,
    pub reasons: Vec<DrillReason>,
    pub total: i64,
    pub list_url: String,
    pub close_url: String,
}

#[derive(Template)]
#[template(path = "quality.html")]
pub struct QualityTemplate {
    pub base_path: String,
    pub user: Option<SessionUser>,
    /// Human-readable description of what the page covers.
    pub scope: String,
    /// The zone every timestamp on this page is in.
    pub tz_label: String,
    /// The timezone dropdown — the same one the CDR list shows.
    pub tz_options_html: String,
    /// The moment the page was rendered — a live page says how fresh it is.
    pub generated_at: String,
    pub dimension_label: String,
    pub side_label: String,
    pub window_label: String,
    pub bucket_label: String,
    pub baseline_label: String,
    pub refresh_label: String,
    /// The auto-refresh interval, in seconds. Zero = no refresh.
    pub refresh_secs: u32,
    pub dim_number_url: String,
    pub dim_ip_url: String,
    pub side_caller_url: String,
    pub side_callee_url: String,
    /// True when the page is showing one dimension / side.
    pub is_number: bool,
    pub is_ip: bool,
    pub is_caller: bool,
    pub is_callee: bool,
    pub window_choices: Vec<Choice>,
    pub bucket_choices: Vec<Choice>,
    pub baseline_choices: Vec<Choice>,
    pub refresh_choices: Vec<Choice>,
    /// The rows of the "what changed" panel.
    pub changes: Vec<ChangeRow>,
    /// What the panel says when it has nothing to report.
    pub changes_note: String,
    /// The composition matrix (members x time buckets).
    pub matrix_html: String,
    /// The note under the matrix.
    pub matrix_note: String,
    /// How many members the page is showing, and how busy the busiest
    /// of them is.
    pub members_label: String,
    /// The composition table — one row per member.
    pub rows: Vec<MemberRow>,
    /// The drill-down of the selected member.
    pub drill: Option<Drill>,
    /// Set when an aggregate query failed.
    pub query_error: Option<String>,
    /// The CDR list with the same filter applied.
    pub list_url: String,
    /// The dashboard with the same time range.
    pub dashboard_url: String,
}

/// The page.
pub async fn quality(
    State(state): State<AppState>,
    user: SessionUser,
    raw_query: RawQuery,
) -> AppResult<Response> {
    let raw = raw_query.0.unwrap_or_default();
    let (mut filters, params) = filters_from_query(&raw);

    // The timezone, resolved the same way the list resolves it.
    let query_tz: Option<i32> = params
        .first("tz_offset_secs")
        .or_else(|| params.first("tz_offset_hours")) // legacy alias
        .as_deref()
        .and_then(|s| s.parse().ok());
    let (tz, _) = state.resolve_tz(&user, query_tz);

    // --- the controls.
    let dim = match params.first("dim").as_deref() {
        Some("ip") => MemberDimension::Ip,
        _ => MemberDimension::Number,
    };
    let side = match params.first("side").as_deref() {
        Some("callee") => NumberSide::Callee,
        _ => NumberSide::Caller,
    };
    let window = pick(params.first("window").as_deref(), &WINDOWS, DEFAULT_WINDOW);
    let bucket = pick_bucket(params.first("bucket").as_deref(), window);
    let baseline = match params.first("baseline").as_deref() {
        Some("yesterday") => Baseline::Yesterday,
        Some("none") => Baseline::None,
        _ => Baseline::Prev,
    };
    let refresh = pick(params.first("refresh").as_deref(), &REFRESH, DEFAULT_REFRESH);
    let selected = params.first("member").filter(|m| !m.is_empty());

    // The window is "now, and a bit back" — this page is about what is
    // happening, not about a fixed range.
    let now_local = chrono::Utc::now().with_timezone(&tz).naive_local();
    let to = now_local;
    let from = to - Duration::minutes(window as i64);
    filters.from = Some(from);
    filters.to = Some(to);
    let normalized = filters.normalized(tz);

    // The baseline window: the same length, just before.
    let baseline_filters = match baseline {
        Baseline::None => None,
        Baseline::Prev => {
            let mut b = normalized.clone();
            b.from = Some(from - Duration::minutes(window as i64));
            b.to = Some(from);
            Some(b)
        }
        Baseline::Yesterday => {
            let mut b = normalized.clone();
            b.from = Some(from - Duration::days(1));
            b.to = Some(to - Duration::days(1));
            Some(b)
        }
    };

    let timeout = state.config.query_timeout_secs;
    let ip_shape = *state.ip_shape;
    let db_tz = state.config.db_tz_offset_secs;
    let op_tz = tz.local_minus_utc();
    let reason_schema = state.reason_schema.clone();

    // --- who is busy now, and who was busy in the baseline window.
    let cur_top_fut = crate::error::with_query_timeout(
        timeout,
        stats::top_members(
            &state.pool,
            &normalized,
            ip_shape,
            op_tz,
            db_tz,
            &reason_schema,
            dim,
            side,
            TOP_MEMBERS,
        ),
    );
    let base_top_fut = async {
        match &baseline_filters {
            Some(b) => {
                crate::error::with_query_timeout(
                    timeout,
                    stats::top_members(
                        &state.pool,
                        b,
                        ip_shape,
                        op_tz,
                        db_tz,
                        &reason_schema,
                        dim,
                        side,
                        TOP_MEMBERS_BASELINE,
                    ),
                )
                .await
            }
            None => Ok(Vec::new()),
        }
    };
    let (cur_top_r, base_top_r) = tokio::join!(cur_top_fut, base_top_fut);

    let mut query_error: Option<String> = None;
    let cur_top = or_empty(cur_top_r, "busiest members", &mut query_error);
    let base_top = or_empty(base_top_r, "baseline members", &mut query_error);

    // The working set: the busiest now, plus the busiest in the
    // baseline — a member whose traffic collapsed must not fall off
    // the page just because it stopped being busy.
    let mut members: Vec<String> = Vec::new();
    for m in cur_top.iter() {
        members.push(m.member.clone());
    }
    for m in base_top.iter() {
        if !members.contains(&m.member) {
            members.push(m.member.clone());
        }
    }
    // The member the operator opened has to be on the page too.
    if let Some(sel) = &selected {
        if !members.contains(sel) {
            members.push(sel.clone());
        }
    }

    // --- the composition itself, and the baseline's numbers.
    let comp_fut = crate::error::with_query_timeout(
        timeout,
        stats::composition_by_member(
            &state.pool,
            &normalized,
            ip_shape,
            op_tz,
            db_tz,
            &reason_schema,
            dim,
            side,
            &members,
            bucket,
        ),
    );
    let base_tot_fut = async {
        match &baseline_filters {
            Some(b) => {
                crate::error::with_query_timeout(
                    timeout,
                    stats::member_code_totals(
                        &state.pool,
                        b,
                        ip_shape,
                        op_tz,
                        db_tz,
                        &reason_schema,
                        dim,
                        side,
                        &members,
                    ),
                )
                .await
            }
            None => Ok(Vec::new()),
        }
    };
    let (comp_r, base_tot_r) = tokio::join!(comp_fut, base_tot_fut);
    let cells = or_empty(comp_r, "code composition", &mut query_error);
    let base_totals = or_empty(base_tot_r, "baseline composition", &mut query_error);

    // --- the drill-down, when a member is open.
    let drill = match &selected {
        Some(member) => {
            let r = crate::error::with_query_timeout(
                timeout,
                stats::member_code_breakdown(
                    &state.pool,
                    &normalized,
                    ip_shape,
                    op_tz,
                    db_tz,
                    &reason_schema,
                    dim,
                    side,
                    member,
                    40,
                ),
            )
            .await;
            let rows = or_empty(r, "member breakdown", &mut query_error);
            Some(build_drill(member, &rows))
        }
        None => None,
    };

    // --- the per-member numbers.
    let mut by_member: HashMap<String, MemberStat> = HashMap::new();
    let mut buckets: Vec<NaiveDateTime> = Vec::new();
    for c in &cells {
        if !buckets.contains(&c.at) {
            buckets.push(c.at);
        }
        let e = by_member
            .entry(c.member.clone())
            .or_insert_with(|| MemberStat::new(c.member.clone()));
        e.current.add(c.code, c.calls);
        e.buckets.entry(c.at).or_default().add(c.code, c.calls);
    }
    for m in &members {
        by_member
            .entry(m.clone())
            .or_insert_with(|| MemberStat::new(m.clone()));
    }
    for t in &base_totals {
        if let Some(e) = by_member.get_mut(&t.member) {
            e.baseline.add(t.code, t.calls);
        }
    }
    buckets.sort();

    // The worst answer rate first — the failures are what the operator
    // came for. Members with no calls at all sink to the bottom.
    let mut stats: Vec<MemberStat> = by_member.into_values().collect();
    stats.sort_by(|a, b| {
        match (a.current.total(), b.current.total()) {
            (0, 0) => b.baseline.total().cmp(&a.baseline.total()),
            (0, _) => std::cmp::Ordering::Greater,
            (_, 0) => std::cmp::Ordering::Less,
            _ => a.current
                .answer_rate()
                .partial_cmp(&b.current.answer_rate())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.current.total().cmp(&a.current.total())),
        }
    });

    // --- the URLs. Every control link carries the current filter with
    // it, so changing the dimension does not lose the time range.
    let base = state.config.base_path.as_str();
    let link = |key: &str, value: &str| {
        format!(
            "{base}/quality{}",
            params.with_all_except(&["member"], &[(key, value)])
        )
    };
    let from_s = from.format("%Y-%m-%dT%H:%M").to_string();
    let to_s = to.format("%Y-%m-%dT%H:%M").to_string();
    // The CDR list and the dashboard do not know this page's
    // parameters — they are dropped.
    let list_for = |member: Option<&str>| {
        let mut pairs: Vec<(&str, &str)> = vec![("from", from_s.as_str()), ("to", to_s.as_str())];
        if let Some(m) = member {
            pairs.push((list_filter_key(dim, side), m));
        }
        format!("{base}/{}", params.with_all_except(&PAGE_KEYS, &pairs))
    };

    let window_choices: Vec<Choice> = WINDOWS
        .iter()
        .map(|w| Choice {
            label: window_label(*w),
            url: link("window", &w.to_string()),
            active: *w == window,
        })
        .collect();
    let bucket_choices: Vec<Choice> = BUCKETS
        .iter()
        .map(|b| Choice {
            label: window_label(*b),
            url: link("bucket", &b.to_string()),
            active: *b == bucket,
        })
        .collect();
    let baseline_choices: Vec<Choice> = vec![
        Choice {
            label: "previous window".to_string(),
            url: link("baseline", "prev"),
            active: baseline == Baseline::Prev,
        },
        Choice {
            label: "yesterday".to_string(),
            url: link("baseline", "yesterday"),
            active: baseline == Baseline::Yesterday,
        },
        Choice {
            label: "no baseline".to_string(),
            url: link("baseline", "none"),
            active: baseline == Baseline::None,
        },
    ];
    let refresh_choices: Vec<Choice> = REFRESH
        .iter()
        .map(|r| Choice {
            label: if *r == 0 {
                "off".to_string()
            } else {
                format!("{r}s")
            },
            url: link("refresh", &r.to_string()),
            active: *r == refresh,
        })
        .collect();

    // --- the rows of the composition table.
    let mut rows: Vec<MemberRow> = Vec::with_capacity(stats.len());
    for s in &stats {
        let calls = s.current.total();
        let base_calls = s.baseline.total();
        let state = health(&s.current, &s.baseline);
        let delta = delta_pp(&s.current, &s.baseline);
        let judged = calls >= MIN_CALLS;

        let delta_text = match delta {
            Some(pp) if pp.abs() < 0.05 => "—".to_string(),
            Some(pp) => format!("{:+.1} pp", -pp),
            None => "—".to_string(),
        };
        let delta_class = match delta {
            Some(pp) if pp >= DROP_ALARM_PP => "danger",
            Some(pp) if pp >= DROP_NOTICE_PP => "warn",
            Some(pp) if pp <= -DROP_NOTICE_PP => "ok",
            _ => "muted",
        };
        let volume_text = if base_calls > 0 {
            let pct = (calls - base_calls) as f64 * 100.0 / base_calls as f64;
            if pct.abs() < 0.05 {
                "volume steady".to_string()
            } else {
                format!("volume {:+.0}%", pct)
            }
        } else if calls > 0 {
            "new traffic".to_string()
        } else {
            "no traffic".to_string()
        };

        rows.push(MemberRow {
            member: s.member.clone(),
            state: state.label(),
            state_class: state.css(),
            calls,
            answer_pct: format!("{:.1}%", s.current.answer_rate() * 100.0),
            delta_text,
            delta_class,
            volume_text,
            c2xx: s.current.answered,
            c3xx: s.current.redirect,
            c4xx: s.current.client,
            c5xx: s.current.server,
            cnone: s.current.none,
            judged,
            drill_url: link("member", &s.member),
            list_url: list_for(Some(&s.member)),
        });
    }

    // --- the "what changed" panel: only what actually moved.
    let mut changed: Vec<(f64, &MemberStat, Change)> = Vec::new();
    for s in &stats {
        if let Some(c) = change(&s.current, &s.baseline) {
            changed.push((c.severity, s, c));
        }
    }
    changed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let changes: Vec<ChangeRow> = changed
        .iter()
        .take(MAX_CHANGES)
        .map(|(_, s, c)| {
            let state = health(&s.current, &s.baseline);
            let calls = s.current.total();
            let base_calls = s.baseline.total();
            let note = match c.kind {
                ChangeKind::Stopped => format!(
                    "no calls in the window — {} in the baseline",
                    chart::fmt_count(base_calls)
                ),
                ChangeKind::VolumeDrop => format!(
                    "volume down from {} to {} calls",
                    chart::fmt_count(base_calls),
                    chart::fmt_count(calls)
                ),
                ChangeKind::RateDrop => format!(
                    "answer rate {:+.1} pp ({:.0}% → {:.0}%)",
                    -(s.baseline.answer_rate() - s.current.answer_rate()) * 100.0,
                    s.baseline.answer_rate() * 100.0,
                    s.current.answer_rate() * 100.0
                ),
                ChangeKind::NewFailing => format!(
                    "new traffic, answer rate {:.0}%",
                    s.current.answer_rate() * 100.0
                ),
            };
            ChangeRow {
                member: s.member.clone(),
                state: state.label(),
                state_class: state.css(),
                calls,
                note,
                note_class: match c.kind {
                    ChangeKind::Stopped | ChangeKind::VolumeDrop => "danger",
                    ChangeKind::RateDrop => "warn",
                    ChangeKind::NewFailing => "warn",
                },
                drill_url: link("member", &s.member),
            }
        })
        .collect();
    let changes_note = if changes.is_empty() {
        if baseline == Baseline::None {
            "No baseline is selected, so there is nothing to compare against.".to_string()
        } else {
            format!(
                "Nothing moved: no member dropped more than {DROP_NOTICE_PP:.0} percentage \
                 points in the answer rate, and no traffic stopped."
            )
        }
    } else {
        format!(
            "{} member(s) moved. Ranked by severity — the volume floor is {} calls, so a \
             member below it is not judged on its answer rate.",
            changed.len(),
            MIN_CALLS
        )
    };

    // --- the composition matrix.
    let row_labels: Vec<String> = stats.iter().map(|s| s.member.clone()).collect();
    let mut grid: Vec<Vec<Option<MixCell>>> = Vec::with_capacity(stats.len());
    for s in &stats {
        let mut line: Vec<Option<MixCell>> = Vec::with_capacity(buckets.len());
        for b in &buckets {
            let mix = match s.buckets.get(b) {
                Some(m) if m.total() > 0 => m,
                _ => {
                    line.push(None);
                    continue;
                }
            };
            let total = mix.total();
            let mut segments: Vec<(&'static str, i64)> = Vec::new();
            if mix.answered > 0 {
                segments.push((chart::SUCCESS, mix.answered));
            }
            if mix.redirect > 0 {
                segments.push((chart::WARN, mix.redirect));
            }
            if mix.client > 0 {
                segments.push((chart::DANGER, mix.client));
            }
            if mix.server > 0 {
                segments.push(("#fb923c", mix.server));
            }
            if mix.none > 0 {
                segments.push((chart::MUTED, mix.none));
            }
            line.push(Some(MixCell {
                segments,
                value: chart::fmt_compact(total),
                title: format!(
                    "{} — {} — {} calls — {}",
                    s.member,
                    b.format("%Y-%m-%d %H:%M"),
                    total,
                    mix_breakdown(mix)
                ),
            }));
        }
        grid.push(line);
    }
    let multi_day = buckets.first().map(|b| b.date()) != buckets.last().map(|b| b.date());
    let cols: Vec<chart::HeatColumn> = buckets
        .iter()
        .map(|b| chart::HeatColumn {
            label: b.format("%H:%M").to_string(),
            day: if multi_day {
                b.format("%Y-%m-%d").to_string()
            } else {
                String::new()
            },
            title: b.format("%Y-%m-%d %H:%M").to_string(),
        })
        .collect();
    let legend = vec![
        (chart::SUCCESS, "2xx answered"),
        (chart::WARN, "3xx redirect"),
        (chart::DANGER, "4xx client error"),
        ("#fb923c", "5xx/6xx server error"),
        (chart::MUTED, "no response"),
    ];
    let matrix_html = chart::composition_matrix(
        "",
        &row_labels,
        &cols,
        &grid,
        &legend,
    );

    let shown_calls: i64 = stats.iter().map(|s| s.current.total()).sum();
    let scope = format!(
        "{} → {} · {} calls on this page",
        from.format("%Y-%m-%d %H:%M"),
        to.format("%Y-%m-%d %H:%M"),
        chart::fmt_count(shown_calls)
    );
    let matrix_note = format!(
        "one row per {} · the bar is the mix of the codes, the number is the volume",
        dim.label()
    );
    let busiest = cur_top.first().map(|m| m.calls).unwrap_or(0);
    let members_label = format!(
        "{} member(s) shown — the busiest carries {} calls",
        stats.len(),
        chart::fmt_count(busiest)
    );

    let drill = drill.map(|mut d| {
        d.list_url = list_for(Some(&d.member));
        d.close_url = format!(
            "{base}/quality{}",
            params.with_all_except(&["member"], &[])
        );
        d
    });

    let tmpl = QualityTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        scope,
        tz_label: crate::routes::cdr::tz_label(tz.local_minus_utc()),
        tz_options_html: crate::routes::cdr::render_tz_options_html(
            tz.local_minus_utc(),
            state.config.tz_offset_secs,
        ),
        generated_at: now_local.format("%H:%M:%S").to_string(),
        dimension_label: dim.label().to_string(),
        side_label: match side {
            NumberSide::Caller => "caller",
            NumberSide::Callee => "called",
        }
        .to_string(),
        window_label: window_label(window),
        bucket_label: window_label(bucket),
        baseline_label: match baseline {
            Baseline::Prev => format!("the previous {}", window_label(window)),
            Baseline::Yesterday => "the same window yesterday".to_string(),
            Baseline::None => "no baseline".to_string(),
        },
        refresh_label: if refresh == 0 {
            "off".to_string()
        } else {
            format!("every {refresh}s")
        },
        refresh_secs: refresh,
        dim_number_url: link("dim", "number"),
        dim_ip_url: link("dim", "ip"),
        side_caller_url: link("side", "caller"),
        side_callee_url: link("side", "callee"),
        is_number: dim == MemberDimension::Number,
        is_ip: dim == MemberDimension::Ip,
        is_caller: side == NumberSide::Caller,
        is_callee: side == NumberSide::Callee,
        window_choices,
        bucket_choices,
        baseline_choices,
        refresh_choices,
        changes,
        changes_note,
        matrix_html,
        matrix_note,
        members_label,
        rows,
        drill,
        query_error,
        list_url: list_for(None),
        dashboard_url: format!(
            "{base}/dashboard{}",
            params.with_all_except(&PAGE_KEYS, &[("from", from_s.as_str()), ("to", to_s.as_str())])
        ),
    };
    let body = tmpl
        .render()
        .map_err(|e| crate::error::AppError::Internal(format!("render: {e}")))?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                axum::http::header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate, max-age=0",
            ),
            (axum::http::header::PRAGMA, "no-cache"),
            (axum::http::header::EXPIRES, "0"),
        ],
        body,
    )
        .into_response())
}

/// The CDR-list filter that selects the calls of one member.
fn list_filter_key(dim: MemberDimension, side: NumberSide) -> &'static str {
    match (dim, side) {
        (MemberDimension::Number, NumberSide::Caller) => "caller",
        (MemberDimension::Number, NumberSide::Callee) => "called",
        (MemberDimension::Ip, NumberSide::Caller) => "src_ip",
        (MemberDimension::Ip, NumberSide::Callee) => "dst_ip",
    }
}

/// Read a control value that has to be one of a fixed set.
///
/// Anything else — a hand-edited URL, a stale bookmark — falls back to
/// the default rather than reaching the SQL.
fn pick(raw: Option<&str>, allowed: &[u32], default: u32) -> u32 {
    match raw.and_then(|s| s.parse::<u32>().ok()) {
        Some(v) if allowed.contains(&v) => v,
        _ => default,
    }
}

/// The bucket size: one of the allowed ones, and never longer than the
/// window it has to fit into.
fn pick_bucket(raw: Option<&str>, window: u32) -> u32 {
    let b = pick(raw, &BUCKETS, DEFAULT_BUCKET);
    b.min(window)
}

/// A duration in minutes, as the controls spell it.
fn window_label(mins: u32) -> String {
    if mins >= 60 && mins % 60 == 0 {
        format!("{} h", mins / 60)
    } else {
        format!("{mins} min")
    }
}

/// The code mix of a bucket, as text for the tooltip.
fn mix_breakdown(mix: &Mix) -> String {
    let mut parts: Vec<String> = Vec::new();
    if mix.answered > 0 {
        parts.push(format!("2xx: {}", mix.answered));
    }
    if mix.redirect > 0 {
        parts.push(format!("3xx: {}", mix.redirect));
    }
    if mix.client > 0 {
        parts.push(format!("4xx: {}", mix.client));
    }
    if mix.server > 0 {
        parts.push(format!("5xx/6xx: {}", mix.server));
    }
    if mix.none > 0 {
        parts.push(format!("no response: {}", mix.none));
    }
    if parts.is_empty() {
        "no calls".to_string()
    } else {
        parts.join(", ")
    }
}

/// Build the drill-down of one member from its code rows.
fn build_drill(member: &str, rows: &[stats::MemberCodeRow]) -> Drill {
    let mut by_code: Vec<(u16, i64)> = Vec::new();
    let mut by_reason: Vec<(String, i64)> = Vec::new();
    for r in rows {
        match by_code.iter_mut().find(|(k, _)| *k == r.code) {
            Some((_, n)) => *n += r.calls,
            None => by_code.push((r.code, r.calls)),
        }
        let reason = if r.reason.trim().is_empty() {
            "no reason recorded".to_string()
        } else {
            r.reason.clone()
        };
        match by_reason.iter_mut().find(|(k, _)| *k == reason) {
            Some((_, n)) => *n += r.calls,
            None => by_reason.push((reason, r.calls)),
        }
    }
    by_code.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    by_reason.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    let total: i64 = by_code.iter().map(|(_, n)| *n).sum();
    let codes: Vec<DrillCode> = by_code
        .iter()
        .map(|(code, calls)| DrillCode {
            code: if *code == 0 {
                "no response".to_string()
            } else {
                code.to_string()
            },
            calls: *calls,
            share: share_of(*calls, total),
            css: code_class(*code),
        })
        .collect();
    let reasons: Vec<DrillReason> = by_reason
        .iter()
        .take(10)
        .map(|(reason, calls)| DrillReason {
            reason: reason.clone(),
            calls: *calls,
        })
        .collect();

    Drill {
        member: member.to_string(),
        codes,
        reasons,
        total,
        list_url: String::new(),
        close_url: String::new(),
    }
}

/// A share of a total, as a percentage with one decimal.
fn share_of(part: i64, total: i64) -> String {
    if total <= 0 {
        "—".to_string()
    } else {
        format!("{:.1}%", part as f64 * 100.0 / total as f64)
    }
}

/// The CSS colour variable of a SIP response code.
///
/// The drill-down draws the bar with `var(--<name>)`, so the value is
/// the variable's name and not a class name.
fn code_class(code: u16) -> &'static str {
    match code {
        100..=299 => "success",
        300..=399 => "warn",
        400..=699 => "danger",
        _ => "fg-muted",
    }
}

/// Turn a failed aggregate into an empty result and a note for the
/// page — one broken query must not take the whole page down.
fn or_empty<T>(
    r: Result<Vec<T>, crate::error::AppError>,
    what: &str,
    err: &mut Option<String>,
) -> Vec<T> {
    match r {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(aggregate = what, error = ?e, "quality aggregate failed");
            *err = Some(format!("{what}: {e}"));
            Vec::new()
        }
    }
}

#[cfg(test)]
mod quality_tests {
    //! The page renders server-side, so a broken template is a 500 for
    //! the operator — the tests below render it with fake data and
    //! look at the result.

    use super::*;

    /// A mix of `n` answered and `m` failed calls.
    fn mix(answered: i64, client: i64) -> Mix {
        Mix {
            answered,
            client,
            ..Mix::default()
        }
    }

    /// A member with a healthy answer rate is fine.
    #[test]
    fn a_healthy_member_is_ok() {
        let m = mix(95, 5);
        assert_eq!(health(&m, &mix(95, 5)), Health::Ok);
        assert_eq!(health(&m, &mix(95, 5)).label(), "ok");
    }

    /// The state badge says how bad it is *now* — and a member whose
    /// traffic stopped says so, rather than reading as healthy.
    #[test]
    fn the_state_badge_separates_the_levels() {
        assert_eq!(health(&mix(95, 5), &mix(95, 5)), Health::Ok);
        assert_eq!(health(&mix(80, 20), &mix(80, 20)), Health::Degraded);
        assert_eq!(health(&mix(10, 90), &mix(10, 90)), Health::Failing);
        // The traffic stopped: there were calls in the baseline.
        assert_eq!(health(&Mix::default(), &mix(100, 0)), Health::Stopped);
        // Nothing at all, ever.
        assert_eq!(health(&Mix::default(), &Mix::default()), Health::Idle);
    }

    /// The delta is the change against the baseline, in percentage
    /// points, and it is positive when things got worse.
    #[test]
    fn the_delta_measures_the_change_against_the_baseline() {
        let base = mix(95, 5);
        let now = mix(70, 30);
        let d = delta_pp(&now, &base).expect("a baseline");
        assert!((d - 25.0).abs() < 0.01, "got {d}");
        // No baseline, no delta.
        assert!(delta_pp(&now, &Mix::default()).is_none());
    }

    /// One failed call is not an incident — below the floor nothing is
    /// judged. A member that was small before and is small now says
    /// nothing about its answer rate.
    #[test]
    fn the_volume_floor_keeps_the_page_quiet() {
        let tiny_base = mix(5, 0);
        let tiny = mix(1, 2);
        assert!(
            change(&tiny, &tiny_base).is_none(),
            "a tiny sample is not judged"
        );
        // A real drop is reported.
        let base = mix(100, 0);
        let real = mix(80, 20);
        let c = change(&real, &base).expect("a real drop is reported");
        assert_eq!(c.kind, ChangeKind::RateDrop);
    }

    /// A member whose traffic collapsed is reported even when it is
    /// below the floor — the volume itself is the signal.
    #[test]
    fn a_volume_collapse_is_reported_below_the_floor() {
        let base = mix(100, 0);
        let collapsed = mix(3, 0);
        let c = change(&collapsed, &base).expect("the collapse is reported");
        assert_eq!(c.kind, ChangeKind::VolumeDrop);
    }

    /// Traffic that stopped completely is the loudest thing on the
    /// page.
    #[test]
    fn stopped_traffic_outranks_everything() {
        let base = mix(100, 0);
        let c = change(&Mix::default(), &base).expect("it is reported");
        assert_eq!(c.kind, ChangeKind::Stopped);
        assert!(c.severity > 1000.0, "got {}", c.severity);
    }

    /// New traffic that fails is worth a look.
    #[test]
    fn new_failing_traffic_is_reported() {
        let c = change(&mix(10, 90), &Mix::default()).expect("it is reported");
        assert_eq!(c.kind, ChangeKind::NewFailing);
        // New traffic that works is not.
        assert!(change(&mix(100, 0), &Mix::default()).is_none());
    }

    /// A control value that is not on the list falls back to the
    /// default — a hand-edited URL must not reach the SQL.
    #[test]
    fn a_control_value_outside_the_list_falls_back() {
        assert_eq!(pick(Some("60"), &WINDOWS, DEFAULT_WINDOW), 60);
        assert_eq!(pick(Some("7"), &WINDOWS, DEFAULT_WINDOW), DEFAULT_WINDOW);
        assert_eq!(pick(Some("-5"), &WINDOWS, DEFAULT_WINDOW), DEFAULT_WINDOW);
        assert_eq!(pick(None, &WINDOWS, DEFAULT_WINDOW), DEFAULT_WINDOW);
    }

    /// The bucket is never longer than the window it has to fit into.
    #[test]
    fn the_bucket_fits_into_the_window() {
        assert_eq!(pick_bucket(Some("60"), 15), 15);
        assert_eq!(pick_bucket(Some("30"), 60), 30);
        assert_eq!(pick_bucket(None, 60), DEFAULT_BUCKET);
    }

    /// The durations are spelled the way the operator reads them.
    #[test]
    fn the_durations_are_readable() {
        assert_eq!(window_label(15), "15 min");
        assert_eq!(window_label(60), "1 h");
        assert_eq!(window_label(1440), "24 h");
    }

    /// The drill-down groups the codes and the reasons of one member.
    #[test]
    fn the_drill_down_groups_the_codes_and_reasons() {
        let rows = vec![
            stats::MemberCodeRow {
                code: 200,
                reason: "Normal clearing".to_string(),
                calls: 10,
            },
            stats::MemberCodeRow {
                code: 486,
                reason: "Busy Here".to_string(),
                calls: 4,
            },
            stats::MemberCodeRow {
                code: 486,
                reason: "User busy".to_string(),
                calls: 1,
            },
        ];
        let drill = build_drill("+15551234567", &rows);
        assert_eq!(drill.total, 15);
        // The codes are merged and sorted by volume.
        assert_eq!(drill.codes.len(), 2);
        assert_eq!(drill.codes[0].code, "200");
        assert_eq!(drill.codes[0].calls, 10);
        assert_eq!(drill.codes[0].share, "66.7%");
        assert_eq!(drill.codes[1].code, "486");
        assert_eq!(drill.codes[1].calls, 5);
        // The reasons are listed too.
        assert_eq!(drill.reasons.len(), 3);
    }

    /// Write the rendered page to a file, so the layout can be looked
    /// at in a browser without a live database.
    ///
    /// The path comes from `RUSTO_PREVIEW_OUT`; without it the test
    /// does nothing.
    #[test]
    fn the_quality_page_can_be_previewed() {
        let Ok(path) = std::env::var("RUSTO_PREVIEW_OUT") else {
            return;
        };
        let html = preview_html();
        std::fs::write(&path, html).expect("the preview must be written");
    }

    /// A realistic scenario, rendered into a file the operator (or
    /// the author) can open in a browser: eight buckets, one member
    /// that flips to 486/503 halfway through, one that stopped and
    /// one that is new.
    fn preview_html() -> String {
        // name, calls now, answer rate now, answer rate before
        let mut members = vec![
            ("+15551234567", 2400i64, 92.0f64, 92.0f64),
            ("+15559876543", 1180, 97.0, 97.6),
            ("sipgw.example.net", 980, 99.0, 98.6),
            ("+442071838750", 640, 41.0, 89.0),
            ("+79001234567", 310, 88.0, 91.2),
            ("+15550001111", 120, 100.0, 100.0),
            ("+34600123456", 96, 64.0, 73.8),
            ("+4915112345678", 41, 71.0, 68.6),
            ("+18005551212", 54, 0.0, 100.0),
        ];
        // The handler orders the rows by answer rate, worst first.
        members.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap());
        // The member that breaks halfway through the window.
        const BROKEN: usize = 0;

        let first = NaiveDateTime::parse_from_str("2026-12-15 16:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        let buckets: Vec<NaiveDateTime> =
            (0..8).map(|i| first + Duration::minutes(i * 15)).collect();

        let mut rows: Vec<MemberRow> = Vec::new();
        let mut changes: Vec<ChangeRow> = Vec::new();
        let mut labels: Vec<String> = Vec::new();
        let mut grid: Vec<Vec<Option<MixCell>>> = Vec::new();

        for (i, (member, calls, rate, before)) in members.iter().enumerate() {
            let total = *calls;
            let delta = rate - before;
            let answered = (total as f64 * rate / 100.0) as i64;
            let failed = total - answered;
            let c4 = (failed as f64 * 0.62) as i64;
            let c5 = (failed as f64 * 0.28) as i64;
            let c3 = (failed as f64 * 0.10) as i64;
            let state = if *rate < 50.0 {
                Health::Failing
            } else if *rate < 90.0 {
                Health::Degraded
            } else {
                Health::Ok
            };
            let mut line: Vec<Option<MixCell>> = Vec::new();
            for (b, bucket) in buckets.iter().enumerate() {
                // The incident: one member starts failing halfway
                // through the window.
                let broken = i == BROKEN && b >= 4;
                let t = (total / 8) as i64 * if broken { 1 } else { 1 };
                let a = (t as f64 * if broken { 0.15 } else { rate / 100.0 }) as i64;
                let f = t - a;
                if t == 0 {
                    line.push(None);
                    continue;
                }
                let mut segments: Vec<(&'static str, i64)> = Vec::new();
                segments.push((chart::SUCCESS, a));
                if f > 0 {
                    segments.push((chart::DANGER, (f as f64 * 0.6) as i64));
                    segments.push(("#fb923c", f - (f as f64 * 0.6) as i64));
                }
                line.push(Some(MixCell {
                    segments,
                    value: chart::fmt_compact(t),
                    title: format!(
                        "{} — {} — {} calls — 2xx: {}, 4xx: {}",
                        member,
                        bucket.format("%Y-%m-%d %H:%M"),
                        t,
                        a,
                        f
                    ),
                }));
            }
            grid.push(line);
            labels.push((*member).to_string());

            rows.push(MemberRow {
                member: (*member).to_string(),
                state: state.label(),
                state_class: state.css(),
                calls: total,
                answer_pct: format!("{rate:.1}%"),
                delta_text: format!("{:+.1} pp", delta),
                delta_class: if delta <= -15.0 {
                    "danger"
                } else if delta <= -5.0 {
                    "warn"
                } else {
                    "muted"
                },
                volume_text: format!("volume {:+.0}%", delta / 3.0),
                c2xx: answered,
                c3xx: c3,
                c4xx: c4,
                c5xx: c5,
                cnone: 0,
                judged: total >= MIN_CALLS,
                drill_url: format!("/quality?member={}", member.replace('+', "%2B")),
                list_url: format!("/?caller={}", member.replace('+', "%2B")),
            });

            if delta <= -5.0 {
                changes.push(ChangeRow {
                    member: (*member).to_string(),
                    state: state.label(),
                    state_class: state.css(),
                    calls: total,
                    note: format!(
                        "answer rate {:+.1} pp ({before:.0}% → {rate:.0}%)",
                        delta
                    ),
                    note_class: if delta <= -15.0 { "danger" } else { "warn" },
                    drill_url: format!("/quality?member={}", member.replace('+', "%2B")),
                });
            }
        }

        let cols: Vec<chart::HeatColumn> = buckets
            .iter()
            .map(|b| chart::HeatColumn {
                label: b.format("%H:%M").to_string(),
                day: "2026-12-15".to_string(),
                title: b.format("%Y-%m-%d %H:%M").to_string(),
            })
            .collect();
        let legend = vec![
            (chart::SUCCESS, "2xx answered"),
            (chart::WARN, "3xx redirect"),
            (chart::DANGER, "4xx client error"),
            ("#fb923c", "5xx/6xx server error"),
            (chart::MUTED, "no response"),
        ];
        let matrix_html = chart::composition_matrix(
            "",
            &labels,
            &cols,
            &grid,
            &legend,
        );

        let drill = Drill {
            member: "+442071838750".to_string(),
            codes: vec![
                DrillCode {
                    code: "200".to_string(),
                    calls: 266,
                    share: "41.6%".to_string(),
                    css: "success",
                },
                DrillCode {
                    code: "486".to_string(),
                    calls: 198,
                    share: "30.9%".to_string(),
                    css: "danger",
                },
                DrillCode {
                    code: "503".to_string(),
                    calls: 121,
                    share: "18.9%".to_string(),
                    css: "danger",
                },
                DrillCode {
                    code: "404".to_string(),
                    calls: 40,
                    share: "6.2%".to_string(),
                    css: "danger",
                },
                DrillCode {
                    code: "603".to_string(),
                    calls: 15,
                    share: "2.3%".to_string(),
                    css: "danger",
                },
            ],
            reasons: vec![
                DrillReason {
                    reason: "Busy Here".to_string(),
                    calls: 198,
                },
                DrillReason {
                    reason: "Service Unavailable".to_string(),
                    calls: 121,
                },
                DrillReason {
                    reason: "No Answer".to_string(),
                    calls: 40,
                },
                DrillReason {
                    reason: "Normal clearing".to_string(),
                    calls: 266,
                },
            ],
            total: 640,
            list_url: "/?caller=%2B442071838750".to_string(),
            close_url: "/quality".to_string(),
        };

        let t = tmpl();
        QualityTemplate {
            // The preview is opened from disk, so the page's assets
            // have to be reachable from the file's own directory.
            base_path: "rusto-voip-mon".to_string(),
            scope: "2026-12-15 16:30 → 17:30 · 5,821 calls on this page".to_string(),
            generated_at: "17:31:04".to_string(),
            changes,
            changes_note: "3 member(s) moved. Ranked by severity — the volume floor is 20 \
calls, so a member below it is not judged on its answer rate."
                .to_string(),
            matrix_html,
            matrix_note: "one row per phone number · the bar is the mix of the codes, the \
number is the volume"
                .to_string(),
            members_label: "9 member(s) shown — the busiest carries 2,400 calls".to_string(),
            rows,
            drill: Some(drill),
            window_choices: vec![
                Choice { label: "15 min".into(), url: "/quality?window=15".into(), active: false },
                Choice { label: "30 min".into(), url: "/quality?window=30".into(), active: false },
                Choice { label: "1 h".into(), url: "/quality?window=60".into(), active: true },
                Choice { label: "3 h".into(), url: "/quality?window=180".into(), active: false },
                Choice { label: "6 h".into(), url: "/quality?window=360".into(), active: false },
                Choice { label: "24 h".into(), url: "/quality?window=1440".into(), active: false },
            ],
            bucket_choices: vec![
                Choice { label: "15 min".into(), url: "/quality?bucket=15".into(), active: true },
                Choice { label: "30 min".into(), url: "/quality?bucket=30".into(), active: false },
                Choice { label: "1 h".into(), url: "/quality?bucket=60".into(), active: false },
            ],
            baseline_choices: vec![
                Choice { label: "previous window".into(), url: "/quality?baseline=prev".into(), active: true },
                Choice { label: "yesterday".into(), url: "/quality?baseline=yesterday".into(), active: false },
                Choice { label: "no baseline".into(), url: "/quality?baseline=none".into(), active: false },
            ],
            refresh_choices: vec![
                Choice { label: "15s".into(), url: "/quality?refresh=15".into(), active: false },
                Choice { label: "30s".into(), url: "/quality?refresh=30".into(), active: true },
                Choice { label: "60s".into(), url: "/quality?refresh=60".into(), active: false },
                Choice { label: "off".into(), url: "/quality?refresh=0".into(), active: false },
            ],
            ..t
        }
        .render()
        .expect("the quality template must render")
    }

    /// The page must render — a template error is a 500 for the
    /// operator, and the page is the whole point of it.
    #[test]
    fn the_quality_template_renders() {
        let html = tmpl().render().expect("the quality template must render");
        assert!(html.contains("Code composition over time"), "got: {html}");
        assert!(html.contains("+15551234567"), "got: {html}");
        assert!(html.contains("What changed"), "got: {html}");
        assert!(html.contains("times in"), "got: {html}");
        assert!(html.contains("UTC+03:00"), "got: {html}");
    }

    /// A template with the shapes the handler builds.
    fn tmpl() -> QualityTemplate {
        QualityTemplate {
            base_path: String::new(),
            user: Some(crate::auth::session::SessionUser::new(
                1,
                "alice".to_string(),
                true,
                true,
                true,
            )),
            scope: "2026-12-15 02:30 → 03:30 · 1,204 calls".to_string(),
            tz_label: "UTC+03:00".to_string(),
            tz_options_html: "<option value=\"10800\">Moscow</option>".to_string(),
            generated_at: "03:30:12".to_string(),
            dimension_label: "phone number".to_string(),
            side_label: "caller".to_string(),
            window_label: "1 h".to_string(),
            bucket_label: "15 min".to_string(),
            baseline_label: "the previous 1 h".to_string(),
            refresh_label: "every 30s".to_string(),
            refresh_secs: 30,
            dim_number_url: "/quality?dim=number".to_string(),
            dim_ip_url: "/quality?dim=ip".to_string(),
            side_caller_url: "/quality?side=caller".to_string(),
            side_callee_url: "/quality?side=callee".to_string(),
            is_number: true,
            is_ip: false,
            is_caller: true,
            is_callee: false,
            window_choices: vec![Choice {
                label: "1 h".to_string(),
                url: "/quality?window=60".to_string(),
                active: true,
            }],
            bucket_choices: vec![Choice {
                label: "15 min".to_string(),
                url: "/quality?bucket=15".to_string(),
                active: true,
            }],
            baseline_choices: vec![Choice {
                label: "previous window".to_string(),
                url: "/quality?baseline=prev".to_string(),
                active: true,
            }],
            refresh_choices: vec![Choice {
                label: "30s".to_string(),
                url: "/quality?refresh=30".to_string(),
                active: true,
            }],
            changes: vec![ChangeRow {
                member: "+15551234567".to_string(),
                state: "failing",
                state_class: "danger",
                calls: 41,
                note: "answer rate -18.4 pp (92% → 22%)".to_string(),
                note_class: "warn",
                drill_url: "/quality?member=%2B15551234567".to_string(),
            }],
            changes_note: "1 member(s) moved.".to_string(),
            matrix_html: chart::composition_matrix(
                "Code composition over time",
                &["+15551234567".to_string()],
                &[chart::HeatColumn {
                    label: "03:15".to_string(),
                    day: String::new(),
                    title: "2026-12-15 03:15".to_string(),
                }],
                &[vec![Some(MixCell {
                    segments: vec![(chart::SUCCESS, 8), (chart::DANGER, 2)],
                    value: "10".to_string(),
                    title: "probe -- 2xx: 8, 4xx: 2".to_string(),
                })]],
                &[(chart::SUCCESS, "2xx answered")],
            ),
            matrix_note: "one row per phone number".to_string(),
            members_label: "1 member(s) shown — the busiest carries 1,204 calls".to_string(),
            rows: vec![MemberRow {
                member: "+15551234567".to_string(),
                state: "failing",
                state_class: "danger",
                calls: 41,
                answer_pct: "22.0%".to_string(),
                delta_text: "-18.4 pp".to_string(),
                delta_class: "danger",
                volume_text: "volume -12%".to_string(),
                c2xx: 9,
                c3xx: 0,
                c4xx: 30,
                c5xx: 0,
                cnone: 2,
                judged: true,
                drill_url: "/quality?member=%2B15551234567".to_string(),
                list_url: "/?caller=%2B15551234567".to_string(),
            }],
            drill: None,
            query_error: None,
            list_url: "/".to_string(),
            dashboard_url: "/dashboard".to_string(),
        }
    }
}
