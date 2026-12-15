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

/// One (code, reason) pair — the unit the composition is built from.
///
/// The same SIP code means different things with different reasons:
/// 486 "Busy Here" is a peer that is busy, 503 "No route to
/// destination" is a routing problem, and the codes alone would not
/// tell them apart. So the reason travels with the code everywhere on
/// this page.
#[derive(Debug, Clone)]
struct Pair {
    code: u16,
    reason: String,
    calls: i64,
}

/// The composition of a member's calls.
///
/// A call with no recorded SIP response counts as a failure: it was
/// not answered, whatever the sniffer managed to capture.
#[derive(Debug, Clone, Default)]
struct Mix {
    /// The (code, reason) pairs.
    pairs: Vec<Pair>,
    answered: i64,
    redirect: i64,
    client: i64,
    server: i64,
    none: i64,
}

impl Mix {
    /// Add the calls of one SIP response code and its reason.
    fn add(&mut self, code: u16, reason: &str, calls: i64) {
        match code {
            100..=299 => self.answered += calls,
            300..=399 => self.redirect += calls,
            400..=499 => self.client += calls,
            500..=699 => self.server += calls,
            _ => self.none += calls,
        }
        match self
            .pairs
            .iter_mut()
            .find(|p| p.code == code && p.reason == reason)
        {
            Some(p) => p.calls += calls,
            None => self.pairs.push(Pair {
                code,
                reason: reason.to_string(),
                calls,
            }),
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

    /// The biggest failing pair — the one that explains the failures.
    fn worst_failure(&self) -> Option<&Pair> {
        self.pairs
            .iter()
            .filter(|p| !(100..=299).contains(&p.code))
            .max_by_key(|p| p.calls)
    }
}

/// The class a SIP code belongs to — the order the colours run in.
fn class_rank(code: u16) -> u8 {
    match code {
        100..=299 => 0,
        300..=399 => 1,
        400..=499 => 2,
        500..=699 => 3,
        _ => 4,
    }
}

/// The colour of a SIP code class.
fn class_color(code: u16) -> &'static str {
    match code {
        100..=299 => chart::SUCCESS,
        300..=399 => chart::WARN,
        400..=499 => chart::DANGER,
        500..=699 => "#fb923c",
        _ => chart::MUTED,
    }
}

/// A code with its reason, as the page spells it.
fn pair_label(code: u16, reason: &str) -> String {
    let reason = reason.trim();
    if code == 0 {
        if reason.is_empty() {
            "no response".to_string()
        } else {
            format!("no response · {reason}")
        }
    } else if reason.is_empty() {
        code.to_string()
    } else {
        format!("{code} {reason}")
    }
}

/// The stacked bar of a code mix: one segment per (code, reason)
/// pair, coloured by the class of the code.
fn mix_segments(mix: &Mix) -> Vec<chart::MixSegment> {
    let total = mix.total();
    let mut pairs: Vec<&Pair> = mix.pairs.iter().collect();
    // The colour blocks stay together — 2xx first, then 3xx, 4xx,
    // 5xx/6xx and the calls with no response at all — and inside a
    // class the biggest pair comes first.
    pairs.sort_by(|a, b| {
        class_rank(a.code)
            .cmp(&class_rank(b.code))
            .then(b.calls.cmp(&a.calls))
    });
    pairs
        .into_iter()
        .map(|p| chart::MixSegment {
            color: class_color(p.code),
            value: p.calls,
            title: format!(
                "{} — {} calls ({:.1}%)",
                pair_label(p.code, &p.reason),
                p.calls,
                if total > 0 {
                    p.calls as f64 * 100.0 / total as f64
                } else {
                    0.0
                }
            ),
        })
        .collect()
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
    /// The display label — the sensor's name, or the address.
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
    /// The composition bar — one segment per (code, reason) pair.
    pub bar_html: String,
    /// The biggest failing pair, as "486 Busy Here".
    pub failure_label: String,
    /// How many calls ended that way.
    pub failure_calls: i64,
    /// False when the member has too few calls to be judged.
    pub judged: bool,
    pub drill_url: String,
    pub list_url: String,
}

/// One (code, reason) pair of the drill-down.
#[derive(Debug, Clone)]
pub struct DrillCode {
    /// The SIP response code.
    pub code: String,
    /// The reason behind it — what the code actually meant.
    pub reason: String,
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
    /// The display label of the member.
    pub member: String,
    /// The key the URLs use.
    pub key: String,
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
    pub dim_ip_url: String,
    pub dim_sensor_url: String,
    pub side_caller_url: String,
    pub side_callee_url: String,
    /// True when the page is showing one dimension.
    pub is_ip: bool,
    pub is_sensor: bool,
    /// False for the sensor dimension — a probe has no "side".
    pub side_applies: bool,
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
        Some("sensor") => MemberDimension::Sensor,
        _ => MemberDimension::Ip,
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

    // --- the sensor names, so a probe is never a bare number.
    let sensor_names = crate::sensors::name_map(&state.pool, &state.sensor_schema).await;
    let label_of = |key: &str| -> String {
        match dim {
            MemberDimension::Ip => key.to_string(),
            MemberDimension::Sensor => match key.parse::<u16>() {
                Ok(id) => crate::sensors::display(id, &sensor_names),
                Err(_) => key.to_string(),
            },
        }
    };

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
            Some(build_drill(member, &label_of(member), &rows))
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
        e.current.add(c.code, &c.reason, c.calls);
        e.buckets.entry(c.at).or_default().add(c.code, &c.reason, c.calls);
    }
    for m in &members {
        by_member
            .entry(m.clone())
            .or_insert_with(|| MemberStat::new(m.clone()));
    }
    for t in &base_totals {
        if let Some(e) = by_member.get_mut(&t.member) {
            e.baseline.add(t.code, "", t.calls);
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

        // The biggest failing pair — the code *and* what it meant.
        let failure = s.current.worst_failure();
        rows.push(MemberRow {
            member: label_of(&s.member),
            state: state.label(),
            state_class: state.css(),
            calls,
            answer_pct: format!("{:.1}%", s.current.answer_rate() * 100.0),
            delta_text,
            delta_class,
            volume_text,
            bar_html: chart::mix_bar(&mix_segments(&s.current), s.current.total()),
            failure_label: match failure {
                Some(p) => pair_label(p.code, &p.reason),
                None => "—".to_string(),
            },
            failure_calls: failure.map(|p| p.calls).unwrap_or(0),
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
                member: label_of(&s.member),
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
    let row_labels: Vec<String> = stats.iter().map(|s| label_of(&s.member)).collect();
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
            line.push(Some(MixCell {
                segments: mix_segments(mix),
                value: chart::fmt_compact(total),
                title: format!(
                    "{} — {} — {} calls — {}",
                    label_of(&s.member),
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
        d.list_url = list_for(Some(&d.key));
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
        dim_ip_url: link("dim", "ip"),
        dim_sensor_url: link("dim", "sensor"),
        side_caller_url: link("side", "caller"),
        side_callee_url: link("side", "callee"),
        is_ip: dim == MemberDimension::Ip,
        is_sensor: dim == MemberDimension::Sensor,
        side_applies: dim == MemberDimension::Ip,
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
        (MemberDimension::Ip, NumberSide::Caller) => "src_ip",
        (MemberDimension::Ip, NumberSide::Callee) => "dst_ip",
        // A probe is on both sides of the call.
        (MemberDimension::Sensor, _) => "id_sensor",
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
///
/// Every entry is a (code, reason) pair — the code alone does not say
/// what happened.
fn mix_breakdown(mix: &Mix) -> String {
    let mut pairs: Vec<&Pair> = mix.pairs.iter().collect();
    pairs.sort_by(|a, b| b.calls.cmp(&a.calls));
    let mut parts: Vec<String> = Vec::new();
    for p in pairs.iter().take(6) {
        parts.push(format!("{}: {}", pair_label(p.code, &p.reason), p.calls));
    }
    if pairs.len() > 6 {
        parts.push(format!("… {} more", pairs.len() - 6));
    }
    if parts.is_empty() {
        "no calls".to_string()
    } else {
        parts.join(", ")
    }
}

/// Build the drill-down of one member from its code rows.
///
/// The unit is the (code, reason) pair: the same code with a
/// different reason is a different story, so the two are never
/// merged into one row.
fn build_drill(member: &str, label: &str, rows: &[stats::MemberCodeRow]) -> Drill {
    let total: i64 = rows.iter().map(|r| r.calls).sum();
    let codes: Vec<DrillCode> = rows
        .iter()
        .map(|r| DrillCode {
            code: if r.code == 0 {
                "—".to_string()
            } else {
                r.code.to_string()
            },
            reason: if !r.reason.trim().is_empty() {
                r.reason.clone()
            } else if r.code == 0 {
                "no response recorded".to_string()
            } else {
                "no reason recorded".to_string()
            },
            calls: r.calls,
            share: share_of(r.calls, total),
            css: code_class(r.code),
        })
        .collect();

    // The reasons on their own: one reason can come from several
    // codes, and "Busy Here" across the board is a different finding
    // from "Busy Here on 480".
    let mut by_reason: Vec<(String, i64)> = Vec::new();
    for r in rows {
        let reason = if !r.reason.trim().is_empty() {
            r.reason.clone()
        } else if r.code == 0 {
            "no response recorded".to_string()
        } else {
            "no reason recorded".to_string()
        };
        match by_reason.iter_mut().find(|(k, _)| *k == reason) {
            Some((_, n)) => *n += r.calls,
            None => by_reason.push((reason, r.calls)),
        }
    }
    by_reason.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let reasons: Vec<DrillReason> = by_reason
        .iter()
        .take(10)
        .map(|(reason, calls)| DrillReason {
            reason: reason.clone(),
            calls: *calls,
        })
        .collect();

    Drill {
        member: label.to_string(),
        key: member.to_string(),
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

    /// The drill-down lists the (code, reason) pairs of one member.
    ///
    /// The same code with a different reason is a different row: 486
    /// "Busy Here" and 486 "User busy" are not the same finding.
    #[test]
    fn the_drill_down_keeps_the_code_and_the_reason_together() {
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
        let drill = build_drill("10.20.1.14", "10.20.1.14", &rows);
        assert_eq!(drill.total, 15);
        // The pairs are listed as they came, biggest first.
        assert_eq!(drill.codes.len(), 3);
        assert_eq!(drill.codes[0].code, "200");
        assert_eq!(drill.codes[0].reason, "Normal clearing");
        assert_eq!(drill.codes[0].calls, 10);
        assert_eq!(drill.codes[0].share, "66.7%");
        // The two 486s are separate rows, each with its own reason.
        assert_eq!(drill.codes[1].code, "486");
        assert_eq!(drill.codes[1].reason, "Busy Here");
        assert_eq!(drill.codes[2].reason, "User busy");
        // The reasons are aggregated on their own as well.
        assert_eq!(drill.reasons.len(), 3);
    }

    /// The composition is built from the (code, reason) pairs, not
    /// from the code alone — so two different meanings of 486 are two
    /// different segments.
    #[test]
    fn the_composition_is_built_from_code_and_reason() {
        let mut m = Mix::default();
        m.add(486, "Busy Here", 4);
        m.add(486, "User busy", 1);
        m.add(200, "Normal clearing", 10);
        let segs = mix_segments(&m);
        assert_eq!(segs.len(), 3, "the two 486s are separate segments");
        // The 2xx comes first, so the colour blocks stay together.
        assert_eq!(segs[0].color, chart::SUCCESS);
        assert!(segs[0].title.contains("200 Normal clearing"));
        // The failures carry their reason.
        assert!(segs[1].title.contains("486 Busy Here"));
        assert!(segs[2].title.contains("486 User busy"));
        // The biggest failing pair is the one that explains it.
        let worst = m.worst_failure().expect("a failure");
        assert_eq!(worst.code, 486);
        assert_eq!(worst.reason, "Busy Here");
        assert_eq!(worst.calls, 4);
    }

    /// A pair with no reason recorded still says what it is.
    #[test]
    fn a_pair_without_a_reason_still_reads() {
        assert_eq!(pair_label(200, ""), "200");
        assert_eq!(pair_label(0, ""), "no response");
        assert_eq!(pair_label(486, " Busy Here "), "486 Busy Here");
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

    /// The segments of one fake bucket: `answered` calls that went
    /// through and `failed` calls that did not, split over the two
    /// reasons that show up most.
    fn preview_segments(answered: i64, failed: i64) -> Vec<chart::MixSegment> {
        let total = (answered + failed).max(1);
        let pct = |v: i64| v as f64 * 100.0 / total as f64;
        let mut out = Vec::new();
        if answered > 0 {
            out.push(chart::MixSegment {
                color: chart::SUCCESS,
                value: answered,
                title: format!("200 Normal clearing — {answered} calls ({:.1}%)", pct(answered)),
            });
        }
        if failed > 0 {
            let busy = failed / 2;
            let gone = failed - busy;
            out.push(chart::MixSegment {
                color: chart::DANGER,
                value: busy,
                title: format!("486 Busy Here — {busy} calls ({:.1}%)", pct(busy)),
            });
            out.push(chart::MixSegment {
                color: "#fb923c",
                value: gone,
                title: format!("503 Service Unavailable — {gone} calls ({:.1}%)", pct(gone)),
            });
        }
        out
    }

    /// A realistic scenario, rendered into a file the operator (or
    /// the author) can open in a browser: eight buckets of signalling
    /// IPs, one of them flipping to 486/503 halfway through the
    /// window, one that stopped and one that is new.
    fn preview_html() -> String {
        // key, calls now, answer rate now, answer rate before
        let mut members = vec![
            ("10.20.1.14", 2400i64, 92.0f64, 92.0f64),
            ("10.20.1.22", 1180, 97.0, 97.6),
            ("10.20.4.7", 980, 99.0, 98.6),
            ("10.30.2.9", 640, 41.0, 89.0),
            ("10.30.5.1", 310, 88.0, 91.2),
            ("10.44.0.3", 120, 100.0, 100.0),
            ("10.44.7.2", 96, 64.0, 73.8),
            ("10.60.0.8", 41, 71.0, 68.6),
            ("10.61.3.4", 54, 0.0, 100.0),
        ];
        // The handler orders the rows by answer rate, worst first.
        members.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap());
        // The member that breaks halfway through the window.
        let broken = members.iter().position(|m| m.0 == "10.30.2.9").unwrap();

        let first =
            NaiveDateTime::parse_from_str("2026-12-15 16:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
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
                let is_broken = i == broken && b >= 4;
                let t = total / 8;
                let a = (t as f64 * if is_broken { 0.15 } else { rate / 100.0 }) as i64;
                let f = t - a;
                if t == 0 {
                    line.push(None);
                    continue;
                }
                line.push(Some(MixCell {
                    segments: preview_segments(a, f),
                    value: chart::fmt_compact(t),
                    title: format!(
                        "{} — {} — {} calls — 200: {}, 486: {}, 503: {}",
                        member,
                        bucket.format("%Y-%m-%d %H:%M"),
                        t,
                        a,
                        f / 2,
                        f - f / 2
                    ),
                }));
            }
            grid.push(line);
            labels.push((*member).to_string());

            let failure_label = if failed > 0 {
                format!("486 Busy Here")
            } else {
                "—".to_string()
            };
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
                bar_html: chart::mix_bar(
                    &preview_segments(answered, failed),
                    total,
                ),
                failure_label,
                failure_calls: failed / 2,
                judged: total >= MIN_CALLS,
                drill_url: format!("/quality?member={member}"),
                list_url: format!("/?src_ip={member}"),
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
                    drill_url: format!("/quality?member={member}"),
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
        let matrix_html = chart::composition_matrix("", &labels, &cols, &grid, &legend);

        let drill = Drill {
            member: "10.30.2.9".to_string(),
            key: "10.30.2.9".to_string(),
            codes: vec![
                DrillCode {
                    code: "200".to_string(),
                    reason: "Normal clearing".to_string(),
                    calls: 262,
                    share: "41.0%".to_string(),
                    css: "success",
                },
                DrillCode {
                    code: "486".to_string(),
                    reason: "Busy Here".to_string(),
                    calls: 198,
                    share: "30.9%".to_string(),
                    css: "danger",
                },
                DrillCode {
                    code: "503".to_string(),
                    reason: "Service Unavailable".to_string(),
                    calls: 121,
                    share: "18.9%".to_string(),
                    css: "danger",
                },
                DrillCode {
                    code: "480".to_string(),
                    reason: "Temporarily Unavailable".to_string(),
                    calls: 40,
                    share: "6.2%".to_string(),
                    css: "danger",
                },
                DrillCode {
                    code: "603".to_string(),
                    reason: "Decline".to_string(),
                    calls: 15,
                    share: "2.3%".to_string(),
                    css: "danger",
                },
            ],
            reasons: vec![
                DrillReason {
                    reason: "Normal clearing".to_string(),
                    calls: 262,
                },
                DrillReason {
                    reason: "Busy Here".to_string(),
                    calls: 198,
                },
                DrillReason {
                    reason: "Service Unavailable".to_string(),
                    calls: 121,
                },
                DrillReason {
                    reason: "Temporarily Unavailable".to_string(),
                    calls: 40,
                },
            ],
            total: 640,
            list_url: "/?src_ip=10.30.2.9".to_string(),
            close_url: "/quality".to_string(),
        };

        let t = tmpl();
        QualityTemplate {
            // The preview is opened from disk, so the page's assets
            // have to be reachable from the file's own directory.
            base_path: "rusto-voip-mon".to_string(),
            scope: "2026-12-15 16:30 → 17:30 · 5,821 calls on this page".to_string(),
            generated_at: "17:31:04".to_string(),
            dimension_label: "signalling IP".to_string(),
            side_label: "caller".to_string(),
            changes,
            changes_note: "3 member(s) moved. Ranked by severity — the volume floor is 20 \
calls, so a member below it is not judged on its answer rate."
                .to_string(),
            matrix_html,
            matrix_note: "one row per signalling IP · the bar is the mix of the codes, the \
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
            scope: "2026-12-15 02:30 → 03:30 · 1,204 calls on this page".to_string(),
            tz_label: "UTC+03:00".to_string(),
            tz_options_html: "<option value=\"10800\">Moscow</option>".to_string(),
            generated_at: "03:30:12".to_string(),
            dimension_label: "signalling IP".to_string(),
            side_label: "caller".to_string(),
            window_label: "1 h".to_string(),
            bucket_label: "15 min".to_string(),
            baseline_label: "the previous 1 h".to_string(),
            refresh_label: "every 30s".to_string(),
            refresh_secs: 30,
            dim_ip_url: "/quality?dim=ip".to_string(),
            dim_sensor_url: "/quality?dim=sensor".to_string(),
            side_caller_url: "/quality?side=caller".to_string(),
            side_callee_url: "/quality?side=callee".to_string(),
            is_ip: true,
            is_sensor: false,
            side_applies: true,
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
                member: "10.30.2.9".to_string(),
                state: "failing",
                state_class: "danger",
                calls: 640,
                note: "answer rate -48.0 pp (89% → 41%)".to_string(),
                note_class: "warn",
                drill_url: "/quality?member=10.30.2.9".to_string(),
            }],
            changes_note: "3 member(s) moved.".to_string(),
            matrix_html: chart::composition_matrix(
                "",
                &["10.30.2.9".to_string()],
                &[chart::HeatColumn {
                    label: "03:15".to_string(),
                    day: String::new(),
                    title: "2026-12-15 03:15".to_string(),
                }],
                &[vec![Some(MixCell {
                    segments: vec![chart::MixSegment {
                        color: chart::SUCCESS,
                        value: 8,
                        title: "200 Normal clearing — 8 calls (80.0%)".to_string(),
                    }],
                    value: "10".to_string(),
                    title: "10.30.2.9 — 200: 8".to_string(),
                })]],
                &[(chart::SUCCESS, "2xx answered")],
            ),
            matrix_note: "one row per signalling IP".to_string(),
            members_label: "1 member(s) shown — the busiest carries 640 calls".to_string(),
            rows: vec![MemberRow {
                member: "10.30.2.9".to_string(),
                state: "failing",
                state_class: "danger",
                calls: 640,
                answer_pct: "41.0%".to_string(),
                delta_text: "-48.0 pp".to_string(),
                delta_class: "danger",
                volume_text: "volume -16%".to_string(),
                bar_html: chart::mix_bar(
                    &[chart::MixSegment {
                        color: chart::SUCCESS,
                        value: 262,
                        title: "200 Normal clearing — 262 calls (41.0%)".to_string(),
                    }],
                    640,
                ),
                failure_label: "486 Busy Here".to_string(),
                failure_calls: 198,
                judged: true,
                drill_url: "/quality?member=10.30.2.9".to_string(),
                list_url: "/?src_ip=10.30.2.9".to_string(),
            }],
            drill: None,
            query_error: None,
            list_url: "/".to_string(),
            dashboard_url: "/dashboard".to_string(),
        }
    }

    /// The page must render — a template error is a 500 for the
    /// operator, and the page is the whole point of it.
    #[test]
    fn the_quality_template_renders() {
        let html = tmpl().render().expect("the quality template must render");
        assert!(html.contains("10.30.2.9"), "got: {html}");
        assert!(html.contains("What changed"), "got: {html}");
        assert!(html.contains("times in"), "got: {html}");
        assert!(html.contains("UTC+03:00"), "got: {html}");
        // The composition is built from the code *and* its reason.
        assert!(html.contains("486 Busy Here"), "got: {html}");
    }
}
