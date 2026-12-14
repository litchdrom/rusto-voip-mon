//! The dashboard — charts over the same filtered CDR set as the list.
//!
//! The page takes the **same query parameters as the CDR list** and
//! builds the **same WHERE clause** ([`crate::cdr::NormalizedFilters::to_where`]),
//! so a chart can never show a different set of calls than the list
//! next to it. The charts themselves are inline SVG rendered on the
//! server — no JavaScript, no second request.

use std::collections::HashMap;

use askama::Template;
use axum::extract::{RawQuery, State};
use axum::response::IntoResponse;
use axum::response::Response;
use chrono::NaiveDateTime;

use crate::auth::session::SessionUser;
use crate::chart::{self, Bar, Column};
use crate::error::AppResult;
use crate::routes::cdr::filters_from_query;
use crate::stats::{self, NumberSide};
use crate::state::AppState;
use crate::triggers::{TriggerEventView, TriggerRuleView};

/// How many numbers the top-caller / top-callee charts show.
const TOP_N: usize = 8;

/// How many SIP codes the code chart shows.
const TOP_CODES: usize = 10;

/// How many sensors the per-sensor chart shows.
const TOP_SENSORS: usize = 10;

/// How many sensors get their own band in the calls-per-hour chart when
/// the operator has not said otherwise.
const DEFAULT_STACK_SENSORS: u32 = 5;

/// The most bands the calls-per-hour chart will draw — past this the
/// colours stop being distinguishable.
const MAX_STACK_SENSORS: u32 = 12;

/// How the calls-per-hour chart is stacked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackMode {
    /// One band per sensor — a probe going quiet shows up as a
    /// missing band.
    Sensor,
    /// The calls that ended on a 4xx-or-worse SIP code against the
    /// answered ones.
    Result,
}

/// Which sensors get their own band.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SensorSelection {
    /// The N busiest sensors over the window; the rest are folded into
    /// an "other" band.
    Top(u32),
    /// Every sensor that saw a call.
    All,
    /// Exactly these sensor ids.
    Explicit(Vec<u16>),
}

impl SensorSelection {
    /// What the operator is looking at, for the label.
    fn label(&self) -> String {
        match self {
            SensorSelection::Top(n) => format!("top {n}"),
            SensorSelection::All => "all".to_string(),
            SensorSelection::Explicit(ids) => ids
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

/// Read the stacking mode from the query string.
fn parse_stack_mode(raw: Option<&str>) -> StackMode {
    match raw {
        Some("result") => StackMode::Result,
        _ => StackMode::Sensor,
    }
}

/// Read which sensors get their own band from the query string.
///
/// `stack_sensors=5` — the five busiest; `stack_sensors=all` — every
/// sensor; `stack_sensors=1,4,7` — exactly those.
fn parse_sensor_selection(raw: Option<&str>) -> SensorSelection {
    let raw = raw.unwrap_or_default().trim().to_string();
    if raw.is_empty() {
        return SensorSelection::Top(DEFAULT_STACK_SENSORS);
    }
    if raw.eq_ignore_ascii_case("all") {
        return SensorSelection::All;
    }
    if let Ok(n) = raw.parse::<u32>() {
        return SensorSelection::Top(n.clamp(1, MAX_STACK_SENSORS));
    }
    let ids: Vec<u16> = raw
        .split(',')
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .collect();
    if ids.is_empty() {
        SensorSelection::Top(DEFAULT_STACK_SENSORS)
    } else {
        SensorSelection::Explicit(ids)
    }
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub struct DashboardTemplate {
    pub base_path: String,
    pub user: Option<SessionUser>,
    /// Human-readable description of what the charts cover.
    pub scope: String,
    /// The CDR list with the same filter applied.
    pub list_url: String,
    pub calls_over_time_svg: String,
    /// The controls under the calls-per-hour chart: how the hours are
    /// stacked, and which sensors get their own band. Plain links —
    /// the page needs no JavaScript.
    pub stack_sensor_url: String,
    pub stack_result_url: String,
    pub sensors_top5_url: String,
    pub sensors_top10_url: String,
    pub sensors_all_url: String,
    /// True when the chart is stacked by sensor (the default).
    pub stack_is_sensor: bool,
    /// What the sensor selection currently is ("top 5", "all", "1,4,7").
    pub sensors_label: String,
    /// Which of the sensor-selection links is the active one.
    pub sensors_top5_on: bool,
    pub sensors_top10_on: bool,
    pub sensors_all_on: bool,
    pub callers_svg: String,
    pub callees_svg: String,
    pub codes_svg: String,
    pub sensors_svg: String,
    pub mos_svg: String,
    pub loss_svg: String,
    /// The configured trigger rules.
    pub trigger_rules: Vec<TriggerRuleView>,
    /// The firings, newest first.
    pub trigger_events: Vec<TriggerEventView>,
    /// False when no rules file is configured at all.
    pub triggers_enabled: bool,
    /// The rules-file path, so the operator knows what to edit.
    pub triggers_path: String,
    /// Set when an aggregate query failed — the chart is then empty,
    /// and the operator is told why instead of staring at a blank box.
    pub query_error: Option<String>,
}

pub async fn dashboard(
    State(state): State<AppState>,
    user: SessionUser,
    raw_query: RawQuery,
) -> AppResult<Response> {
    let raw = raw_query.0.unwrap_or_default();
    let (filters, params) = filters_from_query(&raw);
    // Per-request TZ override wins, then session-stored, then env
    // default — the same resolution the list does.
    let query_tz: Option<i32> = params
        .first("tz_offset_secs")
        .or_else(|| params.first("tz_offset_hours")) // legacy alias
        .as_deref()
        .and_then(|s| s.parse().ok());
    let (tz, _) = state.resolve_tz(&user, query_tz);
    let normalized = filters.normalized(tz);
    let timeout = state.config.query_timeout_secs;
    let ip_shape = *state.ip_shape;
    let db_tz = state.config.db_tz_offset_secs;
    let op_tz = tz.local_minus_utc();
    let reason_schema = state.reason_schema.clone();

    // Every aggregate runs on the same WHERE clause, in parallel, each
    // capped by the query timeout. A failing aggregate degrades to an
    // empty chart — the rest of the page still works.
    let (time_r, callers_r, callees_r, codes_r, sensors_r, mos_r, loss_r) = tokio::join!(
        crate::error::with_query_timeout(
            timeout,
            stats::calls_over_time_by_sensor(
                &state.pool,
                &normalized,
                ip_shape,
                op_tz,
                db_tz,
                &reason_schema,
            ),
        ),
        crate::error::with_query_timeout(
            timeout,
            stats::top_numbers(
                &state.pool,
                &normalized,
                ip_shape,
                op_tz,
                db_tz,
                &reason_schema,
                NumberSide::Caller,
                TOP_N as u32,
            ),
        ),
        crate::error::with_query_timeout(
            timeout,
            stats::top_numbers(
                &state.pool,
                &normalized,
                ip_shape,
                op_tz,
                db_tz,
                &reason_schema,
                NumberSide::Callee,
                TOP_N as u32,
            ),
        ),
        crate::error::with_query_timeout(
            timeout,
            stats::sip_code_distribution(
                &state.pool,
                &normalized,
                ip_shape,
                op_tz,
                db_tz,
                &reason_schema,
                TOP_CODES as u32,
            ),
        ),
        crate::error::with_query_timeout(
            timeout,
            stats::calls_per_sensor(
                &state.pool,
                &normalized,
                ip_shape,
                op_tz,
                db_tz,
                &reason_schema,
                TOP_SENSORS as u32,
            ),
        ),
        crate::error::with_query_timeout(
            timeout,
            stats::mos_distribution(&state.pool, &normalized, ip_shape, op_tz, db_tz, &reason_schema),
        ),
        crate::error::with_query_timeout(
            timeout,
            stats::loss_distribution(&state.pool, &normalized, ip_shape, op_tz, db_tz, &reason_schema),
        ),
    );

    let mut query_error: Option<String> = None;
    let time = or_empty(time_r, "calls over time", &mut query_error);
    let callers = or_empty(callers_r, "top callers", &mut query_error);
    let callees = or_empty(callees_r, "top callees", &mut query_error);
    let codes = or_empty(codes_r, "SIP response codes", &mut query_error);
    let sensors = or_empty(sensors_r, "calls per sensor", &mut query_error);
    let mos = or_empty(mos_r, "MOS distribution", &mut query_error);
    let loss = or_empty(loss_r, "loss distribution", &mut query_error);

    // --- calls per hour, stacked by sensor (or by outcome).
    let sensor_names = sensor_name_map(&state).await;
    let stack_mode = parse_stack_mode(params.first("stack").as_deref());
    let sensor_selection = parse_sensor_selection(params.first("stack_sensors").as_deref());
    let calls_over_time_svg = build_calls_chart(&time, stack_mode, &sensor_selection, &sensor_names);

    // --- top callers / callees.
    let callers_svg = chart::bar_chart("Top callers", &rankers(&callers), &[], 480, 24);
    let callees_svg = chart::bar_chart("Top callees", &rankers(&callees), &[], 480, 24);

    // --- SIP response codes.
    let code_bars: Vec<Bar> = codes
        .iter()
        .map(|c| {
            Bar::new(c.code.to_string(), c.calls as f64, sip_code_color(c.code))
        })
        .collect();
    let codes_svg = chart::bar_chart("Final SIP response code", &code_bars, &[], 480, 24);

    // --- calls per sensor. The names live in the `sensors` table; a
    // sensor without a name (or an install whose sensors table has no
    // name column) falls back to its id.
    let sensor_bars: Vec<Bar> = sensors
        .iter()
        .map(|s| {
            Bar::new(
                sensor_label(s.id_sensor, &sensor_names),
                s.calls as f64,
                chart::ACCENT,
            )
        })
        .collect();
    let sensors_svg = chart::bar_chart("Calls per sensor", &sensor_bars, &[], 480, 24);

    // --- quality: MOS and loss histograms.
    let mos_columns: Vec<Column> = mos
        .iter()
        .map(|b| Column::single(b.label.clone(), b.calls as f64, mos_color(&b.label)))
        .collect();
    let mos_svg = chart::column_chart(
        "MOS distribution",
        &mos_columns,
        "calls",
        &[
            (chart::SUCCESS, "good (4.5+)"),
            (chart::ACCENT, "acceptable"),
            (chart::WARN, "poor"),
            (chart::DANGER, "bad (under 3.0)"),
        ],
        480,
        240,
    );

    let loss_columns: Vec<Column> = loss
        .iter()
        .map(|b| Column::single(b.label.clone(), b.calls as f64, loss_color(&b.label)))
        .collect();
    let loss_svg = chart::column_chart(
        "Packet loss (worse leg)",
        &loss_columns,
        "calls",
        &[
            (chart::SUCCESS, "clean"),
            (chart::ACCENT, "under 1%"),
            (chart::WARN, "1-5%"),
            (chart::DANGER, "over 5%"),
        ],
        480,
        240,
    );

    // --- triggers.
    let (trigger_rules, trigger_events) = {
        let t = state
            .triggers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (t.rule_views(), t.event_views())
    };
    let triggers_path = state
        .config
        .triggers_file
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    // The "same filter, different view" links: they carry the time
    // range, the IPs and the TZ override with them.
    let base = state.config.base_path.as_str();
    let view_url = |key: &str, value: &str| format!("{base}/dashboard{}", params.with(key, value));

    let tmpl = DashboardTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        scope: scope_summary(&filters, &normalized),
        list_url: format!(
            "{}/?{}",
            state.config.base_path.as_str(),
            raw.trim_start_matches('?')
        ),
        calls_over_time_svg,
        stack_sensor_url: view_url("stack", "sensor"),
        stack_result_url: view_url("stack", "result"),
        sensors_top5_url: view_url("stack_sensors", "5"),
        sensors_top10_url: view_url("stack_sensors", "10"),
        sensors_all_url: view_url("stack_sensors", "all"),
        stack_is_sensor: stack_mode == StackMode::Sensor,
        sensors_label: sensor_selection.label(),
        sensors_top5_on: matches!(&sensor_selection, SensorSelection::Top(5)),
        sensors_top10_on: matches!(&sensor_selection, SensorSelection::Top(10)),
        sensors_all_on: matches!(&sensor_selection, SensorSelection::All),
        callers_svg,
        callees_svg,
        codes_svg,
        sensors_svg,
        mos_svg,
        loss_svg,
        trigger_rules,
        trigger_events,
        triggers_enabled: state.config.triggers_file.is_some(),
        triggers_path,
        query_error,
    };
    let body = tmpl
        .render()
        .map_err(|e| crate::error::AppError::Internal(format!("render: {e}")))?;
    // Cache-Control: no-store, like the CDR list — a cached dashboard
    // would show stale charts after a server-side change.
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

/// Turn a failed aggregate into an empty chart and a note for the
/// page — one broken query must not take the whole dashboard down.
fn or_empty<T>(
    r: Result<Vec<T>, crate::error::AppError>,
    what: &str,
    err: &mut Option<String>,
) -> Vec<T> {
    match r {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(chart = what, error = ?e, "dashboard aggregate failed");
            *err = Some(format!("{what}: {e}"));
            Vec::new()
        }
    }
}

/// The name of a sensor, falling back to its id.
fn sensor_label(id: u16, names: &HashMap<u16, String>) -> String {
    if id == 0 {
        // The CDRs of a call that no probe recorded.
        return "no sensor".to_string();
    }
    match names.get(&id) {
        Some(name) if !name.is_empty() => name.clone(),
        _ => format!("sensor {id}"),
    }
}

/// Build the calls-per-hour chart: one column per hour, stacked either
/// by sensor or by outcome.
///
/// Stacking by sensor is the point of the chart: a probe that goes
/// quiet leaves a hole in its band, and a probe that starts failing
/// shows up as a band that grows. The sensors that do not get their own
/// band are folded into an "other" one, so the column height stays the
/// true call volume.
fn build_calls_chart(
    points: &[stats::SensorPoint],
    mode: StackMode,
    selection: &SensorSelection,
    names: &HashMap<u16, String>,
) -> String {
    if points.is_empty() {
        return chart::column_chart("Calls per hour", &[], "calls", &[], 980, 240);
    }

    // The hours, in order.
    let mut hours: Vec<NaiveDateTime> = Vec::new();
    for p in points {
        if !hours.contains(&p.at) {
            hours.push(p.at);
        }
    }
    // (hour, sensor) -> (calls, failed)
    let mut cells: HashMap<(NaiveDateTime, u16), (i64, i64)> = HashMap::new();
    for p in points {
        let e = cells.entry((p.at, p.id_sensor)).or_insert((0, 0));
        e.0 += p.calls;
        e.1 += p.failed;
    }
    // Per hour: the total and the failed count.
    let mut hour_totals: HashMap<NaiveDateTime, (i64, i64)> = HashMap::new();
    for ((h, _), (c, f)) in &cells {
        let e = hour_totals.entry(*h).or_insert((0, 0));
        e.0 += c;
        e.1 += f;
    }
    // The sensors that get their own band — the busiest first.
    let mut totals: Vec<(u16, i64)> = Vec::new();
    for p in points {
        match totals.iter_mut().find(|(id, _)| *id == p.id_sensor) {
            Some((_, t)) => *t += p.calls,
            None => totals.push((p.id_sensor, p.calls)),
        }
    }
    totals.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let selected: Vec<u16> = match selection {
        SensorSelection::Top(n) => totals.iter().take(*n as usize).map(|(id, _)| *id).collect(),
        SensorSelection::All => totals.iter().map(|(id, _)| *id).collect(),
        SensorSelection::Explicit(ids) => ids.clone(),
    };
    let has_other = points.iter().any(|p| !selected.contains(&p.id_sensor));

    // The legend — the sensor names, or the two outcomes.
    let sensor_labels: Vec<String> = selected.iter().map(|id| sensor_label(*id, names)).collect();
    let legend: Vec<(&str, &str)> = match mode {
        StackMode::Sensor => {
            let mut legend: Vec<(&str, &str)> = sensor_labels
                .iter()
                .enumerate()
                .map(|(i, l)| (chart::series_color(i), l.as_str()))
                .collect();
            if has_other {
                legend.push((chart::MUTED, "other sensors"));
            }
            legend
        }
        StackMode::Result => vec![
            (chart::DANGER, "failed (final SIP code 4xx+)"),
            (chart::ACCENT, "answered"),
        ],
    };

    // One column per hour. When the window spans more than one day the
    // label carries the date too — "14:00" twice would be two
    // different hours.
    let multi_day = hours.first().map(|h| h.date()) != hours.last().map(|h| h.date());
    let mut columns: Vec<Column> = Vec::with_capacity(hours.len());
    for hour in &hours {
        let (total, failed) = hour_totals.get(hour).copied().unwrap_or((0, 0));
        let label = if multi_day {
            hour.format("%m-%d %H:%M").to_string()
        } else {
            hour.format("%H:%M").to_string()
        };
        let title = if failed > 0 {
            format!(
                "{} \u{2014} {} calls, {} failed",
                hour.format("%Y-%m-%d %H:%M"),
                total,
                failed
            )
        } else {
            format!("{} \u{2014} {} calls", hour.format("%Y-%m-%d %H:%M"), total)
        };
        // The column itself: one band per sensor, or the calls that
        // failed against the ones that were answered.
        let column = match mode {
            StackMode::Sensor => {
                let mut segments: Vec<chart::Segment> = Vec::new();
                for (i, id) in selected.iter().enumerate() {
                    if let Some((calls, _)) = cells.get(&(*hour, *id)) {
                        if *calls > 0 {
                            segments.push(chart::Segment {
                                color: chart::series_color(i),
                                value: *calls as f64,
                            });
                        }
                    }
                }
                // The sensors that did not get a band of their own.
                let other: i64 = cells
                    .iter()
                    .filter(|((h, id), _)| h == hour && !selected.contains(id))
                    .map(|(_, (c, _))| *c)
                    .sum();
                if other > 0 {
                    segments.push(chart::Segment {
                        color: chart::MUTED,
                        value: other as f64,
                    });
                }
                Column::multi(label, segments)
            }
            StackMode::Result => {
                let (calls, f) = cells
                    .iter()
                    .filter(|((h, _), _)| h == hour)
                    .fold((0i64, 0i64), |acc, (_, (c, f))| (acc.0 + c, acc.1 + f));
                Column::stacked(
                    label,
                    (f as f64, chart::DANGER),
                    ((calls - f).max(0) as f64, chart::ACCENT),
                )
            }
        };
        columns.push(column.with_title(title));
    }

    // The chart grows with the legend, so a many-sensor chart keeps a
    // readable plot area instead of being squashed into a sliver.
    let height = 258 + chart::legend_rows(&legend, 980) * 16;
    chart::column_chart("Calls per hour", &columns, "calls", &legend, 980, height)
}

/// The sensor names, keyed by sensor id.
///
/// The `sensors` table is small (one row per probe), and a failure to
/// read it must not take the dashboard down — the chart then shows the
/// sensor ids instead of the names.
async fn sensor_name_map(state: &AppState) -> HashMap<u16, String> {
    match crate::sensors::list_all(&state.pool, &state.sensor_schema).await {
        Ok(list) => list
            .into_iter()
            .map(|s| (s.id_sensor as u16, s.name.unwrap_or_default()))
            .collect(),
        Err(e) => {
            tracing::warn!(error = ?e, "could not read the sensor names");
            HashMap::new()
        }
    }
}

/// The rows of a top-numbers chart.
fn rankers(rows: &[stats::Rank]) -> Vec<Bar> {
    rows.iter()
        .map(|r| {
            Bar::new(r.label.clone(), r.calls as f64, chart::ACCENT)
                .with_note(stats::fmt_talk(r.talk_secs))
        })
        .collect()
}

/// The colour of a SIP response code — green for the successes, red
/// for the failures, amber for the redirects.
fn sip_code_color(code: u16) -> &'static str {
    match code {
        100..=299 => chart::SUCCESS,
        300..=399 => chart::WARN,
        400..=699 => chart::DANGER,
        _ => chart::MUTED,
    }
}

/// The colour of a MOS bucket.
fn mos_color(label: &str) -> &'static str {
    match label {
        "4.5+" => chart::SUCCESS,
        "4.0-4.4" => chart::ACCENT,
        "3.5-3.9" | "3.0-3.4" => chart::WARN,
        "<3.0" => chart::DANGER,
        _ => chart::MUTED,
    }
}

/// The colour of a loss bucket.
fn loss_color(label: &str) -> &'static str {
    match label {
        "0%" => chart::SUCCESS,
        "<1%" => chart::ACCENT,
        "1-5%" => chart::WARN,
        _ => chart::DANGER,
    }
}

/// A one-line description of what the charts cover — the window plus
/// every filter that is set.
fn scope_summary(
    filters: &crate::cdr::CdrFilters,
    normalized: &crate::cdr::NormalizedFilters,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    match (normalized.from, normalized.to) {
        (Some(from), Some(to)) => parts.push(format!(
            "{} → {}",
            from.format("%Y-%m-%d %H:%M"),
            to.format("%Y-%m-%d %H:%M")
        )),
        (Some(from), None) => parts.push(format!("from {}", from.format("%Y-%m-%d %H:%M"))),
        (None, Some(to)) => parts.push(format!("until {}", to.format("%Y-%m-%d %H:%M"))),
        (None, None) => parts.push("all time".to_string()),
    }
    let mut add = |label: &str, value: &Option<String>| {
        if let Some(v) = value {
            if !v.is_empty() {
                parts.push(format!("{label} {v}"));
            }
        }
    };
    add("caller", &filters.caller);
    add("called", &filters.called);
    add("src IP", &filters.src_ip);
    add("dst IP", &filters.dst_ip);
    add("media IP", &filters.media_ip);
    add("SIP code", &filters.sip_code);
    add("sensor", &filters.id_sensor);
    add("reason", &filters.reason);
    if let Some(m) = filters.mos_min {
        parts.push(format!("MOS ≥ {:.1}", m as f32 / 10.0));
    }
    if let Some(m) = filters.mos_max {
        parts.push(format!("MOS ≤ {:.1}", m as f32 / 10.0));
    }
    if let Some(v) = filters.loss_min {
        parts.push(format!("loss ≥ {}%", fmt_trim(v)));
    }
    if let Some(v) = filters.jitter_min {
        parts.push(format!("jitter ≥ {} ms", fmt_trim(v)));
    }
    if let Some(v) = filters.delay_min {
        parts.push(format!("delay ≥ {} ms", fmt_trim(v)));
    }
    parts.join(" · ")
}

/// A threshold without trailing zeros ("2" not "2.00").
fn fmt_trim(v: f64) -> String {
    let s = format!("{:.2}", v);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() {
        "0".to_string()
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod dashboard_render_tests {
    //! The dashboard renders server-side, so a broken template is a
    //! 500 for the operator — the tests below render it with fake
    //! data and look at the result.

    use super::*;
    use crate::chart::{self, Bar, Column};

    /// A template with synthetic charts — the same shapes the handler
    /// builds, so the test exercises the real SVG and the real
    /// template.
    fn tmpl() -> DashboardTemplate {
        let columns = vec![
            Column::stacked("14:00", (2.0, chart::DANGER), (10.0, chart::ACCENT)),
            Column::stacked("15:00", (1.0, chart::DANGER), (18.0, chart::ACCENT)),
            Column::stacked("16:00", (5.0, chart::DANGER), (9.0, chart::ACCENT)),
        ];
        let bars = vec![
            Bar::new("+15551234567", 42.0, chart::ACCENT).with_note("1h 12m"),
            Bar::new("+15559876543", 17.0, chart::ACCENT).with_note("31m 04s"),
        ];
        let code_bars = vec![
            Bar::new("200", 120.0, chart::SUCCESS),
            Bar::new("486", 9.0, chart::DANGER),
        ];
        let buckets = vec![
            Column::single("4.5+", 80.0, chart::SUCCESS),
            Column::single("4.0-4.4", 40.0, chart::ACCENT),
            Column::single("<3.0", 6.0, chart::DANGER),
        ];
        DashboardTemplate {
            base_path: String::new(),
            user: None,
            scope: "2026-09-25 00:00 → 2026-09-25 23:59 · loss ≥ 2%".to_string(),
            list_url: "/?loss_min=2".to_string(),
            stack_sensor_url: "/dashboard?stack=sensor".to_string(),
            stack_result_url: "/dashboard?stack=result".to_string(),
            sensors_top5_url: "/dashboard?stack_sensors=5".to_string(),
            sensors_top10_url: "/dashboard?stack_sensors=10".to_string(),
            sensors_all_url: "/dashboard?stack_sensors=all".to_string(),
            stack_is_sensor: true,
            sensors_label: "top 5".to_string(),
            sensors_top5_on: true,
            sensors_top10_on: false,
            sensors_all_on: false,
            calls_over_time_svg: chart::column_chart(
                "Calls per hour",
                &columns,
                "calls",
                &[(chart::DANGER, "failed (final SIP code 4xx+)"), (chart::ACCENT, "answered")],
                980,
                260,
            ),
            callers_svg: chart::bar_chart("Top callers", &bars, &[], 480, 24),
            callees_svg: chart::bar_chart("Top callees", &bars, &[], 480, 24),
            codes_svg: chart::bar_chart("Final SIP response code", &code_bars, &[], 480, 24),
            sensors_svg: chart::bar_chart("Calls per sensor", &code_bars, &[], 480, 24),
            mos_svg: chart::column_chart(
                "MOS distribution",
                &buckets,
                "calls",
                &[(chart::SUCCESS, "good (4.5+)"), (chart::ACCENT, "acceptable"),
                  (chart::WARN, "poor"), (chart::DANGER, "bad (under 3.0)")],
                480,
                240,
            ),
            loss_svg: chart::column_chart(
                "Packet loss (worse leg)",
                &buckets,
                "calls",
                &[(chart::SUCCESS, "clean"), (chart::ACCENT, "under 1%"),
                  (chart::WARN, "1-5%"), (chart::DANGER, "over 5%")],
                480,
                240,
            ),
            trigger_rules: vec![crate::triggers::TriggerRuleView {
                name: "Failed calls".to_string(),
                query: "sip_code=4,5".to_string(),
                window_minutes: 15,
                threshold: 20,
                last_count: Some(7),
                over: false,
            }],
            trigger_events: vec![crate::triggers::TriggerEventView {
                at: "2026-09-25 14:30:00".to_string(),
                rule: "Failed calls".to_string(),
                count: 24,
                threshold: 20,
                window_minutes: 15,
            }],
            triggers_enabled: true,
            triggers_path: "/opt/rusto-voip-mon/triggers.json".to_string(),
            query_error: None,
        }
    }

    /// The dashboard page must render — a template error is a 500
    /// for the operator, and the charts are the whole point of it.
    #[test]
    fn the_dashboard_template_renders() {
        let html = tmpl().render().expect("the dashboard template must render");
        assert!(html.contains("Calls per hour"), "got: {html}");
        assert!(html.contains("<svg"), "the charts must be inline SVG: {html}");
        assert!(html.contains("Top callers"), "got: {html}");
        assert!(html.contains("+15551234567"), "got: {html}");
        assert!(html.contains("Calls per sensor"), "got: {html}");
    }

    /// The trigger panel lists the rules and what fired.
    #[test]
    fn the_trigger_panel_shows_the_rules_and_the_firings() {
        let html = tmpl().render().expect("the dashboard template must render");
        assert!(html.contains("Failed calls"), "got: {html}");
        assert!(html.contains("sip_code=4,5"), "got: {html}");
        assert!(html.contains("2026-09-25 14:30:00"), "got: {html}");
        assert!(html.contains("15 min"), "got: {html}");
    }






    /// The scope line says which calls the charts cover — a chart
    /// without it is a chart nobody can trust.
    #[test]
    fn the_scope_line_says_what_the_charts_cover() {
        let html = tmpl().render().expect("the dashboard template must render");
        assert!(html.contains("loss ≥ 2%"), "got: {html}");
    }

    /// An hour of the calls-per-hour chart.
    fn hour(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").expect("a valid hour")
    }

    /// A point of the calls-per-hour chart.
    fn point(at: &str, id_sensor: u16, calls: i64, failed: i64) -> stats::SensorPoint {
        stats::SensorPoint {
            at: hour(at),
            id_sensor,
            calls,
            failed,
        }
    }

    /// The height the chart was drawn at — read back out of the SVG.
    fn svg_height(svg: &str) -> u32 {
        let marker = "viewBox=\"0 0 980 ";
        let at = svg.find(marker).expect("the chart must carry a viewBox");
        let rest = &svg[at + marker.len()..];
        let end = rest.find('"').expect("the viewBox must carry a height");
        rest[..end].parse().expect("the height must be a number")
    }

    /// The chart stacks by sensor unless the operator says otherwise.
    #[test]
    fn the_stack_mode_defaults_to_sensor() {
        assert_eq!(parse_stack_mode(None), StackMode::Sensor);
        assert_eq!(parse_stack_mode(Some("sensor")), StackMode::Sensor);
        assert_eq!(parse_stack_mode(Some("result")), StackMode::Result);
        assert_eq!(parse_stack_mode(Some("nonsense")), StackMode::Sensor);
    }

    /// The sensor selection comes from the query string: a count, "all",
    /// or an explicit list of sensor ids.
    #[test]
    fn the_sensor_selection_is_read_from_the_query() {
        assert_eq!(
            parse_sensor_selection(None),
            SensorSelection::Top(DEFAULT_STACK_SENSORS)
        );
        assert_eq!(parse_sensor_selection(Some("all")), SensorSelection::All);
        assert_eq!(parse_sensor_selection(Some("10")), SensorSelection::Top(10));
        assert_eq!(
            parse_sensor_selection(Some("1,4,7")),
            SensorSelection::Explicit(vec![1, 4, 7])
        );
        // A silly count is clamped to the most bands the chart can draw.
        assert_eq!(
            parse_sensor_selection(Some("99")),
            SensorSelection::Top(MAX_STACK_SENSORS)
        );
        // Nonsense falls back to the default.
        assert_eq!(
            parse_sensor_selection(Some("abc")),
            SensorSelection::Top(DEFAULT_STACK_SENSORS)
        );
    }

    /// The calls chart draws one band per sensor, and the sensors that
    /// did not get a band of their own are folded into "other".
    #[test]
    fn the_calls_chart_stacks_one_band_per_sensor() {
        let points = vec![
            point("2026-09-25 14:00:00", 1, 10, 2),
            point("2026-09-25 14:00:00", 2, 5, 1),
            point("2026-09-25 15:00:00", 1, 7, 0),
        ];
        let mut names = HashMap::new();
        names.insert(1u16, "probe-north".to_string());
        names.insert(2u16, "probe-south".to_string());
        let svg = build_calls_chart(
            &points,
            StackMode::Sensor,
            &SensorSelection::Top(1),
            &names,
        );
        // The legend names the sensor that got a band ...
        assert!(svg.contains("probe-north"), "got: {svg}");
        // ... and the rest are folded into "other sensors".
        assert!(svg.contains("other sensors"), "got: {svg}");
        assert!(
            !svg.contains("probe-south"),
            "only the selected sensors get a band: {svg}"
        );
        // Two hours, two columns.
        assert!(svg.contains("14:00"), "got: {svg}");
        assert!(svg.contains("15:00"), "got: {svg}");
    }

    /// The failed/answered split is still one click away.
    #[test]
    fn the_calls_chart_can_split_by_result() {
        let points = vec![point("2026-09-25 14:00:00", 1, 10, 4)];
        let svg = build_calls_chart(
            &points,
            StackMode::Result,
            &SensorSelection::Top(DEFAULT_STACK_SENSORS),
            &HashMap::new(),
        );
        assert!(svg.contains("failed"), "got: {svg}");
        assert!(svg.contains("answered"), "got: {svg}");
    }

    /// A legend with many sensors needs more than one row — the chart
    /// must grow with it, or the plot area is squashed into a sliver.
    #[test]
    fn a_tall_legend_gets_a_taller_chart() {
        let one = vec![point("2026-09-25 14:00:00", 1, 10, 0)];
        let mut names: HashMap<u16, String> = HashMap::new();
        names.insert(1u16, "probe-1".to_string());
        let small = build_calls_chart(&one, StackMode::Sensor, &SensorSelection::All, &names);

        let points: Vec<stats::SensorPoint> = (0..12)
            .map(|i| point("2026-09-25 14:00:00", i + 1, 10, 0))
            .collect();
        let many_names: HashMap<u16, String> = (0..12)
            .map(|i| (i + 1, format!("sniffer-probe-{:02}", i + 1)))
            .collect();
        let big = build_calls_chart(
            &points,
            StackMode::Sensor,
            &SensorSelection::All,
            &many_names,
        );
        assert!(
            svg_height(&big) > svg_height(&small),
            "the chart must grow with the legend: {big}"
        );
    }
}
