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
use crate::routes::cdr::{filters_from_query, QueryParams};
use crate::stats::{self, NumberSide};
use crate::state::AppState;
use crate::triggers::{TriggerEventView, TriggerRuleView};

/// How many numbers the top-caller / top-callee charts show.
const TOP_N: usize = 8;

/// How many SIP codes the code chart shows.
const TOP_CODES: usize = 10;

/// How many sensors the per-sensor chart shows.
const TOP_SENSORS: usize = 10;

/// The time buckets the codes heatmap can use, in minutes.
const CODE_BUCKETS: [u32; 3] = [10, 30, 60];

/// The bucket the codes heatmap uses when the operator has not said
/// otherwise.
const DEFAULT_CODE_BUCKET: u32 = 30;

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
    /// Every sensor that saw a call — nothing has been picked yet.
    All,
    /// Exactly these sensor ids: the operator's tick list. An empty
    /// list means every sensor is muted.
    Explicit(Vec<u16>),
}

/// Read the stacking mode from the query string.
fn parse_stack_mode(raw: Option<&str>) -> StackMode {
    match raw {
        Some("result") => StackMode::Result,
        _ => StackMode::Sensor,
    }
}

/// Read the operator's tick list from the query string.
///
/// The `sensors` parameter is absent while nothing has been picked yet
/// (every sensor is shown) and present once the operator has ticked a
/// list. It arrives as repeated keys (`sensors=1&sensors=4`) or as one
/// comma-separated value; both are accepted.
fn parse_sensor_selection(params: &QueryParams) -> SensorSelection {
    let values = match params.all("sensors") {
        Some(v) => v,
        None => return SensorSelection::All,
    };
    let mut ids: Vec<u16> = Vec::new();
    for value in values {
        for part in value.split(',') {
            if let Ok(id) = part.trim().parse::<u16>() {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    SensorSelection::Explicit(ids)
}

/// One link in the time window selector.
#[derive(Debug, Clone)]
pub struct TimeLink {
    /// What the link says ("1h", "6h", "24h", "today").
    pub label: String,
    /// Where it points.
    pub url: String,
}

/// One hidden field of the sensor form — a filter that rides along
/// with the tick list.
#[derive(Debug, Clone)]
pub struct ParamField {
    pub name: String,
    pub value: String,
}

/// One sensor in the tick list.
#[derive(Debug, Clone)]
pub struct SensorChoice {
    /// The sensor id.
    pub id: u16,
    /// The sensor name (or its id, when it has no name).
    pub label: String,
    /// How many calls it carried in the window.
    pub calls: i64,
    /// Whether the sensor gets a band of its own.
    pub checked: bool,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub struct DashboardTemplate {
    pub base_path: String,
    pub user: Option<SessionUser>,
    /// Human-readable description of what the charts cover.
    pub scope: String,
    /// The zone every timestamp on this page is in ("UTC+03:00").
    /// The page says so, because a chart without its zone is a chart
    /// nobody can read correctly.
    pub tz_label: String,
    /// The timezone dropdown — the same one the CDR list shows.
    pub tz_options_html: String,
    /// The CDR list with the same filter applied.
    pub list_url: String,
    pub calls_over_time_svg: String,
    /// The controls under the calls-per-hour chart: how the hours are
    /// stacked, and which time window the charts cover. Plain links
    /// — the page needs no JavaScript.
    pub stack_sensor_url: String,
    pub stack_result_url: String,
    /// True when the chart is stacked by sensor (the default).
    pub stack_is_sensor: bool,
    /// The time window links ("1h", "6h", "24h", "today").
    pub time_urls: Vec<TimeLink>,
    /// The sensor tick list — a GET form, so it works without
    /// JavaScript.
    pub sensor_form_action: String,
    /// The current filter, as the hidden inputs of that form.
    pub sensor_form_fields: Vec<ParamField>,
    /// One row per sensor in the window.
    pub sensor_choices: Vec<SensorChoice>,
    /// The link that drops the tick list (every sensor again).
    pub sensors_all_url: String,
    /// What the selection is now.
    pub sensors_label: String,
    /// The codes-per-sensor heatmap.
    pub codes_heatmap_html: String,
    /// The bucket the heatmap uses, and the links that change it.
    pub codes_bucket_10_url: String,
    pub codes_bucket_30_url: String,
    pub codes_bucket_60_url: String,
    pub codes_bucket_is_10: bool,
    pub codes_bucket_is_30: bool,
    pub codes_bucket_is_60: bool,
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
    // The bucket the codes heatmap cuts the window into.
    let code_bucket = match params.first("codes_bucket").as_deref() {
        Some("10") => CODE_BUCKETS[0],
        Some("30") => CODE_BUCKETS[1],
        Some("60") => CODE_BUCKETS[2],
        _ => DEFAULT_CODE_BUCKET,
    };
    let reason_schema = state.reason_schema.clone();

    // Every aggregate runs on the same WHERE clause, in parallel, each
    // capped by the query timeout. A failing aggregate degrades to an
    // empty chart — the rest of the page still works.
    let (time_r, callers_r, callees_r, codes_r, sensors_r, mos_r, loss_r, cell_r) = tokio::join!(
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
        crate::error::with_query_timeout(
            timeout,
            stats::codes_by_sensor(
                &state.pool,
                &normalized,
                ip_shape,
                op_tz,
                db_tz,
                &reason_schema,
                code_bucket,
            ),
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
    let cells = or_empty(cell_r, "codes per sensor", &mut query_error);

    // --- calls per hour, stacked by sensor (or by outcome).
    let sensor_names = crate::sensors::name_map(&state.pool, &state.sensor_schema).await;
    let sensor_totals = sensor_totals(&time);
    let stack_mode = parse_stack_mode(params.first("stack").as_deref());
    let sensor_selection = parse_sensor_selection(&params);
    // The sensors that get a band: the operator's tick list, or all of
    // them while nothing has been picked.
    let shown: Vec<u16> = match &sensor_selection {
        SensorSelection::All => sensor_totals.iter().map(|(id, _)| *id).collect(),
        SensorSelection::Explicit(ids) => {
            let mut v: Vec<u16> = ids
                .iter()
                .filter(|id| sensor_totals.iter().any(|(s, _)| s == *id))
                .copied()
                .collect();
            // Busiest first, so the colours follow the traffic.
            v.sort_by_key(|id| {
                sensor_totals
                    .iter()
                    .position(|(s, _)| s == id)
                    .unwrap_or(usize::MAX)
            });
            v
        }
    };
    let calls_over_time_svg =
        build_calls_chart(&time, stack_mode, &shown, &sensor_totals, &sensor_names);

    // --- the codes heatmap: sensors x time buckets.
    let codes_heatmap_html = build_codes_heatmap(&cells, &shown, &sensor_names);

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
        (t.rule_views(), t.event_views(&tz))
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

    // The time window links. The window is in the operator's timezone,
    // the same one the list reads its from/to as.
    let now_local = chrono::Utc::now().with_timezone(&tz).naive_local();
    let window_url = |from: NaiveDateTime, to: NaiveDateTime| {
        let f = from.format("%Y-%m-%dT%H:%M").to_string();
        let t = to.format("%Y-%m-%dT%H:%M").to_string();
        format!("{base}/dashboard{}", params.with_all(&[("from", &f), ("to", &t)]))
    };
    let today_start = now_local.date().and_hms_opt(0, 0, 0).unwrap();
    let time_urls: Vec<TimeLink> = vec![
        TimeLink {
            label: "1h".to_string(),
            url: window_url(now_local - chrono::Duration::hours(1), now_local),
        },
        TimeLink {
            label: "6h".to_string(),
            url: window_url(now_local - chrono::Duration::hours(6), now_local),
        },
        TimeLink {
            label: "24h".to_string(),
            url: window_url(now_local - chrono::Duration::hours(24), now_local),
        },
        TimeLink {
            label: "today".to_string(),
            url: window_url(today_start, now_local),
        },
    ];

    // The sensor tick list: every sensor in the window, with its call
    // count.
    let sensor_choices: Vec<(u16, i64)> = sensor_totals.clone();
    let sensors_label = match &sensor_selection {
        SensorSelection::All => format!("all {} sensors", sensor_totals.len()),
        SensorSelection::Explicit(_) => {
            if shown.is_empty() {
                format!("no sensors shown ({} muted)", sensor_totals.len())
            } else {
                format!("{} of {} sensors shown", shown.len(), sensor_totals.len())
            }
        }
    };

    let tmpl = DashboardTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        scope: scope_summary(&filters, &normalized),
        tz_label: crate::routes::cdr::tz_label(tz.local_minus_utc()),
        tz_options_html: crate::routes::cdr::render_tz_options_html(
            tz.local_minus_utc(),
            state.config.tz_offset_secs,
        ),
        list_url: format!(
            "{}/?{}",
            state.config.base_path.as_str(),
            raw.trim_start_matches('?')
        ),
        calls_over_time_svg,
        stack_sensor_url: view_url("stack", "sensor"),
        stack_result_url: view_url("stack", "result"),
        stack_is_sensor: stack_mode == StackMode::Sensor,
        time_urls,
        sensor_form_action: format!("{base}/dashboard"),
        sensor_form_fields: params
            .pairs_except("sensors")
            .into_iter()
            .map(|(name, value)| ParamField { name, value })
            .collect(),
        sensor_choices: sensor_choices
            .into_iter()
            .map(|(id, calls)| SensorChoice {
                id,
                // The name and the id — the operator has to map a
                // name back to a probe in VoIPmonitor.
                label: crate::sensors::display(id, &sensor_names),
                calls,
                checked: shown.contains(&id),
            })
            .collect(),
        sensors_all_url: format!("{base}/dashboard{}", params.except("sensors")),
        sensors_label,
        codes_heatmap_html,
        codes_bucket_10_url: view_url("codes_bucket", "10"),
        codes_bucket_30_url: view_url("codes_bucket", "30"),
        codes_bucket_60_url: view_url("codes_bucket", "60"),
        codes_bucket_is_10: code_bucket == 10,
        codes_bucket_is_30: code_bucket == 30,
        codes_bucket_is_60: code_bucket == 60,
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
/// shows up as a band that grows. Only the sensors the operator ticked
/// get a band; the muted ones are not drawn at all, so the column
/// height is the volume of the sensors that are on.
fn build_calls_chart(
    points: &[stats::SensorPoint],
    mode: StackMode,
    shown: &[u16],
    totals: &[(u16, i64)],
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
    // Per hour: the total and the failed count of every sensor, and of
    // the sensors that are drawn.
    let mut hour_totals: HashMap<NaiveDateTime, (i64, i64)> = HashMap::new();
    let mut hour_shown: HashMap<NaiveDateTime, (i64, i64)> = HashMap::new();
    for ((h, id), (c, f)) in &cells {
        let e = hour_totals.entry(*h).or_insert((0, 0));
        e.0 += c;
        e.1 += f;
        if shown.contains(id) {
            let e = hour_shown.entry(*h).or_insert((0, 0));
            e.0 += c;
            e.1 += f;
        }
    }

    // The legend — the sensor names with their call counts, or the
    // two outcomes.
    let sensor_labels: Vec<String> = shown
        .iter()
        .map(|id| {
            let calls = totals
                .iter()
                .find(|(s, _)| s == id)
                .map(|(_, c)| *c)
                .unwrap_or(0);
            // The id is in brackets everywhere else ("probe-north
            // (3)"), so the count gets a dash instead \u{2014} otherwise
            // the two numbers look alike.
            format!(
                "{} \u{2014} {}",
                sensor_label(*id, names),
                chart::fmt_count(calls)
            )
        })
        .collect();
    let legend: Vec<(&str, &str)> = match mode {
        StackMode::Sensor => sensor_labels
            .iter()
            .enumerate()
            .map(|(i, l)| (chart::series_color(i), l.as_str()))
            .collect(),
        StackMode::Result => vec![
            (chart::DANGER, "failed (final SIP code 4xx+)"),
            (chart::ACCENT, "answered"),
        ],
    };

    // One column per hour. The axis carries the hour; where the day
    // turns over the label becomes the date instead, so the axis stays
    // readable instead of repeating a full timestamp on every bar.
    let mut columns: Vec<Column> = Vec::with_capacity(hours.len());
    let mut prev_day: Option<chrono::NaiveDate> = None;
    for hour in &hours {
        let (total, failed) = match mode {
            StackMode::Sensor => hour_shown.get(hour).copied().unwrap_or((0, 0)),
            StackMode::Result => hour_totals.get(hour).copied().unwrap_or((0, 0)),
        };
        let label = hour.format("%H:%M").to_string();
        // The date, where the day turns over. The first column keeps
        // its hour — the scope line above the chart says which day
        // the window starts on.
        let note = match prev_day {
            Some(day) if day != hour.date() => hour.format("%m-%d").to_string(),
            _ => String::new(),
        };
        prev_day = Some(hour.date());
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
                for (i, id) in shown.iter().enumerate() {
                    if let Some((calls, _)) = cells.get(&(*hour, *id)) {
                        if *calls > 0 {
                            segments.push(chart::Segment {
                                color: chart::series_color(i),
                                value: *calls as f64,
                            });
                        }
                    }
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
        columns.push(column.with_title(title).with_note(note));
    }

    // The chart grows with the legend, so a many-sensor chart keeps a
    // readable plot area instead of being squashed into a sliver.
    let height = 258 + chart::legend_rows(&legend, 980) * 16;
    chart::column_chart("Calls per hour", &columns, "calls", &legend, 980, height)
}

/// The sensors in the window with their call counts, busiest first.
fn sensor_totals(points: &[stats::SensorPoint]) -> Vec<(u16, i64)> {
    let mut totals: Vec<(u16, i64)> = Vec::new();
    for p in points {
        match totals.iter_mut().find(|(id, _)| *id == p.id_sensor) {
            Some((_, t)) => *t += p.calls,
            None => totals.push((p.id_sensor, p.calls)),
        }
    }
    totals.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    totals
}

/// The colour of a heatmap cell — the class of the SIP code.
fn heat_code_color(code: u16) -> &'static str {
    match code {
        0 => chart::MUTED,
        100..=299 => chart::SUCCESS,
        300..=399 => chart::WARN,
        400..=499 => chart::DANGER,
        500..=699 => "#fb923c",
        _ => chart::MUTED,
    }
}

/// Build the codes heatmap: one row per sensor, one column per time
/// bucket.
///
/// The colour of a cell is the class of the SIP code most of that
/// bucket's calls ended on, the shade is the number of calls, and the
/// tooltip has the full breakdown.
fn build_codes_heatmap(
    cells: &[stats::CodeCell],
    shown: &[u16],
    names: &HashMap<u16, String>,
) -> String {
    let legend = vec![
        (chart::SUCCESS, "2xx answered"),
        (chart::WARN, "3xx redirect"),
        (chart::DANGER, "4xx client error"),
        ("#fb923c", "5xx/6xx server error"),
        (chart::MUTED, "no response"),
    ];
    if cells.is_empty() || shown.is_empty() {
        return chart::heatmap_table("SIP codes per sensor", &[], &[], &[], &legend);
    }

    // The buckets, in order.
    let mut buckets: Vec<NaiveDateTime> = Vec::new();
    for c in cells {
        if !buckets.contains(&c.at) {
            buckets.push(c.at);
        }
    }
    buckets.sort();

    // (sensor, bucket) -> the codes and their call counts.
    let mut by_cell: HashMap<(u16, NaiveDateTime), Vec<(u16, i64)>> = HashMap::new();
    for c in cells {
        by_cell.entry((c.id_sensor, c.at)).or_default().push((c.code, c.calls));
    }
    // The busiest cell sets the scale of the shading.
    let mut max_calls = 0i64;
    for list in by_cell.values() {
        let total: i64 = list.iter().map(|(_, c)| *c).sum();
        max_calls = max_calls.max(total);
    }

    let multi_day = buckets.first().map(|b| b.date()) != buckets.last().map(|b| b.date());
    let mut rows: Vec<String> = Vec::with_capacity(shown.len());
    let mut grid: Vec<Vec<Option<chart::HeatCell>>> = Vec::with_capacity(shown.len());
    for sensor in shown {
        rows.push(sensor_label(*sensor, names));
        let mut row: Vec<Option<chart::HeatCell>> = Vec::with_capacity(buckets.len());
        for bucket in &buckets {
            let entry = match by_cell.get(&(*sensor, *bucket)) {
                Some(l) if !l.is_empty() => l,
                _ => {
                    row.push(None);
                    continue;
                }
            };
            let total: i64 = entry.iter().map(|(_, c)| *c).sum();
            // The dominant code — the one most of the calls ended on.
            let dominant = entry
                .iter()
                .max_by_key(|(code, calls)| (*calls, *code))
                .map(|(code, _)| *code)
                .unwrap_or(0);
            let mut breakdown: Vec<(u16, i64)> = entry.clone();
            breakdown.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let text: Vec<String> = breakdown
                .iter()
                .map(|(code, calls)| {
                    if *code == 0 {
                        format!("no response: {calls}")
                    } else {
                        format!("{code}: {calls}")
                    }
                })
                .collect();
            let title = format!(
                "{} — {} — {} calls — {}",
                sensor_label(*sensor, names),
                bucket.format("%Y-%m-%d %H:%M"),
                total,
                text.join(", ")
            );
            row.push(Some(chart::HeatCell {
                color: heat_code_color(dominant),
                intensity: if max_calls > 0 {
                    total as f64 / max_calls as f64
                } else {
                    0.0
                },
                // The cell is narrow, so the count is shortened; the
                // tooltip carries the exact number.
                value: chart::fmt_compact(total),
                title,
            }));
        }
        grid.push(row);
    }

    // The time labels stay short; the day each column belongs to is
    // a header row of its own, so a week of buckets still reads.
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
    chart::heatmap_table("SIP codes per sensor", &rows, &cols, &grid, &legend)
}

/// The sensor names, keyed by sensor id.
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
            // A logged-in operator: the topbar (and with it the
            // timezone picker) is only rendered for a signed-in user.
            user: Some(crate::auth::session::SessionUser::new(
                1,
                "alice".to_string(),
                true,
                true,
                true,
            )),
            scope: "2026-09-25 00:00 \u{2192} 2026-09-25 23:59 \u{00b7} loss \u{2265} 2%".to_string(),
            tz_label: "UTC+03:00".to_string(),
            tz_options_html: "<option value=\"10800\">Moscow</option>".to_string(),
            list_url: "/?loss_min=2".to_string(),
            calls_over_time_svg: chart::column_chart(
                "Calls per hour",
                &columns,
                "calls",
                &[(chart::DANGER, "failed (final SIP code 4xx+)"), (chart::ACCENT, "answered")],
                980,
                260,
            ),
            stack_sensor_url: "/dashboard?stack=sensor".to_string(),
            stack_result_url: "/dashboard?stack=result".to_string(),
            stack_is_sensor: true,
            time_urls: vec![
                TimeLink {
                    label: "1h".to_string(),
                    url: "/dashboard?from=2026-09-25T10:00&to=2026-09-25T11:00".to_string(),
                },
                TimeLink {
                    label: "6h".to_string(),
                    url: "/dashboard?from=2026-09-25T05:00&to=2026-09-25T11:00".to_string(),
                },
            ],
            sensor_form_action: "/dashboard".to_string(),
            sensor_form_fields: vec![ParamField {
                name: "from".to_string(),
                value: "2026-09-25T00:00".to_string(),
            }],
            sensor_choices: vec![SensorChoice {
                id: 1,
                label: "probe-north".to_string(),
                calls: 1204,
                checked: true,
            }],
            sensors_all_url: "/dashboard".to_string(),
            sensors_label: "1 of 2 sensors shown".to_string(),
            codes_heatmap_html: chart::heatmap_table(
                "SIP codes per sensor",
                &[],
                &[],
                &[],
                &[],
            ),
            codes_bucket_10_url: "/dashboard?codes_bucket=10".to_string(),
            codes_bucket_30_url: "/dashboard?codes_bucket=30".to_string(),
            codes_bucket_60_url: "/dashboard?codes_bucket=60".to_string(),
            codes_bucket_is_10: false,
            codes_bucket_is_30: true,
            codes_bucket_is_60: false,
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

    /// The dashboard says which timezone its timestamps are in — and
    /// offers the same picker the CDR list has. A chart in an unknown
    /// zone cannot be read correctly.
    #[test]
    fn the_dashboard_shows_the_timezone() {
        let html = tmpl().render().expect("template renders");
        assert!(html.contains("times in"), "got: {html}");
        assert!(html.contains("UTC+03:00"), "got: {html}");
        assert!(html.contains("id=\"tz-select\""), "got: {html}");
        assert!(html.contains("name=\"tz_offset_secs\""), "got: {html}");
        // The trigger firings are in the same zone as everything else.
        assert!(html.contains("when (UTC+03:00)"), "got: {html}");
    }

    /// A window that spans midnight marks the day turn-over on the
    /// axis, so the labels stay short instead of repeating a full
    /// timestamp on every bar.
    #[test]
    fn the_calls_chart_marks_the_day_turnover() {
        let points = vec![
            point("2026-12-14 23:00:00", 1, 10, 0),
            point("2026-12-15 00:00:00", 1, 12, 0),
        ];
        let names = HashMap::new();
        let svg = build_calls_chart(&points, StackMode::Sensor, &[1], &[(1, 22)], &names);
        assert!(svg.contains("ch-day"), "got: {svg}");
        assert!(svg.contains(">12-15<"), "got: {svg}");
        // The hour labels stay short.
        assert!(svg.contains(">23:00<"), "got: {svg}");
        // The axis carries the hour, not the full timestamp (the
        // tooltip still does).
        assert!(!svg.contains(">12-14 23:00<"), "got: {svg}");
    }

    /// A cell of the codes heatmap.
    fn code_cell(at: &str, id_sensor: u16, code: u16, calls: i64) -> stats::CodeCell {
        stats::CodeCell {
            at: hour(at),
            id_sensor,
            code,
            calls,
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
        assert!(html.contains("loss \u{2265} 2%"), "got: {html}");
    }

    /// The sensor tick list is a form, and the form carries the other
    /// filters with it — applying it must not lose the time range.
    #[test]
    fn the_sensor_form_carries_the_other_filters() {
        let html = tmpl().render().expect("the dashboard template must render");
        assert!(html.contains("<form method=\"get\""), "got: {html}");
        assert!(
            html.contains("name=\"from\" value=\"2026-09-25T00:00\""),
            "the filter must ride along as a hidden input: {html}"
        );
        assert!(
            html.contains("name=\"sensors\" value=\"1\""),
            "the sensor must be a checkbox: {html}"
        );
        assert!(html.contains("probe-north"), "got: {html}");
    }

    /// The chart stacks by sensor unless the operator says otherwise.
    #[test]
    fn the_stack_mode_defaults_to_sensor() {
        assert_eq!(parse_stack_mode(None), StackMode::Sensor);
        assert_eq!(parse_stack_mode(Some("sensor")), StackMode::Sensor);
        assert_eq!(parse_stack_mode(Some("result")), StackMode::Result);
        assert_eq!(parse_stack_mode(Some("nonsense")), StackMode::Sensor);
    }

    /// The tick list comes from the query string: absent means every
    /// sensor, present means exactly those.
    #[test]
    fn the_sensor_selection_is_read_from_the_tick_list() {
        let params = crate::routes::cdr::parse_query_params("sensors=1&sensors=4,7");
        assert_eq!(
            parse_sensor_selection(&params),
            SensorSelection::Explicit(vec![1, 4, 7])
        );
        // Nothing picked yet — every sensor is shown.
        let params = crate::routes::cdr::parse_query_params("loss_min=2");
        assert_eq!(parse_sensor_selection(&params), SensorSelection::All);
        // An empty list mutes every sensor.
        let params = crate::routes::cdr::parse_query_params("sensors=");
        assert_eq!(
            parse_sensor_selection(&params),
            SensorSelection::Explicit(Vec::new())
        );
    }

    /// The calls chart draws one band per ticked sensor, with the call
    /// count in the legend, and a muted sensor is not drawn at all.
    #[test]
    fn the_calls_chart_stacks_one_band_per_ticked_sensor() {
        let points = vec![
            point("2026-09-25 14:00:00", 1, 10, 2),
            point("2026-09-25 14:00:00", 2, 5, 1),
            point("2026-09-25 15:00:00", 1, 7, 0),
        ];
        let totals = vec![(1u16, 17i64), (2u16, 5i64)];
        let mut names = HashMap::new();
        names.insert(1u16, "probe-north".to_string());
        names.insert(2u16, "probe-south".to_string());
        // Only the first sensor is ticked.
        let svg = build_calls_chart(&points, StackMode::Sensor, &[1], &totals, &names);
        assert!(
            svg.contains("probe-north \u{2014} 17"),
            "the legend carries the count: {svg}"
        );
        assert!(
            !svg.contains("probe-south"),
            "a muted sensor is not drawn: {svg}"
        );
        // Both sensors, ticked: both are drawn.
        let svg = build_calls_chart(&points, StackMode::Sensor, &[1, 2], &totals, &names);
        assert!(svg.contains("probe-north \u{2014} 17"), "got: {svg}");
        assert!(svg.contains("probe-south \u{2014} 5"), "got: {svg}");
    }

    /// The failed/answered split is still one click away.
    #[test]
    fn the_calls_chart_can_split_by_result() {
        let points = vec![point("2026-09-25 14:00:00", 1, 10, 4)];
        let totals = vec![(1u16, 10i64)];
        let svg = build_calls_chart(
            &points,
            StackMode::Result,
            &[1],
            &totals,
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
        let small = build_calls_chart(&one, StackMode::Sensor, &[1], &[(1, 10)], &names);

        let points: Vec<stats::SensorPoint> = (0..12)
            .map(|i| point("2026-09-25 14:00:00", i + 1, 10, 0))
            .collect();
        let many_names: HashMap<u16, String> = (0..12)
            .map(|i| (i + 1, format!("sniffer-probe-{:02}", i + 1)))
            .collect();
        let big = build_calls_chart(
            &points,
            StackMode::Sensor,
            &(1..=12u16).collect::<Vec<u16>>(),
            &(1..=12u16).map(|i| (i, 10i64)).collect::<Vec<(u16, i64)>>(),
            &many_names,
        );
        assert!(
            svg_height(&big) > svg_height(&small),
            "the chart must grow with the legend: {big}"
        );
    }

    /// The codes heatmap has a cell per sensor and bucket, coloured by
    /// the dominant code, with the breakdown in the tooltip.
    #[test]
    fn the_codes_heatmap_has_a_cell_per_sensor_and_bucket() {
        let cells = vec![
            code_cell("2026-09-25 14:00:00", 1, 200, 10),
            code_cell("2026-09-25 14:00:00", 1, 486, 3),
            code_cell("2026-09-25 14:30:00", 1, 200, 8),
            code_cell("2026-09-25 14:00:00", 2, 200, 4),
        ];
        let mut names = HashMap::new();
        names.insert(1u16, "probe-north".to_string());
        names.insert(2u16, "probe-south".to_string());
        let html = build_codes_heatmap(&cells, &[1, 2], &names);
        // The two buckets are the two columns.
        assert!(html.contains("14:00"), "got: {html}");
        assert!(html.contains("14:30"), "got: {html}");
        // The tooltip carries the breakdown of the cell.
        assert!(html.contains("200: 10"), "got: {html}");
        assert!(html.contains("486: 3"), "got: {html}");
        // The busiest cell is the strongest one.
        assert!(html.contains("opacity:1.00"), "got: {html}");
        // The grid is a table, so the header and the sensor names stay
        // put while the buckets scroll under them.
        assert!(html.contains("<table class=\"hm-table\">"), "got: {html}");
        assert!(html.contains("probe-north"), "got: {html}");
        // A muted sensor has no row.
        let html = build_codes_heatmap(&cells, &[1], &names);
        assert!(!html.contains("probe-south"), "got: {html}");
    }
}
