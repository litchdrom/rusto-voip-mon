//! The dashboard — charts over the same filtered CDR set as the list.
//!
//! The page takes the **same query parameters as the CDR list** and
//! builds the **same WHERE clause** ([`crate::cdr::NormalizedFilters::to_where`]),
//! so a chart can never show a different set of calls than the list
//! next to it. The charts themselves are inline SVG rendered on the
//! server — no JavaScript, no second request.

use askama::Template;
use axum::extract::{RawQuery, State};
use axum::response::IntoResponse;
use axum::response::Response;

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
            stats::calls_over_time(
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

    // --- calls over time: total calls, with the failed ones split out.
    let mut columns: Vec<Column> = Vec::with_capacity(time.len());
    for point in &time {
        let failed = point.failed.max(0) as f64;
        let total = point.total.max(0) as f64;
        let ok = (total - failed).max(0.0);
        columns.push(
            Column::stacked(
                point.label.clone(),
                (failed, chart::DANGER),
                (ok, chart::ACCENT),
            )
            .with_title(format!(
                "{} \u{2014} {} calls, {} failed",
                point.title, point.total, point.failed
            )),
        );
    }
    let calls_over_time_svg = chart::column_chart(
        "Calls per hour",
        &columns,
        "calls",
        &[
            (chart::DANGER, "failed (final SIP code 4xx+)"),
            (chart::ACCENT, "answered"),
        ],
        980,
        260,
    );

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
    let sensor_names = sensor_name_map(&state).await;
    let sensor_bars: Vec<Bar> = sensors
        .iter()
        .map(|s| {
            let name = sensor_names
                .get(&(s.id_sensor as u32))
                .cloned()
                .unwrap_or_default();
            let label = if name.is_empty() {
                format!("sensor {}", s.id_sensor)
            } else {
                name
            };
            Bar::new(label, s.calls as f64, chart::ACCENT)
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

/// The sensor names, keyed by sensor id.
///
/// The `sensors` table is small (one row per probe), and a failure to
/// read it must not take the dashboard down — the chart then shows the
/// sensor ids instead of the names.
async fn sensor_name_map(state: &AppState) -> std::collections::HashMap<u32, String> {
    match crate::sensors::list_all(&state.pool, &state.sensor_schema).await {
        Ok(list) => list
            .into_iter()
            .map(|s| (s.id_sensor, s.name.unwrap_or_default()))
            .collect(),
        Err(e) => {
            tracing::warn!(error = ?e, "could not read the sensor names");
            std::collections::HashMap::new()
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

}
