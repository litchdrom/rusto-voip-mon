use askama::Template;
use axum::{
    body::Body,
    extract::{RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum::body::Bytes;
use chrono::{NaiveDateTime, TimeZone};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;

use crate::{
    auth::session::SessionUser,
    cdr::{self, CdrFilters, CdrRow, CdrSummary},
    error::{AppError, AppResult},
    state::AppState,
};

/// Format an offset in seconds as a TZ label. Whole-hour offsets
/// keep the short form (`UTC+5`, `UTC-3`); non-whole-hour offsets
/// print `:MM` (`UTC+5:30` for IST, `UTC+5:45` for Nepal,
/// `UTC+12:45` for Chatham). The label never includes a sign on
/// `0` — that's just "UTC".
pub(crate) fn tz_label(secs: i32) -> String {
    if secs == 0 {
        return "UTC".to_string();
    }
    let sign = if secs > 0 { "+" } else { "-" };
    let abs = secs.unsigned_abs();
    let hours = abs / 3600;
    let minutes = (abs % 3600) / 60;
    if minutes == 0 {
        format!("UTC{sign}{hours}")
    } else {
        format!("UTC{sign}{hours}:{minutes:02}")
    }
}

/// Render the full `<option>...</option>` set for the
/// topbar TZ dropdown as a single HTML string.
///
/// We do this in Rust (instead of a `{% for opt in
/// tz_options %}` loop in `cdr_list.html`) because askama
/// 0.12's `for` loop on a `Vec` yielded zero iterations in
/// this template — the `<select>` rendered empty, the form
/// submitted an empty value, the server cleared the cookie,
/// and the page reverted to TZ=0. Generating the HTML
/// server-side bypasses the askama issue entirely.
///
/// The offsets are in **seconds from UTC** and cover the
/// full set of populated timezones the operator might pick
/// (whole hours plus the half- and quarter-hour zones).
/// Sorted ascending so the dropdown reads naturally.
pub(crate) fn render_tz_options_html(selected_secs: i32, default_secs: i32) -> String {
    // Offsets in seconds from UTC, sorted ascending. Whole-hour
    // entries keep the old short-form for compactness in the
    // dropdown; non-whole-hour entries are added so operators in
    // India, Iran, Nepal, Newfoundland, Myanmar, Japan, Lord
    // Howe, Chatham, Marquesas get the exact offset.
    let offsets: &[(i32, &str)] = &[
        (-12 * 3600, "Baker / Howland Island"),
        (-11 * 3600, "American Samoa"),
        (-10 * 3600, "Hawaii"),
        (-9 * 3600, "Alaska"),
        (-34200, "Marquesas Islands (UTC-9:30)"),
        (-8 * 3600, "Los Angeles / PST"),
        (-7 * 3600, "Denver / MST"),
        (-6 * 3600, "Chicago / CST"),
        (-5 * 3600, "New York / EST"),
        (-4 * 3600, "Atlantic"),
        (-12600, "Newfoundland (UTC-3:30)"),
        (-3 * 3600, "Buenos Aires / São Paulo"),
        (-2 * 3600, "Mid-Atlantic"),
        (-1 * 3600, "Cape Verde"),
        (0, "UTC"),
        (1 * 3600, "Berlin / Paris / CET"),
        (2 * 3600, "Helsinki / Athens / EET"),
        (3 * 3600, "Moscow / Istanbul"),
        (16200, "Iran / Afghanistan (UTC+4:30)"),
        (4 * 3600, "Dubai / Samara"),
        (5 * 3600, "Karachi / Yekaterinburg"),
        (19800, "India / Sri Lanka (UTC+5:30)"),
        (20700, "Nepal (UTC+5:45)"),
        (6 * 3600, "Dhaka / Omsk"),
        (23400, "Myanmar / Cocos (UTC+6:30)"),
        (7 * 3600, "Bangkok / Jakarta / Krasnoyarsk"),
        (8 * 3600, "Beijing / Singapore / Perth"),
        (9 * 3600, "Tokyo / Seoul / Yakutsk"),
        (34200, "Japan / Aus Central (UTC+9:30)"),
        (10 * 3600, "Sydney / Guam / Vladivostok"),
        (37800, "Lord Howe / Aus (UTC+10:30)"),
        (11 * 3600, "Magadan / Solomon"),
        (12 * 3600, "Auckland / Fiji / Kamchatka"),
        (45900, "Chatham Islands (UTC+12:45)"),
        (13 * 3600, "Samoa / Tonga"),
        (14 * 3600, "Kiribati"),
    ];
    let mut out = String::with_capacity(4096);
    for (secs, hint) in offsets {
        let label = tz_label(*secs);
        let selected = if *secs == selected_secs { " selected" } else { "" };
        let suffix = if *secs == default_secs { " (server default)" } else { "" };
        let full_label = if hint.is_empty() {
            format!("{label}{suffix}")
        } else {
            format!("{label} — {hint}{suffix}")
        };
        out.push_str(&format!(
            "<option value=\"{secs}\"{selected}>{full_label}</option>",
        ));
    }
    out
}

#[derive(Template)]
#[template(path = "cdr_list.html")]
pub struct CdrListTemplate {
    /// URL path prefix the app is served under ("" at the root,
    /// "/app" behind a path-prefixed reverse proxy). Every URL the
    /// template emits is prefixed with it.
    pub base_path: String,
    pub user: Option<SessionUser>,
    pub cdrs: Vec<CdrSummary>,
    pub page: u32,
    /// Stored for template symmetry; not currently rendered. Could
    /// power a "X rows of Y" header in the future.
    #[allow(dead_code)]
    pub page_size: u32,
    pub has_more: bool,
    pub has_prev: bool,
    pub filters: FiltersView,
    pub distinct: DistinctView,
    /// The sensor label of every row, in the same order as `cdrs` —
    /// the name with the id, so a bare number is never the only thing
    /// on screen.
    pub sensor_labels: Vec<String>,
    /// The "Sensor ID(s)" filter chips, labelled with the sensor name.
    pub sensor_chips: Vec<SensorChip>,
    pub export_url: String,
    /// The dashboard with the same filter applied — so the charts
    /// cover exactly the calls the list shows.
    pub dashboard_url: String,
    /// Same filter as `export_url`, aimed at GET /pcap/batch — used by
    /// the <noscript> fallback link for "Download zip of all matching".
    /// When no filter is set, this is just `/pcap/batch` (which the
    /// server will 400 on, but the link is harmless and honest).
    pub pcap_zip_all_url: String,
    pub next_url: String,
    pub prev_url: String,
    pub day_label: String,
    /// Active TZ offset in **seconds from UTC** (the one driving the
    /// page), for the dropdown's `selected` attribute. Seconds (not
    /// whole hours) so non-whole-hour zones work.
    pub tz_offset_secs: i32,
    /// Server default TZ offset in seconds, so the dropdown can
    /// label "server default" distinctly from "user override".
    pub tz_default_secs: i32,
    /// Pre-rendered HTML for the topbar TZ dropdown's
    /// `<option>` set. See `render_tz_options_html` for why
    /// this is a `String` rather than a `Vec<TzOption>` that
    /// the template would loop over.
    pub tz_options_html: String,
    /// Full operator selection (every CDR ID ticked across all visited
    /// pages). Serialised into a `<script type="application/json">` tag
    /// in the template so the JS state mirrors the session without a
    /// round-trip on every page load.
    pub selected_cdr_ids: Vec<u64>,
    /// Parallel to `cdrs` (same length, same order). `selected_flags[i]`
    /// is true iff `cdrs[i].id` is in the operator's session-persisted
    /// batch selection. Asked for as a Vec<bool> rather than a HashSet
    /// because askama 0.12's expression parser can't call `contains`
    /// on user types in an `{% if %}`; indexing into a Vec works fine.
    pub selected_flags: Vec<bool>,
    /// Total size of the operator's selection (across all visited
    /// pages). Drives the "(N selected)" badge on the batch button.
    pub selected_count: usize,
}

/// Stringified versions of the distinct values, ready for the template.
#[derive(Debug, Default, Clone)]
pub struct DistinctView {
    pub sip_codes: Vec<DistinctItem>,
    pub sensor_ids: Vec<DistinctItem>,
    pub src_ips: Vec<DistinctItem>,
    pub dst_ips: Vec<DistinctItem>,
    /// Distinct RTP media endpoints (the chips in the "Media IP(s)"
    /// filter section) — the A leg's and the B leg's addresses in one
    /// list.
    pub media_ips: Vec<DistinctItem>,
    /// Distinct termination-reason texts (chips in the "Reason(s)"
    /// filter section).
    pub reasons: Vec<DistinctItem>,
    /// Total selected across all fields, for the header badge.
    pub total_selected: usize,
}

/// The "Sensor ID(s)" filter chips — the id, which is what the
/// filter matches on, and the sensor's name, so the operator can tell
/// the probes apart.
fn sensor_chips(distinct: &DistinctView, names: &HashMap<u16, String>) -> Vec<SensorChip> {
    distinct
        .sensor_ids
        .iter()
        .map(|item| SensorChip {
            id: item.value.clone(),
            label: match item.value.parse::<u16>() {
                Ok(id) => crate::sensors::display(id, names),
                Err(_) => item.value.clone(),
            },
            is_checked: item.is_checked,
        })
        .collect()
}

/// One chip in the "Sensor ID(s)" filter.
///
/// The checkbox's value is the id — that is what the filter
/// matches on — but the label carries the sensor's name as well.
#[derive(Debug, Clone)]
pub struct SensorChip {
    /// The id, as the checkbox's value.
    pub id: String,
    /// The sensor name with the id.
    pub label: String,
    pub is_checked: bool,
}

/// One distinct value with an `is_checked` flag for the checkbox widget.
/// Concrete (non-generic) so Askama's derive can compile the template.
#[derive(Debug, Clone)]
pub struct DistinctItem {
    pub value: String,
    pub is_checked: bool,
}

impl DistinctView {
    fn from(
        d: cdr::DistinctValues,
        selected_src_ips: &[String],
        selected_dst_ips: &[String],
        selected_media_ips: &[String],
        selected_sip_codes: &[u16],
        selected_sensor_ids: &[u16],
        selected_reasons: &[String],
    ) -> Self {
        // The selected-set comparison is by textual IP representation
        // (`"1.2.3.4"` or `"2001:db8::1"`) so the same string the
        // filter form submits matches the rendered distinct chip
        // regardless of which storage shape (legacy INT UNSIGNED vs
        // post-ipv6 VARBINARY) the DB has.
        let src_ips: Vec<DistinctItem> = d
            .src_ips
            .iter()
            .map(|v| DistinctItem {
                value: v.to_dotted_decimal(),
                is_checked: selected_src_ips.contains(&v.to_dotted_decimal()),
            })
            .collect();
        let dst_ips: Vec<DistinctItem> = d
            .dst_ips
            .iter()
            .map(|v| DistinctItem {
                value: v.to_dotted_decimal(),
                is_checked: selected_dst_ips.contains(&v.to_dotted_decimal()),
            })
            .collect();
        let media_ips: Vec<DistinctItem> = d
            .media_ips
            .iter()
            .map(|v| DistinctItem {
                value: v.to_dotted_decimal(),
                is_checked: selected_media_ips.contains(&v.to_dotted_decimal()),
            })
            .collect();
        let sip_codes: Vec<DistinctItem> = d
            .sip_codes
            .iter()
            .map(|v| DistinctItem {
                value: v.to_string(),
                is_checked: selected_sip_codes.contains(v),
            })
            .collect();
        let sensor_ids: Vec<DistinctItem> = d
            .sensor_ids
            .iter()
            .map(|v| DistinctItem {
                value: v.to_string(),
                is_checked: selected_sensor_ids.contains(v),
            })
            .collect();
        // The reason filter is a case-insensitive *substring* match,
        // so a chip counts as checked when the operator's typed
        // pattern is contained in the chip's text ("normal" lights up
        // "Normal clearing").
        let reasons: Vec<DistinctItem> = d
            .reasons
            .iter()
            .map(|v| DistinctItem {
                value: v.clone(),
                is_checked: selected_reasons.iter().any(|s| {
                    !s.is_empty() && v.to_lowercase().contains(&s.to_lowercase())
                }),
            })
            .collect();
        let total_selected = src_ips.iter().filter(|i| i.is_checked).count()
            + dst_ips.iter().filter(|i| i.is_checked).count()
            + media_ips.iter().filter(|i| i.is_checked).count()
            + sip_codes.iter().filter(|i| i.is_checked).count()
            + sensor_ids.iter().filter(|i| i.is_checked).count()
            + reasons.iter().filter(|i| i.is_checked).count();
        Self {
            sip_codes,
            sensor_ids,
            src_ips,
            dst_ips,
            media_ips,
            reasons,
            total_selected,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct FiltersView {
    pub from_str: String,
    pub to_str: String,
    pub caller: String,
    pub called: String,
    /// Comma-separated input shown in the form.
    pub src_ip: String,
    /// Comma-separated input shown in the form.
    pub dst_ip: String,
    /// Comma-separated RTP media IPs shown in the form.
    pub media_ip: String,
    /// Comma-separated input shown in the form.
    pub sip_code_str: String,
    pub mos_min_str: String,
    pub mos_max_str: String,
    /// Loss threshold in percent, shown in the form.
    pub loss_min_str: String,
    /// Jitter threshold in milliseconds, shown in the form.
    pub jitter_min_str: String,
    /// One-way delay threshold in milliseconds, shown in the form.
    pub delay_min_str: String,
    pub duration_min_str: String,
    pub duration_max_str: String,
    /// UDP source port typed in the form. Empty string when
    /// unfiltered (so the <input value="..."> drops the placeholder
    /// and the field looks empty on reload — matches every other
    /// numeric field above).
    pub src_port_str: String,
    /// UDP destination port typed in the form. Same conventions
    /// as `src_port_str`.
    pub dst_port_str: String,
    /// Comma-separated input shown in the form.
    pub id_sensor_str: String,
    /// Comma-separated termination-reason patterns shown in the form
    /// (e.g. "busy,no answer").
    pub reason_str: String,
    /// Comma-separated numeric Q.850 cause codes shown in the form
    /// (e.g. "16,17").
    pub reason_cause_str: String,
    /// Resolved display strings for the multi-select summary headers.
    pub src_ip_display: String,
    pub dst_ip_display: String,
    /// Resolved display string for the media-IP filter.
    pub media_ip_display: String,
    pub sip_code_display: String,
    pub id_sensor_display: String,
    /// Resolved display string for the termination-reason filter.
    pub reason_display: String,
    /// False when the live VoIPmonitor schema has no termination-reason
    /// columns at all (VoIPmonitor only writes them when
    /// `cdr_reason_string_enable = yes`). The UI then disables the
    /// reason inputs and explains why.
    pub reason_supported: bool,
    pub yesterday_from: String,
    pub yesterday_to: String,
}

impl FiltersView {
    fn from(f: &CdrFilters, tz: chrono::FixedOffset, reason_supported: bool) -> Self {
        use chrono::Utc;
        let now = Utc::now().with_timezone(&tz);
        let yesterday = now.date_naive().pred_opt().unwrap();
        let src_ip = f.src_ip.clone().unwrap_or_default();
        let dst_ip = f.dst_ip.clone().unwrap_or_default();
        let media_ip = f.media_ip.clone().unwrap_or_default();
        let sip_code = f.sip_code.clone().unwrap_or_default();
        let id_sensor = f.id_sensor.clone().unwrap_or_default();
        let reason = f.reason.clone().unwrap_or_default();
        let reason_cause = f.reason_cause.clone().unwrap_or_default();
        let reason_display = match (reason.is_empty(), reason_cause.is_empty()) {
            (true, true) => "any".to_string(),
            (false, false) => format!("{reason} · {reason_cause}"),
            (false, true) => reason.clone(),
            (true, false) => reason_cause.clone(),
        };
        Self {
            from_str: f.from.map(dt_input).unwrap_or_default(),
            to_str: f.to.map(dt_input).unwrap_or_default(),
            caller: f.caller.clone().unwrap_or_default(),
            called: f.called.clone().unwrap_or_default(),
            src_ip_display: if src_ip.is_empty() { "any".into() } else { src_ip.clone() },
            dst_ip_display: if dst_ip.is_empty() { "any".into() } else { dst_ip.clone() },
            media_ip_display: if media_ip.is_empty() { "any".into() } else { media_ip.clone() },
            sip_code_display: if sip_code.is_empty() { "any".into() } else { sip_code.clone() },
            id_sensor_display: if id_sensor.is_empty() { "any".into() } else { id_sensor.clone() },
            src_ip,
            dst_ip,
            media_ip,
            sip_code_str: sip_code,
            // MOS is stored in the column's scale (MOS × 10), so
            // dividing by 10 here is what puts "4.2" back into the
            // form. (It used to divide a whole-number MOS by 10 —
            // a 4.0 threshold came back as "0.4".)
            mos_min_str: f
                .mos_min
                .map(|m| format!("{:.1}", m as f32 / 10.0))
                .unwrap_or_default(),
            mos_max_str: f
                .mos_max
                .map(|m| format!("{:.1}", m as f32 / 10.0))
                .unwrap_or_default(),
            loss_min_str: f.loss_min.map(fmt_threshold).unwrap_or_default(),
            jitter_min_str: f.jitter_min.map(fmt_threshold).unwrap_or_default(),
            delay_min_str: f.delay_min.map(fmt_threshold).unwrap_or_default(),
            duration_min_str: f
                .min_duration
                .map(|v| v.to_string())
                .unwrap_or_default(),
            duration_max_str: f
                .max_duration
                .map(|v| v.to_string())
                .unwrap_or_default(),
            src_port_str: f
                .src_port
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(","),
            dst_port_str: f
                .dst_port
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(","),
            id_sensor_str: id_sensor,
            reason_str: reason,
            reason_cause_str: reason_cause,
            reason_display,
            reason_supported,
            yesterday_from: format!("{}T00:00", yesterday),
            yesterday_to: format!("{}T23:59", yesterday),
        }
    }

    fn export_query(&self) -> String {
        let mut parts: Vec<(String, String)> = Vec::new();
        if !self.from_str.is_empty() {
            parts.push(("from".into(), self.from_str.clone()));
        }
        if !self.to_str.is_empty() {
            parts.push(("to".into(), self.to_str.clone()));
        }
        if !self.caller.is_empty() {
            parts.push(("caller".into(), self.caller.clone()));
        }
        if !self.called.is_empty() {
            parts.push(("called".into(), self.called.clone()));
        }
        if !self.src_ip.is_empty() {
            parts.push(("src_ip".into(), self.src_ip.clone()));
        }
        if !self.dst_ip.is_empty() {
            parts.push(("dst_ip".into(), self.dst_ip.clone()));
        }
        if !self.media_ip.is_empty() {
            parts.push(("media_ip".into(), self.media_ip.clone()));
        }
        if !self.sip_code_str.is_empty() {
            parts.push(("sip_code".into(), self.sip_code_str.clone()));
        }
        if !self.mos_min_str.is_empty() {
            parts.push(("mos_min".into(), self.mos_min_str.clone()));
        }
        if !self.mos_max_str.is_empty() {
            parts.push(("mos_max".into(), self.mos_max_str.clone()));
        }
        if !self.loss_min_str.is_empty() {
            parts.push(("loss_min".into(), self.loss_min_str.clone()));
        }
        if !self.jitter_min_str.is_empty() {
            parts.push(("jitter_min".into(), self.jitter_min_str.clone()));
        }
        if !self.delay_min_str.is_empty() {
            parts.push(("delay_min".into(), self.delay_min_str.clone()));
        }
        if !self.duration_min_str.is_empty() {
            parts.push(("duration_min".into(), self.duration_min_str.clone()));
        }
        if !self.duration_max_str.is_empty() {
            parts.push(("duration_max".into(), self.duration_max_str.clone()));
        }
        if !self.src_port_str.is_empty() {
            parts.push(("src_port".into(), self.src_port_str.clone()));
        }
        if !self.dst_port_str.is_empty() {
            parts.push(("dst_port".into(), self.dst_port_str.clone()));
        }
        if !self.id_sensor_str.is_empty() {
            parts.push(("id_sensor".into(), self.id_sensor_str.clone()));
        }
        if !self.reason_str.is_empty() {
            parts.push(("reason".into(), self.reason_str.clone()));
        }
        if !self.reason_cause_str.is_empty() {
            parts.push(("reason_cause".into(), self.reason_cause_str.clone()));
        }
        let qs = parts
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        if qs.is_empty() {
            String::new()
        } else {
            format!("?{qs}")
        }
    }
}

fn url_encode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

// (No ListQuery struct — multi-value fields don't work with serde_urlencoded,
// so we parse the raw query string ourselves via RawQuery.)

pub async fn cdr_list(
    State(state): State<AppState>,
    user: SessionUser,
    raw_query: RawQuery,
) -> AppResult<Response> {
    // We can't use `Query<ListQuery>` alone because serde_urlencoded
    // doesn't aggregate repeated query keys into Vec<String>. Parse
    // manually with `RawQuery` instead — via `filters_from_query`, the
    // one place where a query string becomes a filter (the dashboard
    // and the trigger rules go through it too).
    let (filters, params) = filters_from_query(raw_query.0.as_deref().unwrap_or(""));
    // Per-request TZ override wins, then session-stored, then env default.
    // Stored as seconds so IST (+5:30 = 19800s) and other half/quarter-hour
    // zones work; `0` is the "reset" sentinel.
    let query_tz: Option<i32> = params
        .first("tz_offset_secs")
        .or_else(|| params.first("tz_offset_hours")) // legacy alias
        .as_deref()
        .and_then(|s| s.parse().ok());
    let (tz, _) = state.resolve_tz(&user, query_tz);
    let normalized = filters.normalized(tz);
    let timeout = state.config.query_timeout_secs;

    // Fetch the rows + distinct values for the dropdowns in parallel,
    // each capped at `timeout` so a slow scan doesn't lock up the page.
    let (page_result, distinct_result) = tokio::join!(
        crate::error::with_query_timeout(
            timeout,
            cdr::list(
                &state.pool,
                &normalized,
                *state.ip_shape,
                tz,
                state.config.db_tz_offset_secs,
                &state.reason_schema,
            ),
        ),
        crate::error::with_query_timeout(
            timeout,
            cdr::distinct_values(
                &state.pool,
                7,
                100,
                tz,
                state.config.db_tz_offset_secs,
                &state.reason_schema,
            ),
        ),
    );
    let page = page_result?;
    let distinct = DistinctView::from(
        distinct_result?,
        &normalized.src_ips,
        &normalized.dst_ips,
        &normalized.media_ips,
        &normalized.sip_codes,
        &normalized.sensor_ids,
        &normalized.reason_patterns,
    );

    // The sensor names, so a bare number is never the only thing on
    // screen: the list column and the filter chips both carry the
    // name next to the id.
    let sensor_names = crate::sensors::name_map(&state.pool, &state.sensor_schema).await;
    let sensor_labels: Vec<String> = page
        .rows
        .iter()
        .map(|c| crate::sensors::display(c.id_sensor.unwrap_or(0), &sensor_names))
        .collect();
    let sensor_chips = sensor_chips(&distinct, &sensor_names);

    // These four URLs are built server-side and handed to the template
    // as ready-made hrefs, so they need the base path here — the
    // template's `{{ base_path }}` interpolation only covers the URLs
    // it writes out literally.
    let base = &state.config.base_path;
    let view = FiltersView::from(&filters, tz, state.reason_schema.supports_any());
    let export_url = format!("{}/cdr/export.csv{}", base.as_str(), view.export_query());
    // The same filter, aimed at the dashboard — the charts then cover
    // exactly the calls this list shows.
    let dashboard_url = format!("{}/dashboard{}", base.as_str(), view.export_query());
    // Same filter, different endpoint — the <noscript> fallback "Download
    // zip of all matching" link. Built server-side so the template can
    // emit a plain <a href="/pcap/batch?filter=..."> without trying to
    // strip the leading `?` or url-encode in askama.
    let pcap_zip_all_url = {
        let qs = view.export_query();
        let inner = qs.trim_start_matches('?');
        if inner.is_empty() {
            base.join("/pcap/batch")
        } else {
            format!(
                "{}/pcap/batch?filter={}",
                base.as_str(),
                url_encode(inner)
            )
        }
    };

    let has_prev = normalized.page > 1;
    let has_more = page.has_more;
    let day_label = label_for_window(normalized.from, normalized.to, tz);

    let mut page_q = view.export_query();
    if !page_q.is_empty() {
        page_q.push('&');
    }

    let next_url = if has_more {
        format!(
            "{}/?{page_q}page={}",
            base.as_str(),
            normalized.page + 1
        )
    } else {
        String::new()
    };
    let prev_url = if has_prev {
        format!(
            "{}/?{page_q}page={}",
            base.as_str(),
            normalized.page - 1
        )
    } else {
        String::new()
    };

    let tmpl = CdrListTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user.clone()),
        cdrs: page.rows.clone(),
        selected_cdr_ids: user.selected_cdr_ids.clone(),
        selected_flags: page.rows.iter().map(|c| user.selected_cdr_ids.contains(&c.id)).collect(),
        page: normalized.page,
        page_size: normalized.page_size,
        has_more,
        has_prev,
        filters: view,
        distinct,
        sensor_labels,
        sensor_chips,
        export_url,
        dashboard_url,
        pcap_zip_all_url,
        next_url,
        prev_url,
        day_label,
        tz_offset_secs: tz.local_minus_utc(),
        tz_default_secs: state.config.tz_offset_secs,
        // Render the <option> set in Rust — see
        // `render_tz_options_html` for why the template can't
        // loop over the options itself.
        tz_options_html: render_tz_options_html(
            tz.local_minus_utc(),
            state.config.tz_offset_secs,
        ),
        selected_count: user.selected_cdr_ids.len(),
    };
    let body = tmpl
        .render()
        .map_err(|e| AppError::Internal(format!("render: {e}")))?;
    // Cache-Control: no-store. Without it, the browser heuristically
    // caches the rendered HTML (no explicit max-age), and after a
    // server-side template change the operator sees a stale page even
    // after a hard-refresh — which is exactly the failure mode the TZ
    // dropdown fell into. The form-submit IIFE was added in 2b0ba36
    // and the browser kept serving the pre-2b0ba36 page from cache,
    // so the change event never had a handler attached. Forcing
    // no-store makes every navigation re-fetch and re-render.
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

pub async fn cdr_detail(
    State(state): State<AppState>,
    user: SessionUser,
    axum::extract::Path(id): axum::extract::Path<u64>,
) -> AppResult<Response> {
    let timeout = state.config.query_timeout_secs;
    // Try the full SELECT first (with per-leg RTP stats). If the live
    // install is missing any of the new columns (older VoIPmonitor
    // version, custom cdr table, etc.) fall back to a minimal SELECT
    // so the page still renders — the RTP panel is omitted (it hides
    // itself when every leg is unpopulated). One warning per process is
    // plenty; we don't want to spam the log every page load.
    let schema = &state.reason_schema;
    let full_select = format!(
        "SELECT {} FROM {} WHERE cdr.ID = ? LIMIT 1",
        cdr::cdr_select_columns(schema),
        cdr::cdr_from_clause(schema),
    );
    // Fallback for installs where some RTP columns are missing —
    // pre-`a_mos_lqo_mult10` schema. The minimal SELECT still satisfies
    // sqlx's `FromRow` derive because every remaining column on
    // CdrRow is Option<_> — sqlx fills missing columns with None.
    //
    // The termination-reason columns are selected as NULL literals:
    // `CdrRow` has those fields, and sqlx's derive requires every
    // field to be present in the result set (a missing column is a
    // hard `ColumnNotFound` error, even for `Option` fields).
    //
    // NOTE: this assumes the live cdr table at minimum has all the
    // pre-RTP columns. If a column in that minimal set is also
    // missing, we hit ColumnNotFound again — at which point the
    // operator needs to fall back to a much older binary or patch
    // their schema.
    let minimal_select = "SELECT ID AS `id`, calldate, callend, duration, connect_duration, \
                           caller, callername, called, sipcallerip, sipcalledip, \
                           lastSIPresponseNum AS `last_sip_response_num`, \
                           mos_min_mult10, a_lost, b_lost, id_sensor, \
                           NULL AS reason_q850_text, NULL AS reason_sip_text, \
                           NULL AS reason_q850_cause, NULL AS reason_sip_cause \
                      FROM cdr WHERE ID = ? LIMIT 1";
    let row_result = crate::error::with_query_timeout(
        timeout,
        sqlx::query_as::<_, CdrRow>(&full_select)
            .bind(id)
            .fetch_optional(&state.pool),
    )
    .await;
    let row: Option<CdrRow> = match row_result {
        Ok(r) => r,
        Err(AppError::Sqlx(sqlx::Error::ColumnNotFound(col))) => {
            // Live cdr table is missing at least one of the new RTP
            // columns. Log once per occurrence (not per page load —
            // the operator needs to know but we don't want to flood)
            // and fall back to the minimal SELECT.
            tracing::warn!(
                cdr_id = id,
                missing_column = %col,
                "cdr table is missing RTP column — falling back to minimal SELECT"
            );
            crate::error::with_query_timeout(
                timeout,
                sqlx::query_as::<_, CdrRow>(minimal_select)
                    .bind(id)
                    .fetch_optional(&state.pool),
            )
            .await?
        }
        Err(e) => return Err(e),
    };

    let Some(cdr) = row else {
        return Ok((StatusCode::NOT_FOUND, "CDR not found").into_response());
    };
    // Capture the caller IP before the CdrSummary conversion drops it
    // — used as the direction marker for the SIP timeline (an outgoing
    // request is one whose `sipcallerip` matches the CDR's own).
    let sipcallerip = cdr.sipcallerip;
    // Resolve the operator's TZ for the detail page — the detail URL
    // has no `?tz_offset_secs=` (it can't, the form lives on the
    // list page), so we rely on the session cookie + env default.
    let (tz, _) = state.resolve_tz(&user, None);
    let mut cdr = CdrSummary::from_row(cdr, tz, state.config.db_tz_offset_secs);

    // Pull the optional extension tables in parallel — all three are tiny.
    let (next, branches, sip_messages) = tokio::join!(
        crate::error::with_query_timeout(timeout, cdr::fetch_cdr_next(&state.pool, id)),
        crate::error::with_query_timeout(timeout, cdr::fetch_cdr_branches(&state.pool, id)),
        crate::error::with_query_timeout(
            timeout,
            cdr::fetch_sip_messages(&state.pool, id, sipcallerip, 500, *state.ip_shape),
        ),
    );
    let next = next?;
    let branches = branches?;
    // SIP fetch failure is non-fatal — we just render the page without
    // the timeline. Logging uses Debug (not Display) so the underlying
    // sqlx DatabaseError message + column name show up in the log line;
    // Display on `sqlx::Error` collapses to the generic "database error"
    // and gives the operator nothing to debug against.
    let mut sip_messages = match sip_messages {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(cdr_id = id, error = ?e, "sip_msg fetch failed");
            Vec::new()
        }
    };

    // Source-of-truth check: pull SIP messages from the merged pcap
    // archive when it's available. VoIPmonitor writes the SIP wire
    // format into the `SIP_*.tar.zst` archive on disk — every SIP
    // method, every status code, parsed off the actual UDP payload.
    //
    // The `sip_msg` DB table is a derived view that, on some installs,
    // loses method information: rows where the request line lives
    // only in `response_content` collapse to "method='' status=200"
    // and the call-flow diagram collapses to a wall of "200 OK"
    // entries. Pcap parsing of the same data keeps the method and
    // status correct because each UDP packet IS a complete SIP
    // message (request line OR status line, not both).
    //
    // We prefer pcap when it produces results; if pcap is unavailable
    // (no archive yet, archive truncated, install doesn't keep them)
    // we fall back to whatever sip_msg returned. The pcap path costs
    // one zstd+tar extraction per page load, bounded by pcap_dir I/O
    // — acceptable for a detail page that's opened interactively.
    match crate::routes::pcap::build_pcap_bytes(&state, id).await {
        Ok(pcap_bytes) => {
            let parsed = cdr::sip_pcap::parse_sip_messages_from_pcap(&pcap_bytes, 500);
            if !parsed.is_empty() {
                if parsed.len() != sip_messages.len() {
                    tracing::info!(
                        cdr_id = id,
                        from_sip_msg = sip_messages.len(),
                        from_pcap = parsed.len(),
                        "sip timeline sourced from pcap"
                    );
                }
                sip_messages = parsed;
            } else if !sip_messages.is_empty() {
                tracing::debug!(
                    cdr_id = id,
                    "pcap parse returned no SIP packets; keeping sip_msg"
                );
            }
        }
        Err(e) => {
            // pcap archive missing / unreadable — fall back to the DB.
            // log at debug because this is the common case for some
            // installs (pcap archive retention is shorter than
            // sip_msg retention by operator preference).
            tracing::debug!(
                cdr_id = id, error = ?e,
                "pcap unavailable; timeline uses sip_msg"
            );
        }
    }

    // Apply direction marker now that we have the final message list.
    // `parse_sip_messages_from_pcap` doesn't know the CDR's caller IP
    // (it's outside the cdr module), so we set direction here based
    // on the message's source IP matching the CDR's sipcallerip.
    //
    // Both sides are `IpAddr` now; compare by their canonical textual
    // representation so the dual-shape storage (legacy INT UNSIGNED
    // vs post-ipv6 VARBINARY) doesn't matter at the comparison site.
    if let Some(marker) = sipcallerip {
        let marker_str = marker.to_dotted_decimal();
        for m in sip_messages.iter_mut() {
            if m.direction.is_empty() {
                m.direction = if m.src_ip_str == marker_str {
                    "out".to_string()
                } else {
                    "in".to_string()
                };
            }
        }
    }

    // The codec of a dynamic payload type (96-127) is named in the
    // SDP, which rides in the SIP messages we just resolved. Opus and
    // G.729 are usually carried on exactly those, so this is what
    // turns "payload type 96" into "Opus".
    let rtpmap = cdr::collect_sdp_rtpmap(&sip_messages);

    // Fill in the codec name of a leg whose payload type is dynamic:
    // VoIPmonitor's static table knows PT 0 and PT 8 but not what the
    // SDP bound PT 96 to, and the RTP panel's "Codec" row would
    // otherwise read as a dash.
    fn codec_name_for(leg: &cdr::RtpLeg, rtpmap: &[cdr::RtpmapEntry]) -> Option<String> {
        if !leg.codec_name.is_empty() {
            return None;
        }
        let pt = leg.payload?;
        let spec = cdr::wav::resolve_codec(pt as u8, rtpmap)?;
        Some(spec.codec.label().to_string())
    }
    if let Some(name) = codec_name_for(&cdr.rtp_a, &rtpmap) {
        cdr.rtp_a.codec_name = name;
    }
    if let Some(name) = codec_name_for(&cdr.rtp_b, &rtpmap) {
        cdr.rtp_b.codec_name = name;
    }

    let static_fields = next.static_fields.as_ref();
    let fbasename = static_fields
        .and_then(|n| n.fbasename.as_deref())
        .unwrap_or("");
    let match_header = static_fields
        .and_then(|n| n.match_header.as_deref())
        .unwrap_or("");
    let digest_username = static_fields
        .and_then(|n| n.digest_username.as_deref())
        .unwrap_or("");
    let geo_position = static_fields
        .and_then(|n| n.geo_position.as_deref())
        .unwrap_or("");
    let hold = static_fields
        .and_then(|n| n.hold.as_deref())
        .unwrap_or("");
    let spool_index = static_fields
        .and_then(|n| n.spool_index)
        .map(|v| v.to_string())
        .unwrap_or_default();
    // Build the custom-headers table dynamically.
    let custom_header_rows: String = next
        .custom_headers
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(col, v)| {
            format!(
                "<tr><th>{}</th><td><code>{}</code></td></tr>",
                html_escape(col),
                html_escape(v)
            )
        })
        .collect();

    // Termination reason: the primary string carries the numeric cause
    // and its text side by side ("16 · Normal clearing" — see
    // `CdrSummary::reason`). The flavour the primary did not pick
    // (the SIP-protocol pair when the primary is the Q.850 one, and
    // vice versa) follows in muted parentheses so both numbers and
    // both descriptions are on the page.
    let reason_html = {
        let mut s = if cdr.reason.is_empty() {
            "-".to_string()
        } else {
            html_escape(&cdr.reason)
        };
        let q850 = cdr.reason_q850_text.as_str();
        let sip = cdr.reason_sip_text.as_str();
        // Skip VoIPmonitor's "<n> (text missing)" placeholders — they
        // would only repeat the numeric cause.
        let q850_real = !q850.is_empty() && !cdr::is_placeholder_reason(q850);
        let sip_real = !sip.is_empty() && !cdr::is_placeholder_reason(sip);
        let (label, secondary) = if q850_real {
            (
                "SIP",
                cdr::format_reason_pair(cdr.reason_sip_cause, if sip_real { sip } else { "" }),
            )
        } else if sip_real {
            (
                "Q.850",
                cdr::format_reason_pair(cdr.reason_q850_cause, if q850_real { q850 } else { "" }),
            )
        } else {
            ("", String::new())
        };
        if !secondary.is_empty() {
            s.push_str(&format!(
                " <span class=\"muted small\">({label}: {})</span>",
                html_escape(&secondary)
            ));
        }
        s
    };

    let body = format!(
        r#"<!doctype html>
<html><head><meta charset="utf-8"><title>CDR #{id}</title>
<link rel="stylesheet" href="{base_path}/static/css/style.css"></head>
<body>
<script>
// SIP raw-body expand. The toggle button lives in the message row's
// last cell; the raw body itself is a sibling <tr> spanning every
// column. `toggleSipBody` shows/hides that row and collapses any
// other open one. No floating overlay, no separate close button --
// clicking the toggle again closes the body.
//
// Defined inline (not in /static/js/app.js) so it is in scope no
// matter what happens to the page's main script. This page's HTML
// is built directly via format!(), so it cannot rely on a
// scripts block inherited from base.html.
function toggleSipBody(btn) {{
  var row = btn.closest('tr');
  var body = row && row.nextElementSibling;
  if (!body || !body.classList.contains('sip-body-row')) return;
  var will_open = body.hasAttribute('hidden');
  // One open body at a time: collapse any other, and reset its toggle.
  var others = document.querySelectorAll('tr.sip-body-row:not([hidden])');
  for (var i = 0; i < others.length; i++) {{
    if (others[i] !== body) {{
      others[i].hidden = true;
      var other_btn = others[i].parentNode.querySelector(
        'button.sip-body-toggle[aria-expanded="true"]');
      if (other_btn && other_btn !== btn) {{
        other_btn.setAttribute('aria-expanded', 'false');
      }}
    }}
  }}
  body.hidden = !will_open;
  btn.setAttribute('aria-expanded', will_open ? 'true' : 'false');
}}
</script>
<nav class="topbar">
  <div class="brand">
    <a href="{base_path}/">
      <img src="{base_path}/static/img/logo.svg" alt="rusto-voip-mon" class="brand-logo">
      <span class="brand-text">rusto-voip-mon</span>
    </a>
  </div>
  <div class="user">
    {admin_link}
    <span>{username}</span>
    <form method="post" action="{base_path}/logout" style="display:inline">
      <button type="submit" class="link-button">Logout</button>
    </form>
  </div>
</nav>
<main class="content">
  <h1>CDR #{id}</h1>
  <p><a href="{base_path}/" onclick="history.back(); return false;">&larr; back to list</a></p>
  <h2>Call</h2>
  <table class="cdrs">
    <tr><th>calldate</th><td>{calldate}</td></tr>
    <tr><th>callend</th><td>{callend}</td></tr>
    <tr><th>caller</th><td>{caller}</td></tr>
    <tr><th>called</th><td>{called}</td></tr>
    <tr><th>duration</th><td>{duration}s</td></tr>
    <tr><th>last SIP</th><td>{sip}</td></tr>
    <tr><th>reason</th><td>{reason}</td></tr>
    <tr><th>src IP</th><td>{srcip}</td></tr>
    <tr><th>dst IP</th><td>{dstip}</td></tr>
    <tr><th>MOS</th><td>{mos}</td></tr>
    <tr><th>lost (a/b)</th><td>{al} / {bl}</td></tr>
    <tr><th>sensor</th><td>{sensor}</td></tr>
  </table>

  <h2>Custom headers &amp; PCAP linking</h2>
  <table class="cdrs">
    <tr><th>fbasename</th><td><code>{fbasename}</code> <span class="muted small">(derived from SIP Call-ID; matches the inner pcap filename)</span></td></tr>
    <tr><th>match_header</th><td><code>{match_header}</code> <span class="muted small">(custom header used to link call legs)</span></td></tr>
    <tr><th>digest_username</th><td><code>{digest_username}</code></td></tr>
    <tr><th>GeoPosition</th><td>{geo_position}</td></tr>
    <tr><th>hold</th><td>{hold}</td></tr>
    <tr><th>spool_index</th><td>{spool_index} <span class="muted small">(tar.zst type bucket: 0=SIP, 1=RTP, …)</span></td></tr>
  </table>
  {custom_headers_html}
  {branches_html}
  {rtp_html}
  {rtp_chart_html}
  {flow_html}
  {sip_html}

  <p><a class="button" href="{base_path}/pcap/{id}">Download PCAP</a></p>
</main>
</body></html>"#,
        id = cdr.id,
        base_path = state.config.base_path.as_str(),
        username = html_escape(&user.username),
        admin_link = admin_link_html(&state.config.base_path, user.is_admin),
        calldate = cdr.calldate.format("%Y-%m-%d %H:%M:%S"),
        callend = cdr.callend.format("%Y-%m-%d %H:%M:%S"),
        caller = cdr.caller.clone().unwrap_or_default(),
        called = cdr.called.clone().unwrap_or_default(),
        duration = cdr.duration.unwrap_or(0),
        sip = cdr.last_sip_response_num.unwrap_or(0),
        reason = reason_html,
        srcip = cdr.src_ip_str,
        dstip = cdr.dst_ip_str,
        mos = if cdr.mos_str.is_empty() { "-".to_string() } else { cdr.mos_str },
        al = cdr.a_lost.unwrap_or(0),
        bl = cdr.b_lost.unwrap_or(0),
        sensor = cdr.id_sensor.unwrap_or(0),
        fbasename = html_escape(fbasename),
        match_header = html_escape(match_header),
        digest_username = html_escape(digest_username),
        geo_position = html_escape(geo_position),
        hold = html_escape(hold),
        spool_index = spool_index,
        custom_headers_html = if custom_header_rows.is_empty() {
            String::new()
        } else {
            format!(
                "<h3>Custom headers</h3><table class=\"cdrs\">{custom_header_rows}</table>"
            )
        },
        branches_html = render_branches(&branches),
        // sngrep-style call flow sits between the call-leg / RTP
        // panels and the SIP message timeline — the eye reads it as
        // "what shape did the call have?" before drilling into the
        // per-message details below. Reuses the same SipMessage
        // vector; no extra fetch.
        flow_html = render_sngrep_flow(
            &sip_messages,
            cdr.rtp_a.received,
            if cdr.rtp_a.codec_name.is_empty() { None } else { Some(cdr.rtp_a.codec_name.clone()) },
            &cdr.rtp_a.src_ip_str,
            &cdr.rtp_a.dst_ip_str,
            cdr.rtp_b.received,
            if cdr.rtp_b.codec_name.is_empty() { None } else { Some(cdr.rtp_b.codec_name.clone()) },
            &cdr.rtp_b.src_ip_str,
            &cdr.rtp_b.dst_ip_str,
        ),
        sip_html = render_sip_timeline(&sip_messages),
        rtp_html = render_rtp_stats(
            state.config.base_path.as_str(),
            id,
            &cdr.rtp_a,
            &cdr.rtp_b,
            &rtpmap,
        ),
        rtp_chart_html = render_rtp_chart_panel(
            state.config.base_path.as_str(),
            id,
            &cdr.rtp_a,
            &cdr.rtp_b,
            &rtpmap,
        ),
    );
    // Same no-store policy as cdr_list — see the comment there for the
    // reasoning. cdr_detail hosts the per-message `seq-msg-cell` and
    // the `sip-body` <details> block, neither of which is static, and
    // the operator reloads the page after the cookie-based TZ change
    // to re-render the calldate / callend in the new offset.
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

/// JSON endpoint that drives the MOS / jitter timeline chart on
/// the CDR detail page. The chart's JS fetches this once on
/// page load, then renders two datasets (A→B leg, B→A leg)
/// with jitter on the left y-axis and MOS on the right.
///
/// The pcap extraction is the same pipeline that the SIP
/// timeline fallback uses — locate the tar.zst, decompress,
/// concat the SIP and RTP inner pcaps, parse RTP packets out
/// of the merged stream, bucket per second per direction,
/// return as JSON. We deliberately keep this endpoint
/// separate from `cdr_detail` so the chart's render isn't
/// coupled to the main page load — and a parse failure here
/// degrades gracefully (returns an empty chart) rather than
/// blanking the whole detail page.
pub async fn rtp_chart_json(
    State(state): State<crate::state::AppState>,
    _user: SessionUser,
    axum::extract::Path(id): axum::extract::Path<u64>,
) -> AppResult<Response> {
    // Fetch just the two IPs we need to split A→B from B→A.
    // Avoids a full CDR deserialise for what is essentially a
    // single-column lookup.
    let row = sqlx::query_as::<_, cdr::CdrRow>(
        &format!(
            "SELECT {} FROM {} WHERE cdr.ID = ? LIMIT 1",
            cdr::cdr_select_columns(&state.reason_schema),
            cdr::cdr_from_clause(&state.reason_schema)
        ),
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(crate::error::AppError::from)?;
    let row = match row {
        Some(r) => r,
        None => {
            // CDR not found — return empty payload so the
            // chart JS doesn't choke. 404 would be more
            // correct but the chart treats this as "no data"
            // and degrades gracefully.
            return Ok((
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"a_to_b":[],"b_to_a":[]}"#,
            )
                .into_response());
        }
    };

    // Pull the pcap bytes; on failure return empty chart
    // (same reasoning as above — better than blanking the
    // whole page).
    let pcap_bytes = match crate::routes::pcap::build_pcap_bytes(&state, id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(cdr_id = id, error = ?e, "rtp chart pcap extract failed");
            return Ok((
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"a_to_b":[],"b_to_a":[]}"#,
            )
                .into_response());
        }
    };

    // Extract RTP packets, then bucket by direction and time.
    // Direction split: a packet belongs to A→B when its
    // source IP matches the CDR's sipcallerip (the A leg in
    // VoIPmonitor's convention), otherwise B→A.
    //
    // Both sides are now `IpAddr` (handles legacy `INT UNSIGNED` and
    // post-ipv6-alter `VARBINARY(16)` from the same code). Compare
    // by canonical textual form so the dual shape doesn't matter
    // at this site.
    let packets = cdr::rtp_pcap::parse_rtp_packets_from_pcap(&pcap_bytes);
    let caller_ip_str = row
        .sipcallerip
        .as_ref()
        .filter(|ip| !ip.is_unspecified_v4() && !ip.is_unspecified_v6())
        .map(|ip| ip.to_dotted_decimal());
    let called_ip_str = row
        .sipcalledip
        .as_ref()
        .filter(|ip| !ip.is_unspecified_v4() && !ip.is_unspecified_v6())
        .map(|ip| ip.to_dotted_decimal());
    let caller_ip: Option<std::net::IpAddr> = caller_ip_str
        .as_deref()
        .and_then(|s| s.parse().ok());
    let stats = cdr::rtp_pcap::compute_rtp_stats(
        packets,
        |src| {
            if Some(src.to_string()) == caller_ip_str {
                cdr::rtp_pcap::RtpDirection::AtoB
            } else {
                cdr::rtp_pcap::RtpDirection::BtoA
            }
        },
        1, // 1-second buckets
    );

    let json = serde_json::json!({
        "a_to_b": stats.a_to_b,
        "b_to_a": stats.b_to_a,
        "a_leg_label": caller_ip_str.unwrap_or_default(),
        "b_leg_label": called_ip_str.unwrap_or_default(),
        // Where each leg's media starts on the shared timeline, and how
        // long the media runs. The spectrogram and the playback marker
        // are placed with these.
        "a_start_secs": stats.a_start_secs,
        "b_start_secs": stats.b_start_secs,
        "a_end_secs": stats.a_end_secs,
        "b_end_secs": stats.b_end_secs,
        "duration_secs": stats.duration_secs,
    });
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        json.to_string(),
    )
        .into_response())
}

/// Per-leg call audio as a WAV file, extracted from the on-disk pcap.
///
/// `GET /cdr/:id/audio.wav?leg=a` (or `?leg=b`)
///
/// Why the pcap and not `sip_msg.rtp_payload_data`: the DB column is
/// only populated when the VoIPmonitor install stores RTP payloads
/// (`store_rtp_payload=yes`), which is off by default — a player built
/// on it would be a dead button for most operators. The pcap archive
/// always has the media, and the detail page already extracts that
/// same merged SIP+RTP pcap for the SIP timeline and the RTP chart.
///
/// The codec comes from the payload type VoIPmonitor recorded and,
/// for the dynamic payload types (96-127), from the SDP's `a=rtpmap:`
/// line. G.711, G.722, G.729 and Opus are decodable; anything else
/// returns 404 and the UI shows no player for that leg. See
/// `cdr::wav`.
///
/// 404 when: the CDR doesn't exist, the pcap can't be read, the leg
/// has no decodable media, or the leg's RTP source address is unknown.
pub async fn cdr_audio_wav(
    State(state): State<crate::state::AppState>,
    _user: SessionUser,
    axum::extract::Path(id): axum::extract::Path<u64>,
    axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>,
) -> AppResult<Response> {
    let leg = params.get("leg").map(|s| s.as_str()).unwrap_or("a");
    if leg != "a" && leg != "b" && leg != "both" {
        return Err(AppError::BadRequest(
            "leg must be 'a', 'b' or 'both'".to_string(),
        ));
    }
    // `?download=1` turns the response into a file download instead of
    // an inline stream. The "Save as…" button in the media panel points
    // here.
    let download = params
        .get("download")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let row = sqlx::query_as::<_, cdr::CdrRow>(
        &format!(
            "SELECT {} FROM {} WHERE cdr.ID = ? LIMIT 1",
            cdr::cdr_select_columns(&state.reason_schema),
            cdr::cdr_from_clause(&state.reason_schema)
        ),
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(crate::error::AppError::from)?;

    let Some(row) = row else {
        return Err(AppError::NotFound);
    };

    // VoIPmonitor records the payload type it saw. When it is missing
    // we still try: the RTP header carries the payload type too, so
    // the decoder can sniff PT 0 / PT 8 from the packets themselves.
    let pcap_bytes = match crate::routes::pcap::build_pcap_bytes(&state, id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(cdr_id = id, error = ?e, "audio pcap extract failed");
            return Err(AppError::NotFound);
        }
    };

    let packets = cdr::rtp_pcap::parse_rtp_packets_from_pcap(&pcap_bytes);

    // Which codec a payload type carries is only knowable from the
    // SDP when the payload type is dynamic (96-127) — and Opus and
    // G.729 are usually carried on exactly those. The SDP rides in
    // the SIP messages of the same pcap.
    let sip_messages = cdr::sip_pcap::parse_sip_messages_from_pcap(&pcap_bytes, 500);
    let mut rtpmap = cdr::collect_sdp_rtpmap(&sip_messages);
    if rtpmap.is_empty() {
        // The pcap archive holds the SIP and the RTP parts in separate
        // files with separate retention, so a call whose SIP part is
        // gone still has its media. The `sip_msg` table still has the
        // SDP then, and with it the binding of the dynamic payload
        // types.
        match cdr::fetch_sip_messages(
            &state.pool,
            id,
            row.sipcallerip,
            500,
            *state.ip_shape,
        )
        .await
        {
            Ok(messages) => rtpmap = cdr::collect_sdp_rtpmap(&messages),
            Err(e) => {
                tracing::debug!(cdr_id = id, error = ?e, "sip_msg fetch failed; static codecs only");
            }
        }
    }

    // The call's time zero: the arrival time of the first RTP packet
    // of the whole call, whichever leg it belongs to. Both legs are
    // rendered against it, so they share one time origin — playing
    // them together reproduces the call instead of two unrelated
    // recordings that happen to sit next to each other. A leg that
    // answers late therefore starts with the silence that really
    // preceded it.
    let call_base_secs = packets
        .iter()
        .map(|p| p.arrival_secs)
        .fold(f64::INFINITY, f64::min);
    let call_base_secs = if call_base_secs.is_finite() {
        call_base_secs
    } else {
        0.0
    };

    // Render one leg's PCM samples.
    //
    // Direction filter: packets whose source is this leg's RTP
    // sender. When the leg's address is unknown we cannot split the
    // streams, so we take every G.711 packet instead of nothing —
    // a mixed-down recording is more useful than a silent player.
    // `cdr::ip::IpAddr` (what the CDR row carries) and
    // `std::net::IpAddr` (what the pcap parser produces) are distinct
    // types with no cross-`PartialEq`. Compare their canonical
    // textual forms instead — the same trick the RTP chart's
    // direction split uses, so both endpoints split the legs the
    // same way.
    fn render_leg(
        packets: &[cdr::rtp_pcap::RtpPacket],
        leg_src: Option<cdr::ip::IpAddr>,
        wanted_pt: Option<i32>,
        rtpmap: &[cdr::RtpmapEntry],
        call_base_secs: f64,
    ) -> Option<(Vec<i16>, u32)> {
        let leg_src_str = leg_src.map(|ip| ip.to_dotted_decimal());
        let leg_packets: Vec<cdr::rtp_pcap::RtpPacket> = match &leg_src_str {
            Some(src) => packets
                .iter()
                .filter(|p| p.src_ip.to_string() == *src)
                .cloned()
                .collect(),
            None => packets.to_vec(),
        };

        // Which payload type carries the audio? VoIPmonitor recorded
        // one; when it didn't, the leg's dominant payload type does —
        // the one carrying the most bytes, counting only the types we
        // can actually decode, so a stream of DTMF events or comfort
        // noise is not mistaken for speech.
        let payload_type = match wanted_pt {
            Some(pt) => pt as u8,
            None => cdr::wav::dominant_payload_type(&leg_packets, rtpmap)?,
        };

        // The codec behind the payload type: the static table for the
        // well-known ones, the SDP's rtpmap for the dynamic ones.
        let spec = cdr::wav::resolve_codec(payload_type, rtpmap)?;
        let samples = cdr::wav::encode_samples_from_rtp(
            &leg_packets,
            payload_type,
            &spec,
            call_base_secs,
        )?;
        Some((samples, spec.output_rate))
    }

    let (body, filename) = match leg {
        "a" => {
            let (samples, rate) =
                render_leg(&packets, row.a_saddr, row.a_payload, &rtpmap, call_base_secs)
                    .ok_or(AppError::NotFound)?;
            (
                cdr::wav::write_wav(&samples, rate),
                format!("cdr-{id}-leg-a.wav"),
            )
        }
        "b" => {
            let (samples, rate) =
                render_leg(&packets, row.b_saddr, row.b_payload, &rtpmap, call_base_secs)
                    .ok_or(AppError::NotFound)?;
            (
                cdr::wav::write_wav(&samples, rate),
                format!("cdr-{id}-leg-b.wav"),
            )
        }
        // Both legs in one stereo file: A in the left channel, B in
        // the right. A leg with no decodable media is silent in its
        // channel rather than missing from the file. The two legs can
        // be in different codecs and therefore at different rates —
        // and a stereo file has one rate for both channels — so the
        // lower-rate leg is resampled up.
        _ => {
            let a = render_leg(&packets, row.a_saddr, row.a_payload, &rtpmap, call_base_secs);
            let b = render_leg(&packets, row.b_saddr, row.b_payload, &rtpmap, call_base_secs);
            if a.is_none() && b.is_none() {
                return Err(AppError::NotFound);
            }
            let (a_samples, a_rate) = a.unwrap_or_else(|| (Vec::new(), 8000));
            let (b_samples, b_rate) = b.unwrap_or_else(|| (Vec::new(), 8000));
            let rate = a_rate.max(b_rate);
            let a_samples = cdr::wav::resample_to(&a_samples, a_rate, rate);
            let b_samples = cdr::wav::resample_to(&b_samples, b_rate, rate);
            (
                cdr::wav::write_wav_stereo(&a_samples, &b_samples, rate),
                format!("cdr-{id}-both-legs.wav"),
            )
        }
    };

    let disposition = if download { "attachment" } else { "inline" };
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "audio/wav")
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            // "inline" so the browser plays it in the <audio> element
            // instead of downloading it; "attachment" for the
            // "Save as…" buttons.
            format!("{disposition}; filename=\"{filename}\""),
        )
        .header(axum::http::header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .map_err(|e| AppError::Internal(format!("response build: {e}")))?)
}

/// Render the per-leg audio player row for the RTP statistics panel.
///
/// Only legs whose codec we can decode get a player — everything else
/// would be a button that always fails. The codec behind a payload
/// type is the static one for the well-known types and the SDP's
/// `a=rtpmap:` binding for the dynamic ones (Opus and G.729 are
/// usually carried on those). The `<audio>` element hides itself via
/// `onerror` if the endpoint turns out to have no decodable media.
fn render_audio_players(
    base_path: &str,
    cdr_id: u64,
    rtp_a: &cdr::RtpLeg,
    rtp_b: &cdr::RtpLeg,
    rtpmap: &[cdr::RtpmapEntry],
) -> String {
    fn player(
        base_path: &str,
        cdr_id: u64,
        leg: &str,
        pt: Option<i32>,
        rtpmap: &[cdr::RtpmapEntry],
    ) -> String {
        let Some(pt) = pt else { return String::new() };
        let Some(spec) = cdr::wav::resolve_codec(pt as u8, rtpmap) else {
            return String::new();
        };
        format!(
            "<div class=\"audio-cell\">\
               <audio controls preload=\"none\" \
                      src=\"{base_path}/cdr/{cdr_id}/audio.wav?leg={leg}\" \
                      onerror=\"this.closest('td').innerHTML=''\"></audio>\
               <small class=\"muted\">{codec} &middot; extracted from pcap</small>\
             </div>",
            codec = spec.codec.label(),
        )
    }
    let a = player(base_path, cdr_id, "a", rtp_a.payload, rtpmap);
    let b = player(base_path, cdr_id, "b", rtp_b.payload, rtpmap);
    if a.is_empty() && b.is_empty() {
        return String::new();
    }
    format!(
        "<table class=\"cdrs rtp-audio\"><thead><tr><th>call audio</th>\
         <th>A leg (caller)</th><th>B leg (callee)</th></tr></thead><tbody>\
         <tr><td>recording</td><td>{a}</td><td>{b}</td></tr>\
         </tbody></table>"
    )
}

/// Render the per-leg RTP statistics panel — a two-column "A leg /
/// Render the SIP message timeline in the classic `sngrep` style:
/// two horizontal rows (outgoing from us, incoming to us), each
/// message rendered as a small chip showing `method + response
/// code`, colour-coded by the response class, connected by `→`
/// arrows in time order. Reuses the same `SipMessage` vector the
/// SIP timeline below the panel uses — no extra fetch.
///
/// One glance shows the dialog shape: an INVITE that gets through
/// to 200 OK in 300 ms looks very different from an INVITE that
/// spends 8 seconds bouncing between 100/180. With `direction`
/// known (we set it from the CDR's `sipcallerip` against each
/// message's `ip_src`), the two-lane layout naturally shows the
/// caller → callee → caller → caller round-trips.
///
/// Each row is one SIP message: time offset on the left, an arrow
/// running from caller (left actor) to callee (right actor) or vice
/// versa, with method/response code rendered inside the arrow.
/// Between setup (last 2xx/ACK) and teardown (first BYE) we render
/// an RTP-flow row showing the negotiated codec and per-direction
/// packet counts — same visual idiom as Wireshark's
/// Telephony > SIP Flows view.
///
/// Returns "" when `messages` is empty (the section is then omitted).
/// Geometry of the call-flow diagram.
///
/// The diagram is a server-rendered SVG: every actor gets a fixed
/// column and every message becomes an arrow between two lifelines.
/// The previous version was an HTML table whose message lane spanned
/// the actor columns — with four actors (the proxy case) the lane took
/// all the width and crushed the lifelines into the right edge, and
/// the arrow geometry was hardcoded for exactly two actors. With
/// computed geometry the picture stays readable however many actors a
/// call drags in; the wrapper scrolls horizontally when the window is
/// too narrow.
const SEQ_TIME_W: f64 = 56.0;
const SEQ_COL_W: f64 = 152.0;
const SEQ_PAD: f64 = 12.0;
/// The height of one message row. It has to fit three lines of text:
/// the label above the arrow, the arrow itself and — on the RTP
/// rows — the media endpoint line below it. At 34 px the endpoint
/// line of one row sat 2 px from the label of the next one and the
/// band read as a wall of text.
const SEQ_ROW_H: f64 = 40.0;
const SEQ_HEAD_H: f64 = 74.0;
const SEQ_FOOT_H: f64 = 74.0;

/// The x of an actor's lifeline.
fn seq_actor_x(i: usize) -> f64 {
    SEQ_PAD + SEQ_TIME_W + (i as f64 + 0.5) * SEQ_COL_W
}

/// One labelled arrow in the call-flow diagram.
struct SeqArrow {
    /// Time offset label, e.g. "+1.2s".
    time: String,
    /// The label in parts: (text, css class), so the method and the
    /// response code keep their own colours.
    parts: Vec<(String, &'static str)>,
    /// A second line under the arrow — the RTP endpoints.
    sub: Option<String>,
    /// The source lifeline's x.
    x1: f64,
    /// The destination lifeline's x.
    x2: f64,
    /// "out" | "in" | "self".
    dir: &'static str,
    /// Tooltip text.
    title: String,
    /// Tint the row (the RTP rows).
    tint: bool,
}

/// The call-flow actors — the endpoints the diagram draws a lifeline
/// for, and the letters (A, B, C, ...) both the diagram and the SIP
/// message-flow table use to name them.
///
/// The same list feeds both views on purpose: "INVITE A -> B" in the
/// table is exactly the arrow between the A and B lifelines in the
/// picture above it.
struct SeqActors {
    /// (ip, port, from_sdp) per actor. The port is the one first
    /// observed for that IP and stays fixed for the actor -- for SIP
    /// the listening port on each endpoint is constant across the
    /// dialog. `0` means "the source data carried no port".
    list: Vec<(String, u16, bool)>,
    /// The CSS role of each actor: "caller", "callee", "relay" or
    /// "advertised".
    roles: Vec<&'static str>,
}

impl SeqActors {
    /// How many actors there are.
    fn len(&self) -> usize {
        self.list.len()
    }

    /// The letter of an actor: A, B, C, ...
    fn letter(&self, i: usize) -> char {
        (b'A' + i as u8) as char
    }

    /// The letter of the actor with this IP, if it is one.
    fn letter_of(&self, ip: &str) -> Option<char> {
        self.list.iter().position(|a| a.0 == ip).map(|i| self.letter(i))
    }

    /// "A -> B" -- the hop a message took. Empty when one of the
    /// ends is not one of the actors (a DTMF event to an unknown
    /// address, ...).
    fn hop(&self, src_ip: &str, dst_ip: &str) -> String {
        match (self.letter_of(src_ip), self.letter_of(dst_ip)) {
            (Some(s), Some(d)) => format!("{} \u{2192} {}", s, d),
            _ => String::new(),
        }
    }
}

/// Build the call-flow actor list from the SIP message stream.
///
/// The order is the order of the letters:
///   A = the caller (the source of the first SIP message),
///   B = the peer it talks to (the destination of that message),
///   then every other IP that sends or receives a SIP message -- a
///   proxy relaying the dialog gets its own column, and so does the
///   callee it invites in turn,
///   then the SDP-advertised media addresses.
fn seq_actors(messages: &[cdr::SipMessage]) -> SeqActors {
    // Only real SIP messages count. VoIPmonitor keeps RTP and
    // DTMF-event rows in the same table, and their addresses would
    // otherwise show up as actors.
    let sip: Vec<&cdr::SipMessage> = messages
        .iter()
        .filter(|m| cdr::is_sip_message_row(m))
        .collect();
    let first = sip.iter().find(|m| !m.src_ip_str.is_empty());
    // First observed port for caller / callee. `0` means "no port
    // info came from the source data" -- typical for installs where
    // the sip_msg DB path can't recover ports and the pcap parse
    // didn't run. The renderer omits the `:N` suffix in that case.
    let (caller_ip, callee_ip, caller_port, callee_port) =
        first.map_or((String::new(), String::new(), 0, 0), |m| {
            (
                m.src_ip_str.clone(),
                m.dst_ip_str.clone(),
                m.src_port,
                m.dst_port,
            )
        });
    let mut list: Vec<(String, u16, bool)> = Vec::new();
    let push = |list: &mut Vec<(String, u16, bool)>, ip: &str, port: u16, from_sdp: bool| {
        if !ip.is_empty() && !list.iter().any(|a| a.0 == ip) {
            list.push((ip.to_string(), port, from_sdp));
        }
    };
    push(&mut list, &caller_ip, caller_port, false);
    push(&mut list, &callee_ip, callee_port, false);
    // Every other signalling peer. A proxy that relays the dialog
    // sends its own INVITE to the real callee, and that callee is a
    // full participant -- it needs a lifeline of its own instead of
    // hiding behind the proxy.
    for m in sip.iter() {
        push(&mut list, &m.src_ip_str, m.src_port, false);
        push(&mut list, &m.dst_ip_str, m.dst_port, false);
    }
    // Discover additional media endpoints from SDP bodies.
    for m in sip.iter() {
        for sdp_ip in cdr::parse_sdp_c_lines(&m.content) {
            push(&mut list, &sdp_ip, 0, true);
        }
    }
    // Cap at 6 actors -- beyond that the diagram becomes unreadable.
    list.truncate(6);
    // The role of each actor, for the CSS:
    //   1. The first actor is always the SIP caller.
    //   2. The actor that is the destination of the first message is
    //      the callee. We can't rely on "last index" because the
    //      other signalling peers and the SDP addresses come after.
    //   3. SDP-discovered actors -> "advertised", so the CSS dims
    //      them: they are media addresses, not signalling peers.
    //   4. Any other signalling peer -> "relay" (a proxy).
    let roles: Vec<&'static str> = list
        .iter()
        .enumerate()
        .map(|(i, (ip, _, from_sdp))| {
            if i == 0 {
                "caller"
            } else if !*from_sdp && !callee_ip.is_empty() && ip == &callee_ip {
                "callee"
            } else if *from_sdp {
                "advertised"
            } else {
                "relay"
            }
        })
        .collect();
    SeqActors { list, roles }
}

/// Cut a label down to the width it may occupy. The reason phrases
/// VoIPmonitor stores ("your call is important to us") are far wider
/// than the arrow they belong to, so the diagram shows a shortened
/// version and keeps the full text in the tooltip.
fn seq_truncate_label(
    parts: &[(String, &'static str)],
    max_px: f64,
) -> (Vec<(String, &'static str)>, f64) {
    const CH: f64 = 6.4; // px per character at 12px
    let mut out: Vec<(String, &'static str)> = Vec::new();
    for (text, class) in parts {
        let used: f64 = out
            .iter()
            .map(|(t, _)| t.chars().count() as f64 * CH)
            .sum();
        let w = text.chars().count() as f64 * CH;
        if used + w <= max_px {
            out.push((text.clone(), *class));
            continue;
        }
        let room = (((max_px - used) / CH).floor() - 1.0).max(0.0) as usize;
        let mut cut: String = text.chars().take(room).collect();
        cut.push('\u{2026}');
        out.push((cut, *class));
        break;
    }
    let width = out
        .iter()
        .map(|(t, _)| t.chars().count() as f64 * CH)
        .sum();
    (out, width)
}

/// One actor box — the letter, the IP, the port and, for an
/// SDP-advertised address, the caption that says so.
fn seq_actor_box_svg(
    letter: &str,
    ip: &str,
    port: u16,
    from_sdp: bool,
    role: &str,
    cx: f64,
    top: f64,
) -> String {
    let ip_w = ip.chars().count() as f64 * 6.2 + 20.0;
    let w = ip_w.min(SEQ_COL_W - 14.0).max(66.0);
    let mut h = 26.0;
    let mut extra = String::new();
    if port > 0 {
        extra.push_str(&format!(
            "<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" class=\"seq-actor-port\">:{port}</text>",
            top + 40.0
        ));
        h = 40.0;
    }
    if from_sdp {
        extra.push_str(&format!(
            "<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" class=\"seq-actor-source\">advertised</text>",
            top + h + 10.0
        ));
        h += 12.0;
    }
    format!(
        "<g data-role=\"{role}\" class=\"seq-actor\">\
         <title>{letter} \u{b7} {ip}{port_suffix}</title>\
         <rect x=\"{rect_x:.1}\" y=\"{top:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"5\" class=\"seq-actor-rect\"/>\
         <text x=\"{cx:.1}\" y=\"{letter_y:.1}\" text-anchor=\"middle\" class=\"seq-actor-letter\">{letter}</text>\
         <text x=\"{cx:.1}\" y=\"{ip_y:.1}\" text-anchor=\"middle\" class=\"seq-actor-ip\">{ip}</text>\
         {extra}\
         </g>",
        rect_x = cx - w / 2.0,
        letter_y = top + 15.0,
        ip_y = top + 28.0,
        ip = html_escape(ip),
        port_suffix = if port > 0 {
            format!(":{port}")
        } else {
            String::new()
        },
    )
}

/// Render the call-flow diagram as an SVG.
fn render_seq_svg(
    arrows: &[SeqArrow],
    actors: &[(String, u16, bool)],
    roles: &[&'static str],
) -> String {
    let n = actors.len();
    let width = SEQ_PAD + SEQ_TIME_W + n as f64 * SEQ_COL_W + SEQ_PAD;
    let height = SEQ_HEAD_H + arrows.len() as f64 * SEQ_ROW_H + SEQ_FOOT_H;
    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg class=\"seq-svg\" xmlns=\"http://www.w3.org/2000/svg\" width=\"{width:.0}\" height=\"{height:.0}\" viewBox=\"0 0 {width:.0} {height:.0}\" role=\"img\" aria-label=\"SIP call flow\">"
    ));
    // The lifelines: one dashed vertical line per actor.
    for i in 0..n {
        let x = seq_actor_x(i);
        svg.push_str(&format!(
            "<line x1=\"{x:.1}\" y1=\"{SEQ_HEAD_H:.1}\" x2=\"{x:.1}\" y2=\"{:.1}\" class=\"seq-lifeline\"/>",
            height - SEQ_FOOT_H
        ));
    }
    // The actor boxes, at the top and at the bottom.
    for i in 0..n {
        let letter = ((b'A' + i as u8) as char).to_string();
        let (ip, port, from_sdp) = (&actors[i].0, actors[i].1, actors[i].2);
        svg.push_str(&seq_actor_box_svg(
            &letter,
            ip,
            port,
            from_sdp,
            roles[i],
            seq_actor_x(i),
            6.0,
        ));
        svg.push_str(&seq_actor_box_svg(
            &letter,
            ip,
            port,
            from_sdp,
            roles[i],
            seq_actor_x(i),
            height - SEQ_FOOT_H + 6.0,
        ));
    }
    // The rows: one arrow per message.
    for (row, a) in arrows.iter().enumerate() {
        let y = SEQ_HEAD_H + (row as f64 + 0.5) * SEQ_ROW_H;
        let row_class = if a.tint {
            format!("seq-row seq-row-{} seq-row-rtp", a.dir)
        } else {
            format!("seq-row seq-row-{}", a.dir)
        };
        svg.push_str(&format!("<g class=\"{row_class}\">"));
        svg.push_str(&format!("<title>{}</title>", html_escape(&a.title)));
        if a.tint {
            svg.push_str(&format!(
                "<rect x=\"0\" y=\"{:.1}\" width=\"{width:.0}\" height=\"{SEQ_ROW_H:.0}\" class=\"seq-row-tint\"/>",
                SEQ_HEAD_H + row as f64 * SEQ_ROW_H
            ));
        }
        svg.push_str(&format!(
            "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" class=\"seq-time\">{}</text>",
            SEQ_PAD + SEQ_TIME_W - 8.0,
            y + 4.0,
            html_escape(&a.time)
        ));
        let cls = match a.dir {
            "out" => "seq-arrow-out",
            "in" => "seq-arrow-in",
            _ => "seq-arrow-self",
        };
        if a.dir == "self" {
            // A self-message: a stub that goes right and comes back.
            let x = a.x1;
            let top = y - 10.0;
            let bot = y + 10.0;
            svg.push_str(&format!(
                "<path d=\"M{x:.1},{top:.1} h26 v{:.1} h-26\" fill=\"none\" class=\"seq-arrow {cls}\"/>",
                bot - top
            ));
            svg.push_str(&format!(
                "<polygon points=\"{x:.1},{bot:.1} {:.1},{:.1} {:.1},{:.1}\" class=\"seq-arrowhead {cls}\"/>",
                x + 8.0,
                bot - 4.0,
                x + 8.0,
                bot + 4.0
            ));
        } else {
            svg.push_str(&format!(
                "<line x1=\"{:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" class=\"seq-arrow {cls}\"/>",
                a.x1, a.x2
            ));
            let d = if a.x2 > a.x1 { 1.0 } else { -1.0 };
            svg.push_str(&format!(
                "<polygon points=\"{:.1},{y:.1} {:.1},{:.1} {:.1},{:.1}\" class=\"seq-arrowhead {cls}\"/>",
                a.x2,
                a.x2 - 9.0 * d,
                y - 4.5,
                a.x2 - 9.0 * d,
                y + 4.5
            ));
        }
        // The label, centred on the arrow.
        let mid = (a.x1 + a.x2) / 2.0;
        let max_w = (a.x2 - a.x1).abs() + 110.0;
        let (parts, text_w) = seq_truncate_label(&a.parts, max_w);
        let half = text_w / 2.0;
        let mut lx = mid;
        if lx - half < SEQ_PAD {
            lx = SEQ_PAD + half;
        }
        if lx + half > width - SEQ_PAD {
            lx = width - SEQ_PAD - half;
        }
        svg.push_str(&format!(
            "<text x=\"{lx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" xml:space=\"preserve\" class=\"seq-msg-label\">",
            y - 9.0
        ));
        for (text, class) in &parts {
            svg.push_str(&format!(
                "<tspan class=\"{class}\">{}</tspan>",
                html_escape(text)
            ));
        }
        svg.push_str("</text>");
        if let Some(sub) = &a.sub {
            svg.push_str(&format!(
                "<text x=\"{lx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" class=\"seq-rtp-endpoints\">{}</text>",
                y + 13.0,
                html_escape(sub)
            ));
        }
        svg.push_str("</g>");
    }
    svg.push_str("</svg>");
    svg
}

/// The RTP-flow arrows that live between the last 2xx/ACK and the
/// first BYE: one per direction, from the RTP source to the RTP
/// destination, carrying the codec and the packet count.
fn rtp_arrows(
    time_label: &str,
    a_pkts: Option<u32>,
    a_codec: Option<&str>,
    a_src: &str,
    a_dst: &str,
    b_pkts: Option<u32>,
    b_codec: Option<&str>,
    b_src: &str,
    b_dst: &str,
    n_actors: usize,
    actor_idx: &dyn Fn(&str) -> Option<usize>,
) -> Vec<SeqArrow> {
    /// The compact codec form: "PCMA (G.711 A-law)" -> "PCMA".
    fn short_codec(s: &str) -> &str {
        match s.find(" (") {
            Some(i) => &s[..i],
            None => s,
        }
    }
    let codec = match a_codec.map(|c| c.trim()).filter(|c| !c.is_empty()) {
        Some(c) => short_codec(c).to_string(),
        None => match b_codec.map(|c| c.trim()).filter(|c| !c.is_empty()) {
            Some(c) => short_codec(c).to_string(),
            None => "RTP".to_string(),
        },
    };
    let count = |n: Option<u32>| match n {
        Some(n) => format!("{n} pkts"),
        None => "\u{2014}".to_string(),
    };
    let a_count = count(a_pkts);
    let b_count = count(b_pkts);
    // The peer letter when the endpoint is one of the diagram's
    // actors, the address otherwise. A media-only middleware never
    // signs SIP, so it has no letter and has to show its address.
    let peer = |ip: &str| -> String {
        match actor_idx(ip) {
            Some(i) => ((b'A' + i as u8) as char).to_string(),
            None => ip.to_string(),
        }
    };
    let mk = |src: &str, dst: &str, cnt: &str, is_out: bool| -> SeqArrow {
        let (x1, x2) = match (actor_idx(src), actor_idx(dst)) {
            (Some(s), Some(d)) => (seq_actor_x(s), seq_actor_x(d)),
            // An endpoint that is not one of the actors still gets an
            // arrow -- across the whole diagram, as before.
            _ => (seq_actor_x(0), seq_actor_x(n_actors.saturating_sub(1))),
        };
        let src_peer = peer(src);
        let dst_peer = peer(dst);
        SeqArrow {
            time: time_label.to_string(),
            parts: vec![
                (codec.clone(), "seq-rtp-codec"),
                (format!(" {cnt}"), "seq-rtp-count"),
            ],
            sub: Some(format!("media {src_peer} \u{2192} {dst_peer}")),
            x1,
            x2,
            dir: if is_out { "out" } else { "in" },
            title: format!(
                "RTP {dir} {src_peer} \u{2192} {dst_peer}: {src} \u{2192} {dst} ({codec}, {cnt})",
                dir = if is_out { "outgoing" } else { "incoming" }
            ),
            tint: true,
        }
    };
    vec![
        mk(a_src, a_dst, &a_count, true),
        mk(b_src, b_dst, &b_count, false),
    ]
}

/// Render the call flow as a UML sequence diagram.
///
/// One glance shows the dialog shape: an INVITE that gets through
/// to 200 OK in 300 ms looks very different from an INVITE that
/// spends 8 seconds bouncing between 100/180. With `direction`
/// known (we set it from the CDR's `sipcallerip` against each
/// message's `ip_src`), the two-lane layout naturally shows the
/// caller → callee → caller → caller round-trips.
///
/// Every row is one SIP message: the time offset on the left, an
/// arrow running from the source actor's lifeline to the destination
/// actor's lifeline, with the method / response code on the arrow.
/// Between setup (last 2xx/ACK) and teardown (first BYE) we render
/// the RTP flow — the negotiated codec and the per-direction packet
/// counts — as arrows between the RTP endpoints.
///
/// Returns "" when `messages` is empty (the section is then omitted).
fn render_sngrep_flow(
    messages: &[cdr::SipMessage],
    rtp_a_pkts: Option<u32>,
    rtp_a_codec: Option<String>,
    rtp_a_src: &str,
    rtp_a_dst: &str,
    rtp_b_pkts: Option<u32>,
    rtp_b_codec: Option<String>,
    rtp_b_src: &str,
    rtp_b_dst: &str,
) -> String {
    if messages.is_empty() {
        return String::new();
    }

    // VoIPmonitor's `sip_msg` table stores real SIP messages AND
    // RTP / DTMF-event rows in the same place (RFC 2833
    // telephone-event packets, e.g.). For the UML sequence diagram
    // we want only real SIP messages — otherwise an RTP/DTMF row
    // whose `response_number` is the column-default of 200 would
    // render as "200 OK" and crowd out the actual call legs. The
    // forensic timeline below the diagram still keeps every row,
    // so nothing is lost — we're just choosing a different lens
    // for each view.
    let messages: Vec<cdr::SipMessage> = messages
        .iter()
        .filter(|m| cdr::is_sip_message_row(m))
        .cloned()
        .collect();
    if messages.is_empty() {
        return String::new();
    }

    // The actor list -- the same list the SIP message-flow table
    // uses for its hop column, so a letter means the same endpoint
    // in the picture and in the table.
    let actors = seq_actors(&messages);
    let actor_idx = |ip: &str| -> Option<usize> {
        actors.list.iter().position(|a| a.0 == ip)
    };

    // Time axis: relative to the first message's timestamp.
    let t_min = messages.iter().map(|m| m.calldate).min().unwrap();
    let first_x = seq_actor_x(0);
    let last_x = seq_actor_x(actors.len().saturating_sub(1));

    let mut arrows: Vec<SeqArrow> = Vec::new();
    let mut media_started = false;
    let mut media_inserted = false;
    // Track the time of the last 2xx/ACK — that's when media
    // actually starts flowing. The RTP rows use this as their time
    // stamp instead of the surrounding BYE's time (which is when
    // media STOPS, not when it's "active").
    let mut media_start_time: Option<String> = None;

    for m in messages.iter() {
        let offset_ms = (m.calldate - t_min).num_milliseconds();
        let rel_time = format!("+{:.1}s", offset_ms as f64 / 1000.0);
        let is_out = m.direction != "in";
        let method_class = sip_method_class(&m.method);
        let code_class = sip_code_class(m.response_num);

        // The label, in parts so the method and the response code
        // keep their own colours: "INVITE", "200", "OK".
        let mut parts: Vec<(String, &'static str)> = Vec::new();
        if !m.method.is_empty() {
            parts.push((m.method.clone(), method_class));
        }
        if m.response_num > 0 {
            if !parts.is_empty() {
                parts.push((" / ".to_string(), "seq-method-sep"));
            }
            parts.push((m.response_num.to_string(), code_class));
            if !m.response_text.is_empty() {
                parts.push((format!(" {}", m.response_text), code_class));
            }
        }

        // The tooltip carries the peer letters too, so hovering an
        // arrow names the same hop the message-flow table shows.
        let hop = actors.hop(&m.src_ip_str, &m.dst_ip_str);
        let hop_prefix = if hop.is_empty() {
            String::new()
        } else {
            format!("{hop} \u{b7} ")
        };
        let title = format!(
            "{hop_prefix}{} {} {} \u{2192} {} @ {}",
            m.method,
            m.response_text,
            html_escape(&m.src_ip_str),
            html_escape(&m.dst_ip_str),
            m.calldate.format("%H:%M:%S%.3f"),
        );

        // Where the arrow runs: from the source actor's lifeline to
        // the destination actor's lifeline.
        let src_idx = actor_idx(&m.src_ip_str);
        let dst_idx = actor_idx(&m.dst_ip_str);
        let (x1, x2, dir): (f64, f64, &'static str) = match (src_idx, dst_idx) {
            // A self-message: a stub off the actor's own lifeline.
            (Some(s), Some(d)) if s == d => {
                (seq_actor_x(s), seq_actor_x(s), "self")
            }
            (Some(s), Some(d)) => (
                seq_actor_x(s),
                seq_actor_x(d),
                if is_out { "out" } else { "in" },
            ),
            // An endpoint that is not one of the actors still gets an
            // arrow — across the whole diagram, as before.
            _ => (
                first_x,
                last_x,
                if is_out { "out" } else { "in" },
            ),
        };

        let sip_arrow = SeqArrow {
            time: rel_time.clone(),
            parts,
            sub: None,
            x1,
            x2,
            dir,
            title,
            tint: false,
        };

        // Track when media becomes active (first 2xx / ACK). The RTP
        // rows are inserted at this point — between the last 2xx/ACK
        // and the first BYE/CANCEL — to show the media stream while
        // it's actually flowing, not after the call has been torn
        // down. The time stamp for the RTP row is the last 2xx/ACK
        // message's time offset (the moment media starts flowing),
        // not the BYE's time which is when media stops.
        let ack_or_2xx = (!m.method.is_empty() && m.method == "ACK")
            || (m.response_num >= 200 && m.response_num < 300);
        if ack_or_2xx {
            media_started = true;
            // Keep the LAST 2xx/ACK time, not the first: in a proxy
            // scenario the caller's 200 OK and the callee's 200 OK
            // arrive in between, and the ACK is what really opens
            // the media path. The RTP row therefore carries the time
            // of the ACK that started the stream.
            media_start_time = Some(rel_time.clone());
        }
        // Insert the RTP rows right before the first BYE/CANCEL after
        // media. Push them BEFORE the current SIP row so they
        // visually appear above the BYE in the timeline (matching
        // the sngrep / Wireshark layout where the media stream is
        // shown between setup and teardown, not after teardown).
        if media_started && !media_inserted && (m.method == "BYE" || m.method == "CANCEL") {
            let rtp_time = media_start_time.as_deref().unwrap_or(&rel_time);
            arrows.extend(rtp_arrows(
                rtp_time,
                rtp_a_pkts,
                rtp_a_codec.as_deref(),
                rtp_a_src,
                rtp_a_dst,
                rtp_b_pkts,
                rtp_b_codec.as_deref(),
                rtp_b_src,
                rtp_b_dst,
                actors.len(),
                &actor_idx,
            ));
            media_inserted = true;
        }
        // The SIP row goes in AFTER the RTP rows above, so the media
        // flow still sits between setup and teardown.
        arrows.push(sip_arrow);
    }
    if media_started && !media_inserted {
        // No teardown message (call was abandoned without BYE);
        // append the RTP rows after the last media-bearing message
        // and stamp them with that message's time offset.
        let last_offset_ms = messages
            .last()
            .map(|m| (m.calldate - t_min).num_milliseconds())
            .unwrap_or(0);
        let last_time = format!("+{:.1}s", last_offset_ms as f64 / 1000.0);
        arrows.extend(rtp_arrows(
            &last_time,
            rtp_a_pkts,
            rtp_a_codec.as_deref(),
            rtp_a_src,
            rtp_a_dst,
            rtp_b_pkts,
            rtp_b_codec.as_deref(),
            rtp_b_src,
            rtp_b_dst,
            actors.len(),
            &actor_idx,
        ));
    }

    let total = messages.len();
    let n_actors = actors.len();
    let svg = render_seq_svg(&arrows, &actors.list, &actors.roles);

    format!(
        "<h2>Call flow</h2>\
         <p class=\"muted small\">\
           {total} SIP messages across {n_actors} actor{s}, time top-to-bottom. \
           Outgoing solid blue arrows, incoming dashed amber arrows. \
           Boxes labelled <em>advertised</em> are media addresses from the SDP \
           connection line \u{2014} not separate signaling peers. A box \
           labelled <em>relay</em> is a further signaling peer the dialog \
           passed through, such as a proxy.\
         </p>\
         <div class=\"seq-diagram\">\
           {svg}\
         </div>",
        s = if n_actors == 1 { "" } else { "s" },
    )
}

/// The "admin" link in the detail page's topbar. Built by a helper
/// rather than inline in the `format!()` argument list: the outer
/// format!'s named arguments are not in scope inside a nested
/// `format!()` expression.
fn admin_link_html(base: &crate::paths::BasePath, is_admin: bool) -> String {
    if !is_admin {
        return String::new();
    }
    format!(
        r#"<a href="{}/admin/users" class="admin-link" title="Admin: manage users">admin</a>"#,
        base.as_str()
    )
}

/// Render the RTP stats panel — the per-leg ("A leg" / "B leg")
/// table with the most useful VoIPmonitor-derived quality metrics.
/// Returns "" when neither leg has any data (failed calls, early
/// hangups) so the section is omitted entirely.
fn render_rtp_stats(
    base_path: &str,
    cdr_id: u64,
    rtp_a: &cdr::RtpLeg,
    rtp_b: &cdr::RtpLeg,
    rtpmap: &[cdr::RtpmapEntry],
) -> String {
    fn dim_or_dash(v: &str) -> &str {
        if v.is_empty() { "<span class=\"muted\">—</span>" } else { v }
    }
    if !rtp_a.is_populated() && !rtp_b.is_populated() {
        return String::new();
    }
    // Sub-header line per leg showing the RTP-level source IP and the
    // other leg's source IP joined with a bidirectional arrow. VoIP-
    // monitor's `a_saddr` / `b_saddr` are the hosts that sent RTP in
    // each direction — they can differ from `sipcallerip` / `sipcalledip`
    // when media traverses a relay, which is the exact case where the
    // analyst most needs to see them.
    fn ip_subhead(leg: &cdr::RtpLeg) -> String {
        if leg.src_ip_str.is_empty() && leg.dst_ip_str.is_empty() {
            return String::from("<small class=\"muted\">no RTP endpoints</small>");
        }
        let src = html_escape(&leg.src_ip_str);
        let dst = html_escape(&leg.dst_ip_str);
        match (leg.src_ip_str.is_empty(), leg.dst_ip_str.is_empty()) {
            (true, false) => format!("<small>&rarr; {dst}</small>"),
            (false, true) => format!("<small>{src}</small>"),
            (false, false) => format!("<small>{src} &harr; {dst}</small>"),
            _ => unreachable!(),
        }
    }
    let mut out = String::from("<h2>RTP statistics</h2>");
    out.push_str(&format!(
        "<table class=\"cdrs rtp-stats\"><thead>\
         <tr><th>metric</th><th>A leg (caller)<br>{}</th>\
         <th>B leg (callee)<br>{}</th></tr>\
         </thead><tbody>",
        ip_subhead(rtp_a),
        ip_subhead(rtp_b),
    ));
    let row = |label: &str, a: &str, b: &str| -> String {
        format!(
            "<tr><th>{label}</th><td>{}</td><td>{}</td></tr>",
            dim_or_dash(a),
            dim_or_dash(b),
        )
    };
    // VoIPmonitor's "jitter" columns (a_avgjitter_mult10, a_maxjitter)
    // are interarrival times, not RFC 3550 smoothed jitter — explain
    // it via the `title` attribute so the label can stay short.
    // "Max packet gap" is renamed from "Max jitter" because the value
    // (typically tens or hundreds of ms during a burst-loss event) is
    // the worst single packet-to-packet gap, NOT sustained jitter —
    // and showing "Max jitter: 992 ms" next to MOS 4.5 contradicts the
    // operator's intuition. The cell is rendered with `.muted` class
    // to make it visually subordinate to the RTCP max jitter row below,
    // which carries the RFC 3550 smoothed value that actually maps to
    // Wireshark.
    let jitter_tooltip = "VoIPmonitor's avg/max \"jitter\" is the \
         average / worst packet-to-packet interarrival time, not RFC \
         3550 smoothed jitter. See \"RTCP max jitter\" for the RFC 3550 \
         estimate that matches Wireshark.";
    out.push_str(&row(
        "MOS LQO",
        &rtp_a.mos_str(),
        &rtp_b.mos_str(),
    ));
    out.push_str(&row(
        "Codec",
        if rtp_a.codec_name.is_empty() { "" } else { &rtp_a.codec_name },
        if rtp_b.codec_name.is_empty() { "" } else { &rtp_b.codec_name },
    ));
    out.push_str(&row(
        "Packetisation (ptime)",
        &rtp_a.ptime.map(|p| format!("{p} ms")).unwrap_or_default(),
        &rtp_b.ptime.map(|p| format!("{p} ms")).unwrap_or_default(),
    ));
    out.push_str(&row("Loss", &rtp_a.loss_str(), &rtp_b.loss_str()));
    out.push_str(&format!(
        "<tr><th title=\"{jt}\">Avg interarrival</th><td>{} ms</td><td>{} ms</td></tr>",
        rtp_a.avg_jitter_ms(),
        rtp_b.avg_jitter_ms(),
        jt = jitter_tooltip,
    ));
    // "Max packet gap" (VoIPmonitor's a_maxjitter) is rendered with
    // the muted class on the cells — it spikes during packet loss
    // (because the next packet arrives after the lost one would have)
    // and is NOT sustained jitter, so a value of 992 ms alongside
    // MOS 4.5 is normal, not alarming. The tooltip carries the full
    // explanation; the cell de-emphasis keeps the table from reading
    // as a quality failure at a glance.
    out.push_str(&format!(
        "<tr><th title=\"{jt}\">Max packet gap</th>\
         <td class=\"muted\" title=\"{jt}\">{} ms</td>\
         <td class=\"muted\" title=\"{jt}\">{} ms</td></tr>",
        rtp_a.max_jitter_ms(),
        rtp_b.max_jitter_ms(),
        jt = jitter_tooltip,
    ));
    out.push_str(&row(
        "Avg one-way delay",
        &format!("{} ms", rtp_a.delay_ms()),
        &format!("{} ms", rtp_b.delay_ms()),
    ));
    out.push_str(&row(
        "RTCP cumulative loss",
        &rtp_a.rtcp_loss.map(|n| n.to_string()).unwrap_or_default(),
        &rtp_b.rtcp_loss.map(|n| n.to_string()).unwrap_or_default(),
    ));
    // RTCP max jitter collapses VoIPmonitor's 65535 (u16 max) sentinel
    // for "no RTCP report received" — short calls, mid-stream SSRC
    // changes, and certain NAT pinholes that drop RTCP. The helper
    // returns "" for the sentinel so the cell renders as a muted
    // em-dash instead of an impossible "65535 ms" next to a clean
    // 0.4 ms on the other leg.
    out.push_str(&row(
        "RTCP max jitter",
        &rtp_a.rtcp_max_jitter_ms(),
        &rtp_b.rtcp_max_jitter_ms(),
    ));
    out.push_str("</tbody></table>");
    // Call audio player, one per leg.
    //
    // The audio comes from the on-disk pcap (same extraction the SIP
    // timeline and the RTP chart use), decoded from the leg's codec
    // into WAV. Only legs we can decode get a player — everything
    // else would be a button that always fails, so the row is omitted
    // entirely. If the pcap turns out to hold no decodable media
    // anyway, the endpoint 404s and the `onerror` handler hides the
    // player.
    out.push_str(&render_audio_players(
        base_path, cdr_id, rtp_a, rtp_b, rtpmap,
    ));
    // Footnote: explain where these come from. Analysts often want
    // to know "is this real-time or stored?" before trusting the
    // numbers — they ARE real-time (VoIPmonitor stores them when the
    // call ends) but they are aggregates, not per-second.
    out.push_str(
        "<p class=\"muted small\">RTP stats come from VoIPmonitor's \
         RTCP reports captured during the call. They are per-call \
         aggregates, not time-series — for a per-second view, pull \
         the pcap.</p>",
    );
    out
}

fn render_branches(branches: &[cdr::CdrNextBranch]) -> String {
    if branches.is_empty() {
        return String::new();
    }
    let items: Vec<String> = branches
        .iter()
        .map(|b| {
            let ts = b
                .calldate
                .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "?".to_string());
            let call_id = b.call_id.as_deref().unwrap_or("");
            let fbasename = b.fbasename.as_deref().unwrap_or("");
            format!(
                "<li><span class=\"muted small\">[{ts}]</span> \
                 call_id=<code>{ci}</code> \
                 {fb}</li>",
                ts = html_escape(&ts),
                ci = html_escape(call_id),
                fb = if fbasename.is_empty() {
                    String::new()
                } else {
                    format!(
                        "<span class=\"muted small\">В· fbasename=<code>{}</code></span>",
                        html_escape(fbasename)
                    )
                }
            )
        })
        .collect();
    format!(
        "<h2>Call legs (cdr_next_branches)</h2><ul class=\"branches\">{}</ul>",
        items.join("")
    )
}

/// Render the SIP message timeline as a collapsible list. Each row:
/// time, direction arrow, method (color-coded), response code, party
/// headers, full message body behind a `<details>` toggle.
///
/// We try to pair requests with their responses on the same row so an
/// analyst sees "INVITE → 200 OK" at a glance, with the raw request +
/// response stacked below in a `<pre>`. Unpaired responses (e.g. an
/// out-of-dialog BYE without a matching request) render as a single
/// row with no request block.
///
/// Render the MOS / jitter timeline chart panel — a server-
/// rendered container with a `<canvas>` and a tiny inline
/// `<script>` that fetches the chart data and draws it via
/// Chart.js. Lazy-loads Chart.js itself from a CDN on first
/// use so the chart's bytes don't block the rest of the page
/// on every detail view (the call flow + RTP stats panels
/// above render server-side and don't depend on JS).
///
/// The chart has two y-axes: jitter (ms) on the left, MOS
/// (1.0..=5.0) on the right. Per-direction (A→B, B→A)
/// rendered as two datasets so the operator can compare
/// upstream vs downstream behaviour at a glance — the
/// classic "is it the network or the codec?" question.
///
/// The JS body is held as a module-level const so the
/// format!() call only has to interpolate the one CDR ID,
/// not the whole script — easier to read in the source AND
/// dodges the `{` / `}` escaping mess of inlining JS in
/// format!().
/// The media timeline panel: the jitter / MOS chart, the voice
/// spectrogram drawn behind it, and the playback controls.
///
/// The JS body is held as a module-level const so the `format!()`
/// call only has to interpolate the CDR id and the base path — easier
/// to read in the source AND it dodges the `{` / `}` escaping mess of
/// inlining JS in `format!()`.
///
/// Three things share one clock here:
///
///   * the chart's x-axis — seconds from the first RTP packet of the
///     call (both legs are measured from that same zero);
///   * the spectrogram — the audio of one leg, placed at the second
///     that leg's media starts;
///   * the playback marker — where the running stream is right now.
///
/// Because the per-leg WAV is rendered in real time (its samples are
/// placed at their pcap arrival times, not concatenated), the marker's
/// position on the timeline is the second you are actually hearing.
const MEDIA_TIMELINE_JS: &str = r##"
(function() {
  const cdrId = __CDR_ID__;
  const basePath = '__BASE_PATH__';
  const canvas = document.getElementById('rtp-chart');
  const empty = document.getElementById('rtp-chart-empty');
  const playBtn = document.getElementById('media-play-all');
  const posLabel = document.getElementById('media-position');
  // The spectrogram band above the chart holds one row per leg, so
  // every stream is visible at the same time. Its height is computed
  // at runtime: the spectrogram rows and the jitter/MOS plot area all
  // end up exactly the same height, so the panel reads as equal lanes.
  let specBandPx = 150;
  // What the chart spends on the legend and the x axis. It does not
  // depend on the band, so it is measured once and reused.
  let chartOverheadPx = 0;

  // ---- shared state ------------------------------------------------
  let chart = null;
  // One spectrogram per leg: the image plus the timeline span it
  // covers. Both are drawn in the band above the chart, on the same
  // time axis.
  const specs = { a: null, b: null };
  // Endpoint of each leg, for the row label.
  const legLabels = { a: '', b: '' };
  // Playback position on the timeline, in seconds. null = not playing.
  let playheadSec = null;
  // Per-leg media span on the shared timeline.
  let timeline = { aStart: 0, bStart: 0, aEnd: 0, bEnd: 0, duration: 0 };
  let rafId = null;

  // ---- Web Audio: one clock for both legs ---------------------------
  //
  // Two <audio> elements are two independent media clocks and two
  // independent download streams: they start a few tens of
  // milliseconds apart and then drift, which is exactly the
  // "jitter" you hear when both legs play at once. Decoding both legs
  // into AudioBuffers and starting them at the SAME AudioContext
  // timestamp locks them together — one clock, no drift, and nothing
  // to re-buffer mid-call.
  let audioCtx = null;
  const buffers = { a: null, b: null };
  const bufferPromises = { a: null, b: null };
  let sources = [];
  let usingWebAudio = false;
  let playStartCtxTime = 0;  // ctx.currentTime when playback started
  let playEndCtxTime = 0;    // ctx.currentTime when the last buffer ends
  let playLegs = [];         // the legs that are playing
  let playBusy = false;      // a load/play is in flight

  function audioContext() {
    if (audioCtx) return audioCtx;
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return null;
    try {
      audioCtx = new Ctx();
    } catch (e) {
      audioCtx = null;
    }
    return audioCtx;
  }

  // Fetch + decode one leg's WAV. Cached: the spectrogram and the
  // player need the same samples, and the in-flight promise is shared
  // so a play click during the spectrogram load does not start a
  // second download of the same file.
  function legBuffer(leg) {
    if (buffers[leg]) return Promise.resolve(buffers[leg]);
    if (bufferPromises[leg]) return bufferPromises[leg];
    bufferPromises[leg] = (async function() {
      const url = basePath + '/cdr/' + cdrId + '/audio.wav?leg=' + leg;
      let raw = null;
      try {
        const res = await fetch(url);
        if (!res.ok) return null;
        raw = await res.arrayBuffer();
      } catch (e) {
        return null;
      }
      const ctx = audioContext();
      if (!ctx) return null;
      let audio = null;
      try {
        audio = await ctx.decodeAudioData(raw);
      } catch (e) {
        return null;
      }
      buffers[leg] = audio;
      return audio;
    })();
    return bufferPromises[leg];
  }

  function audioFor(leg) {
    return document.querySelector('.rtp-audio audio[src*="leg=' + leg + '"]');
  }
  function legs() {
    const out = [];
    ['a', 'b'].forEach(function(leg) {
      const el = audioFor(leg);
      if (el) {
        out.push({
          leg: leg,
          el: el,
          start: leg === 'a' ? timeline.aStart : timeline.bStart
        });
      }
    });
    return out;
  }
  function fmtSec(sec) {
    const s = Math.max(0, sec);
    const m = Math.floor(s / 60);
    const r = s - m * 60;
    return (m < 10 ? '0' : '') + m + ':' + (r < 10 ? '0' : '') + r.toFixed(1);
  }
  // A short clock for the span labels: "0:09.3".
  function fmtClock(sec) {
    const s = Math.max(0, sec);
    const m = Math.floor(s / 60);
    const r = s - m * 60;
    return m + ':' + (r < 10 ? '0' : '') + r.toFixed(1);
  }
  // Where a leg actually carried RTP, on the shared timeline. The two
  // legs of a call routinely cover different stretches of it — one
  // side answers late, one side hangs up first.
  function legSpan(leg) {
    const start = leg === 'a' ? timeline.aStart : timeline.bStart;
    const end = leg === 'a' ? timeline.aEnd : timeline.bEnd;
    if (!end || end <= start) return null;
    return { start: start, end: end };
  }
  // A one-line summary of both legs' RTP spans. This is the answer to
  // "how long did each side actually send media for?".
  function updateSummary() {
    const el = document.getElementById('media-summary');
    if (!el) return;
    const parts = [];
    ['a', 'b'].forEach(function(leg) {
      const span = legSpan(leg);
      if (!span) return;
      parts.push(leg.toUpperCase() + ' RTP ' + fmtClock(span.start) +
        '→' + fmtClock(span.end) + ' (' +
        (span.end - span.start).toFixed(1) + ' s)');
    });
    el.textContent = parts.length ? parts.join(' · ') : '';
  }
  function redraw() {
    if (!chart) return;
    if (typeof chart.draw === 'function') chart.draw();
    else if (typeof chart.render === 'function') chart.render();
  }

  // ---- FFT (iterative radix-2, in place) ---------------------------
  function fft(re, im) {
    const n = re.length;
    for (let i = 1, j = 0; i < n; i++) {
      let bit = n >> 1;
      for (; j & bit; bit >>= 1) j ^= bit;
      j ^= bit;
      if (i < j) {
        const tr = re[i]; re[i] = re[j]; re[j] = tr;
        const ti = im[i]; im[i] = im[j]; im[j] = ti;
      }
    }
    for (let len = 2; len <= n; len <<= 1) {
      const ang = -2 * Math.PI / len;
      const wr = Math.cos(ang), wi = Math.sin(ang);
      const half = len >> 1;
      for (let i = 0; i < n; i += len) {
        let curR = 1, curI = 0;
        for (let k = 0; k < half; k++) {
          const ur = re[i + k], ui = im[i + k];
          const vr = re[i + k + half] * curR - im[i + k + half] * curI;
          const vi = re[i + k + half] * curI + im[i + k + half] * curR;
          re[i + k] = ur + vr; im[i + k] = ui + vi;
          re[i + k + half] = ur - vr; im[i + k + half] = ui - vi;
          const nr = curR * wr - curI * wi;
          curI = curR * wi + curI * wr;
          curR = nr;
        }
      }
    }
  }

  // ---- colour ramp -------------------------------------------------
  function ramp(t) {
    const stops = [
      [0.00, [8, 12, 40]],
      [0.25, [22, 74, 140]],
      [0.50, [32, 160, 160]],
      [0.75, [150, 200, 60]],
      [1.00, [255, 235, 90]]
    ];
    for (let i = 0; i < stops.length - 1; i++) {
      const a = stops[i], b = stops[i + 1];
      if (t <= b[0]) {
        const u = (t - a[0]) / (b[0] - a[0]);
        return [
          Math.round(a[1][0] + (b[1][0] - a[1][0]) * u),
          Math.round(a[1][1] + (b[1][1] - a[1][1]) * u),
          Math.round(a[1][2] + (b[1][2] - a[1][2]) * u)
        ];
      }
    }
    return stops[stops.length - 1][1];
  }

  // ---- spectrogram -------------------------------------------------
  // Short-time Fourier transform of the leg's audio, drawn on a
  // logarithmic frequency axis (row 0 = the top of the band). The
  // result is an offscreen canvas that the chart plugin paints behind
  // the jitter / MOS lines.
  function buildSpectrogram(audioBuffer, outW, outH) {
    const samples = audioBuffer.getChannelData(0);
    const rate = audioBuffer.sampleRate;
    const N = 512;
    const hop = N >> 1;
    if (!samples || samples.length < N) return null;

    const win = new Float32Array(N);
    for (let i = 0; i < N; i++) {
      win[i] = 0.5 * (1 - Math.cos(2 * Math.PI * i / (N - 1)));
    }
    const frames = Math.floor((samples.length - N) / hop) + 1;
    const binHz = rate / N;
    const fMin = 100;
    const fMax = Math.min(4000, rate / 2);

    // Row -> FFT bin range. Row 0 is the top of the picture, i.e. the
    // highest frequency.
    const rowLo = new Int32Array(outH);
    const rowHi = new Int32Array(outH);
    for (let y = 0; y < outH; y++) {
      const fHi = fMax * Math.pow(fMin / fMax, y / outH);
      const fLo = fMax * Math.pow(fMin / fMax, (y + 1) / outH);
      rowLo[y] = Math.max(1, Math.floor(fLo / binHz));
      rowHi[y] = Math.max(rowLo[y], Math.min((N / 2) - 1, Math.ceil(fHi / binHz)));
    }

    const grid = new Float32Array(frames * outH);
    const re = new Float32Array(N);
    const im = new Float32Array(N);
    for (let f = 0; f < frames; f++) {
      const off = f * hop;
      for (let i = 0; i < N; i++) {
        re[i] = samples[off + i] * win[i];
        im[i] = 0;
      }
      fft(re, im);
      for (let y = 0; y < outH; y++) {
        let m = 0;
        const lo = rowLo[y], hi = rowHi[y];
        for (let b = lo; b <= hi; b++) {
          const mag = re[b] * re[b] + im[b] * im[b];
          if (mag > m) m = mag;
        }
        grid[f * outH + y] = m;
      }
    }

    // Collapse the frames onto the output columns (max over the frames
    // that fall into a column) and find the peak for normalisation.
    const out = new Float32Array(outW * outH);
    let peak = 0;
    for (let x = 0; x < outW; x++) {
      const f0 = Math.floor(x * frames / outW);
      const f1 = Math.max(f0 + 1, Math.floor((x + 1) * frames / outW));
      for (let y = 0; y < outH; y++) {
        let m = 0;
        for (let f = f0; f < f1 && f < frames; f++) {
          const v = grid[f * outH + y];
          if (v > m) m = v;
        }
        out[x * outH + y] = m;
        if (m > peak) peak = m;
      }
    }
    if (peak <= 0) return null;

    const img = document.createElement('canvas');
    img.width = outW;
    img.height = outH;
    const ictx = img.getContext('2d');
    const idata = ictx.createImageData(outW, outH);
    for (let x = 0; x < outW; x++) {
      for (let y = 0; y < outH; y++) {
        const v = out[x * outH + y] / peak;
        const db = 20 * Math.log10(v + 1e-6);
        // -70 dB .. 0 dB
        const t = Math.max(0, Math.min(1, (db + 70) / 70));
        const c = ramp(t);
        const idx = (y * outW + x) * 4;
        idata.data[idx] = c[0];
        idata.data[idx + 1] = c[1];
        idata.data[idx + 2] = c[2];
        idata.data[idx + 3] = 255;
      }
    }
    ictx.putImageData(idata, 0, 0);
    return img;
  }

  async function loadSpectrogram(leg) {
    const audio = await legBuffer(leg);
    if (!audio) return null;
    const img = buildSpectrogram(audio, 1000, specImageHeight());
    if (!img) return null;
    // The WAV is rendered against the call's time zero, so the image
    // starts at 0 and covers the whole call span -- including the
    // silence before this leg's first packet. That is what lines the
    // two rows up with each other.
    const span = timeline.duration > 0
      ? Math.min(audio.duration, timeline.duration)
      : audio.duration;
    const spec = { canvas: img, startSec: 0, endSec: span, audio: audio, h: specImageHeight() };
    specs[leg] = spec;
    return spec;
  }

  // ---- spectrogram band ---------------------------------------------
  // The band sits ABOVE the chart's plot area -- the chart reserves
  // the space with `layout.padding.top` -- and holds one row per leg.
  // Every row is drawn with the chart's own x scale, so the same
  // second sits at the same x in each row and the legs can be
  // compared directly.
  function specRows() {
    const ls = legs();
    if (!ls.length) return [];
    const top = 3;
    const bottom = specBandPx - 3;
    const gap = 5;
    const h = (bottom - top - gap * (ls.length - 1)) / ls.length;
    return ls.map(function(l, i) {
      return {
        leg: l.leg,
        y0: top + i * (h + gap),
        y1: top + i * (h + gap) + h,
        ip: legLabels[l.leg] || ''
      };
    });
  }

  function drawSpecBand(c) {
    if (!c.scales.x) return;
    const rows = specRows();
    if (!rows.length) return;
    const ctx = c.ctx;
    const area = c.chartArea;
    rows.forEach(function(row) {
      ctx.save();
      // Row background, so a leg without decodable media still reads
      // as an empty lane instead of disappearing.
      ctx.fillStyle = 'rgba(255,255,255,0.035)';
      ctx.fillRect(area.left, row.y0, area.right - area.left, row.y1 - row.y0);
      const spec = specs[row.leg];
      if (spec) {
        const x0 = c.scales.x.getPixelForValue(spec.startSec);
        const x1 = c.scales.x.getPixelForValue(spec.endSec);
        if (x1 > x0) {
          ctx.globalAlpha = 0.90;
          ctx.imageSmoothingEnabled = true;
          ctx.drawImage(spec.canvas, x0, row.y0, x1 - x0, row.y1 - row.y0);
        }
      }
      ctx.restore();

      // The leg's own RTP span, marked with a bracket along the
      // bottom edge of the row. The spectrogram image covers the
      // whole call span (the WAV carries the leading silence), so
      // without the bracket there is no way to tell "this leg was
      // silent here" from "this leg had no media at all here".
      const span = legSpan(row.leg);
      if (span) {
        const xs = c.scales.x.getPixelForValue(span.start);
        const xe = c.scales.x.getPixelForValue(span.end);
        if (xe > xs) {
          ctx.save();
          ctx.strokeStyle = 'rgba(230,233,239,0.8)';
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.moveTo(xs, row.y1 - 1);
          ctx.lineTo(xe, row.y1 - 1);
          ctx.moveTo(xs, row.y1 - 6);
          ctx.lineTo(xs, row.y1 - 1);
          ctx.moveTo(xe, row.y1 - 6);
          ctx.lineTo(xe, row.y1 - 1);
          ctx.stroke();
          ctx.restore();
        }
      }

      // The leg label, on a small dark plate so it stays readable
      // over the spectrogram.
      const text = row.leg.toUpperCase() + (row.ip ? ' · ' + row.ip : '');
      ctx.save();
      ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
      ctx.textBaseline = 'middle';
      const w = ctx.measureText(text).width;
      ctx.fillStyle = 'rgba(0,0,0,0.55)';
      ctx.fillRect(area.left + 3, row.y0 + 3, w + 8, 15);
      ctx.fillStyle = '#e6e9ef';
      ctx.fillText(text, area.left + 7, row.y0 + 11);
      ctx.restore();
    });
  }

  // ---- equal-height layout -------------------------------------------
  // The canvas carries three lanes: the A spectrogram row, the B
  // spectrogram row and the jitter/MOS plot area. They must all be the
  // same height. The band above the plot area holds the n spectrogram
  // rows, so with P the band height, Q the plot height, H the canvas
  // height and C the legend + x-axis overhead:
  //
  //     (P - 6 - 5*(n-1)) / n  ==  Q          (the rows fill the band)
  //     Q                     ==  H - P - C   (what is left of the canvas)
  //
  // Solving for P gives the band height, and the chart reserves it with
  // layout.padding.top.
  function syncBandHeight() {
    if (!chart) return;
    const H = chart.canvas.clientHeight;
    if (!H) return;
    const n = Math.max(1, legs().length);
    if (!chartOverheadPx && chart.chartArea) {
      // The legend and the x axis do not move when the band grows, so
      // one measurement is enough.
      chartOverheadPx = Math.max(0, H - chart.options.layout.padding.top - chart.chartArea.height);
    }
    const P = Math.max(80, Math.round(
      (n * (H - chartOverheadPx) + 6 + 5 * (n - 1)) / (n + 1)));
    if (P === specBandPx && chart.options.layout.padding.top === P) return;
    specBandPx = P;
    chart.options.layout.padding.top = P;
    chart.update('none');
  }

  // The spectrogram image is stretched into its row, so a row that
  // changed size a lot gets a sharper image.
  function specImageHeight() {
    const rows = specRows();
    if (!rows.length) return 160;
    const rowH = rows[0].y1 - rows[0].y0;
    return Math.min(420, Math.max(120, Math.round(rowH * 2)));
  }

  function respecIfNeeded() {
    const target = specImageHeight();
    ['a', 'b'].forEach(function(leg) {
      const s = specs[leg];
      if (!s || !s.audio) return;
      if (s.h && Math.abs(s.h - target) <= Math.max(24, target * 0.2)) return;
      const img = buildSpectrogram(s.audio, 1000, target);
      if (!img) return;
      s.canvas = img;
      s.h = target;
    });
  }

  let syncPending = false;
  function scheduleSync() {
    if (syncPending) return;
    syncPending = true;
    requestAnimationFrame(function() {
      syncPending = false;
      const before = specBandPx;
      syncBandHeight();
      if (specBandPx !== before) respecIfNeeded();
      redraw();
    });
  }

  // ---- chart overlay plugin ----------------------------------------
  // Draws the spectrogram band (beforeDatasetsDraw) and the playback
  // marker on top of it (afterDatasetsDraw).
  const overlayPlugin = {
    id: 'vmMediaOverlay',
    beforeDatasetsDraw: function(c) {
      drawSpecBand(c);
    },
    afterDatasetsDraw: function(c) {
      if (playheadSec === null || !c.scales.x) return;
      const area = c.chartArea;
      const px = c.scales.x.getPixelForValue(playheadSec);
      if (px < area.left - 2 || px > area.right + 2) return;
      const ctx = c.ctx;
      ctx.save();
      ctx.strokeStyle = '#f472b6';
      ctx.lineWidth = 2;
      ctx.beginPath();
      // From the top of the spectrogram band down through the curves.
      ctx.moveTo(px, 0);
      ctx.lineTo(px, area.bottom);
      ctx.stroke();
      ctx.restore();
    }
  };

  // ---- playback ----------------------------------------------------
  function activeLeg() {
    const ls = legs();
    for (let i = 0; i < ls.length; i++) {
      if (!ls[i].el.paused && !ls[i].el.ended) return ls[i];
    }
    return null;
  }

  // "A+B legs" when both play, "A leg" for one.
  function playLegsLabel() {
    if (playLegs.length > 1) return 'A+B legs';
    if (playLegs.length === 1) return playLegs[0].toUpperCase() + ' leg';
    return '';
  }

  // One animation loop at most: `rafId` is cleared at the top of
  // `tick()` and re-armed only while something is actually playing,
  // so the page never keeps a requestAnimationFrame alive for nothing.
  function scheduleTick() {
    if (rafId === null) rafId = requestAnimationFrame(tick);
  }

  function tick() {
    rafId = null;
    // The Web Audio path: the position comes from the audio clock
    // itself, so the marker on the timeline is the sample you are
    // hearing — not an estimate from a media element.
    if (usingWebAudio && audioCtx) {
      const now = audioCtx.currentTime;
      if (now >= playEndCtxTime) {
        finishPlayback();
        return;
      }
      playheadSec = Math.max(0, now - playStartCtxTime);
      if (posLabel) {
        posLabel.textContent = fmtSec(playheadSec) + ' · ' + playLegsLabel();
      }
      redraw();
      scheduleTick();
      return;
    }
    const act = activeLeg();
    if (act) {
      // Both legs' WAVs start at the call's time zero, so the
      // element's current time IS the call time — no per-leg offset
      // any more.
      playheadSec = act.el.currentTime;
      if (posLabel) {
        posLabel.textContent = fmtSec(playheadSec) + ' · ' +
          act.leg.toUpperCase() + ' leg';
      }
      redraw();
      scheduleTick();
      return;
    }
    // Nothing is playing any more. The stream may have ended on its
    // own — put the button back.
    if (playBtn && playBtn.classList.contains('playing')) {
      playBtn.textContent = '▶ Play all streams';
      playBtn.classList.remove('playing');
    }
  }

  // The stream reached its end on its own: park the marker at the end
  // and release the audio context's sources.
  function finishPlayback() {
    playheadSec = Math.max(0, playEndCtxTime - playStartCtxTime);
    const label = playLegsLabel();
    stopWebAudio();
    if (posLabel) {
      posLabel.textContent = fmtSec(playheadSec) + (label ? ' · ' + label : '');
    }
    if (playBtn) {
      playBtn.textContent = '▶ Play all streams';
      playBtn.classList.remove('playing');
    }
    redraw();
  }

  function stopWebAudio() {
    for (let i = 0; i < sources.length; i++) {
      try { sources[i].stop(); } catch (e) {}
      try { sources[i].disconnect(); } catch (e) {}
    }
    sources = [];
    usingWebAudio = false;
    playLegs = [];
    // Park the audio context — an idle one still wakes the CPU for
    // its output device.
    if (audioCtx && audioCtx.state === 'running') {
      try { audioCtx.suspend(); } catch (e) {}
    }
  }

  // Start both legs on one audio clock. Returns false when the Web
  // Audio API is unavailable or nothing could be decoded — the caller
  // then falls back to the plain <audio> elements.
  async function startWebAudio() {
    const ctx = audioContext();
    if (!ctx) return false;
    // The resume has to happen inside the click's gesture, so it is
    // called before the first await below.
    if (ctx.state === 'suspended') {
      try { await ctx.resume(); } catch (e) { return false; }
    }
    const ls = legs();
    const ready = [];
    for (let i = 0; i < ls.length; i++) {
      const buf = await legBuffer(ls[i].leg);
      if (buf) ready.push({ leg: ls[i].leg, buffer: buf });
    }
    if (!ready.length) return false;
    // Both legs start at the SAME audio-clock timestamp. That single
    // number is what removes the drift between them.
    const t0 = ctx.currentTime + 0.06;
    let end = t0;
    for (let i = 0; i < ready.length; i++) {
      const src = ctx.createBufferSource();
      src.buffer = ready[i].buffer;
      src.connect(ctx.destination);
      src.start(t0);
      sources.push(src);
      end = Math.max(end, t0 + ready[i].buffer.duration);
    }
    playStartCtxTime = t0;
    playEndCtxTime = end;
    playLegs = ready.map(function(r) { return r.leg; });
    usingWebAudio = true;
    return true;
  }

  function stopAll(resetTime) {
    if (usingWebAudio) stopWebAudio();
    legs().forEach(function(l) {
      l.el.pause();
      if (resetTime) {
        try { l.el.currentTime = 0; } catch (e) {}
      }
    });
    playheadSec = null;
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    if (posLabel) posLabel.textContent = '—';
    if (playBtn) {
      playBtn.textContent = '▶ Play all streams';
      playBtn.classList.remove('playing');
      playBtn.disabled = false;
    }
    redraw();
  }

  async function togglePlayAll() {
    if (playBusy) return;
    const ls = legs();
    if (!ls.length) return;
    if (usingWebAudio || activeLeg()) {
      stopAll(true);
      return;
    }
    playBusy = true;
    if (playBtn) {
      playBtn.disabled = true;
      playBtn.textContent = '⏳ Loading audio…';
    }
    let started = false;
    try {
      started = await startWebAudio();
    } catch (e) {
      started = false;
    }
    playBusy = false;
    if (playBtn) playBtn.disabled = false;
    if (started) {
      if (playBtn) {
        playBtn.textContent = '■ Stop all streams';
        playBtn.classList.add('playing');
      }
      scheduleTick();
      return;
    }
    // Fallback for a browser without the Web Audio API: the two
    // <audio> elements. Slightly less tight, but it plays.
    ls.forEach(function(l) {
      try { l.el.currentTime = 0; } catch (e) {}
      const p = l.el.play();
      if (p && p.catch) p.catch(function() {});
    });
    if (playBtn) {
      playBtn.textContent = '■ Stop all streams';
      playBtn.classList.add('playing');
    }
    scheduleTick();
  }

  // ---- chart -------------------------------------------------------
  function loadChartJs() {
    return new Promise(function(resolve, reject) {
      if (window.Chart) return resolve();
      const s = document.createElement('script');
      s.src = 'https://cdn.jsdelivr.net/npm/chart.js@4';
      s.onload = resolve;
      s.onerror = reject;
      document.head.appendChild(s);
    });
  }
  function bucketSeries(buckets, key) {
    return buckets.map(function(b) {
      return { x: b.time_offset_secs, y: b[key] };
    });
  }

  // The playback controls are wired right away, not after the chart
  // arrives: they must work even when the chart itself fails to load
  // (a missing pcap, a CDN hiccup). The per-leg start offsets come
  // with the chart data and only refine where the marker sits.
  function wirePlayback() {
    if (playBtn) {
      playBtn.addEventListener('click', togglePlayAll);
    }
    legs().forEach(function(l) {
      ['play', 'pause', 'ended', 'seeked'].forEach(function(ev) {
        l.el.addEventListener(ev, scheduleTick);
      });
      l.el.addEventListener('timeupdate', scheduleTick);
    });
  }

  // ---- expand / quality panel --------------------------------------
  // The "Expand" button gives the chart more room and reveals a
  // compact per-leg quality breakdown (MOS, jitter, loss, delay) —
  // the numbers the RTP statistics table lists, drawn so the two legs
  // can be compared at a glance.
  const expandBtn = document.getElementById('media-expand');
  const chartContainer = document.getElementById('rtp-chart-container');
  const qualityPanel = document.getElementById('quality-panel');
  const qualityCanvas = document.getElementById('quality-chart');

  function qualityData() {
    const raw = document.getElementById('rtp-quality');
    if (!raw) return null;
    try {
      return JSON.parse(raw.textContent);
    } catch (e) {
      return null;
    }
  }

  function drawQualityChart() {
    if (!qualityCanvas) return;
    const data = qualityData();
    if (!data) return;
    const ctx = qualityCanvas.getContext('2d');
    if (!ctx) return;
    const dpr = window.devicePixelRatio || 1;
    const w = qualityCanvas.clientWidth || 640;
    const h = qualityCanvas.clientHeight || 260;
    qualityCanvas.width = Math.round(w * dpr);
    qualityCanvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const metrics = [
      { key: 'mos', label: 'MOS LQO', unit: '', max: 5, fmt: function(v) { return v.toFixed(1); } },
      { key: 'jitter', label: 'Avg interarrival', unit: ' ms', fmt: function(v) { return v.toFixed(1); } },
      { key: 'rtcp_jitter', label: 'RTCP max jitter', unit: ' ms', fmt: function(v) { return v.toFixed(0); } },
      { key: 'loss', label: 'Loss', unit: ' %', fmt: function(v) { return (v * 100).toFixed(1); } },
      { key: 'delay', label: 'Avg one-way delay', unit: ' ms', fmt: function(v) { return v.toFixed(0); } }
    ];
    const labelW = 132;
    const valueW = 62;
    const barW = Math.max(40, w - labelW - valueW);
    const legendH = 18;
    const rowH = Math.max(38, Math.floor((h - legendH) / metrics.length));

    // Legend: which colour is which leg.
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = '#60a5fa';
    ctx.fillRect(4, 4, 10, 10);
    ctx.fillStyle = '#e6e9ef';
    ctx.fillText('A leg', 20, 9);
    ctx.fillStyle = '#fbbf24';
    ctx.fillRect(74, 4, 10, 10);
    ctx.fillStyle = '#e6e9ef';
    ctx.fillText('B leg', 90, 9);

    metrics.forEach(function(m, i) {
      const a = data.a ? data.a[m.key] : null;
      const b = data.b ? data.b[m.key] : null;
      const top = legendH + i * rowH;
      ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = '#9aa3b2';
      ctx.fillText(m.label, 4, top + 12);

      // Each metric gets its own scale, so a 300 ms delay does not
      // flatten a 0.4 ms jitter bar into nothing.
      const peak = m.max || Math.max(a || 0, b || 0, 0.0001);
      const rows = [
        { v: a, color: '#60a5fa', y: top + 2 },
        { v: b, color: '#fbbf24', y: top + 18 }
      ];
      rows.forEach(function(r) {
        ctx.fillStyle = 'rgba(255,255,255,0.06)';
        ctx.fillRect(labelW, r.y, barW, 13);
        if (r.v === null || r.v === undefined) {
          ctx.fillStyle = '#5b6472';
          ctx.fillText('—', labelW + 5, r.y + 7);
          return;
        }
        const frac = Math.max(0, Math.min(1, r.v / peak));
        ctx.fillStyle = r.color;
        ctx.fillRect(labelW, r.y, Math.max(2, barW * frac), 13);
        ctx.fillStyle = '#e6e9ef';
        ctx.fillText(m.fmt(r.v) + (m.unit || ''), labelW + barW + 6, r.y + 7);
      });
      // The scale's top value, so a bar's length means something.
      ctx.fillStyle = '#5b6472';
      ctx.fillText(m.max ? String(m.max) : peak.toFixed(peak < 10 ? 1 : 0), labelW + barW - 18, top + 12);
    });
  }

  function toggleExpand() {
    if (!chartContainer) return;
    const expanded = chartContainer.classList.toggle('expanded');
    if (qualityPanel) qualityPanel.hidden = !expanded;
    if (expandBtn) {
      expandBtn.textContent = expanded ? '⤡ Collapse' : '⤢ Expand';
      expandBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    }
    if (expanded) drawQualityChart();
    // The canvas has to be re-measured after the container changed.
    if (chart && typeof chart.resize === 'function') chart.resize();
    scheduleSync();
  }

  if (expandBtn) expandBtn.addEventListener('click', toggleExpand);
  window.addEventListener('resize', function() {
    if (qualityPanel && !qualityPanel.hidden) drawQualityChart();
    scheduleSync();
  });

  wirePlayback();

  loadChartJs()
    .then(function() { return fetch(basePath + '/cdr/' + cdrId + '/rtp-chart.json'); })
    .then(function(r) { return r.ok ? r.json() : null; })
    .then(function(data) {
      if (!data) {
        canvas.hidden = true;
        empty.hidden = false;
        empty.textContent = 'Chart load failed — see browser console.';
        return;
      }
      timeline.aStart = data.a_start_secs || 0;
      timeline.bStart = data.b_start_secs || 0;
      timeline.aEnd = data.a_end_secs || 0;
      timeline.bEnd = data.b_end_secs || 0;
      timeline.duration = data.duration_secs || 0;
      updateSummary();

      chart = new Chart(canvas, {
        type: 'line',
        data: {
          datasets: [
            {
              label: 'Jitter A->B (ms)',
              data: bucketSeries(data.a_to_b, 'jitter_ms'),
              borderColor: '#60a5fa',
              backgroundColor: 'rgba(96,165,250,0.1)',
              yAxisID: 'y',
              tension: 0.2,
              pointRadius: 0,
            },
            {
              label: 'Jitter B->A (ms)',
              data: bucketSeries(data.b_to_a, 'jitter_ms'),
              borderColor: '#fbbf24',
              backgroundColor: 'rgba(251,191,36,0.1)',
              yAxisID: 'y',
              borderDash: [4, 3],
              tension: 0.2,
              pointRadius: 0,
            },
            {
              label: 'MOS A->B',
              data: bucketSeries(data.a_to_b, 'mos'),
              borderColor: '#a3e635',
              yAxisID: 'y1',
              borderDash: [4, 3],
              tension: 0.2,
              pointRadius: 0,
            },
            {
              label: 'MOS B->A',
              data: bucketSeries(data.b_to_a, 'mos'),
              borderColor: '#a3e635',
              yAxisID: 'y1',
              tension: 0.2,
              pointRadius: 0,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          interaction: { mode: 'index', intersect: false },
          // The chart's own background must stay transparent so the
          // spectrogram band shows through.
          backgroundColor: 'rgba(0,0,0,0)',
          // Reserve the top of the canvas for the spectrogram band.
          // The band and the plot area then share one x scale. The
          // height is corrected right after the chart is built, so the
          // rows and the plot area come out the same height.
          layout: { padding: { top: 150 } },
          scales: {
            x: {
              type: 'linear',
              // One fixed axis for the curves and for every
              // spectrogram row: 0 is the first RTP packet of the
              // call, the end is the end of the media.
              min: 0,
              max: Math.max(timeline.duration, 1),
              title: { display: true, text: 'time (s from first RTP packet)' },
            },
            y: {
              position: 'left',
              title: { display: true, text: 'jitter (ms)' },
              beginAtZero: true,
            },
            y1: {
              position: 'right',
              title: { display: true, text: 'MOS LQO' },
              min: 1,
              max: 5,
              grid: { drawOnChartArea: false },
            },
          },
          plugins: {
            // At the bottom: the top of the canvas belongs to the
            // spectrogram band.
            legend: { position: 'bottom', labels: { color: '#e6e9ef' } },
            tooltip: {
              callbacks: {
                title: function(items) {
                  const t = items[0].parsed.x;
                  return '+' + t.toFixed(1) + 's';
                },
              },
            },
          },
        },
        plugins: [overlayPlugin],
      });
      // The spectrogram rows and the plot area must be the same
      // height -- fix the layout before the first paint.
      syncBandHeight();

      if (!data.a_to_b.length && !data.b_to_a.length) {
        canvas.hidden = true;
        empty.hidden = false;
      }

      // One spectrogram row per leg — both legs are loaded and drawn
      // on the same time axis, so the streams can be compared second
      // by second.
      legLabels.a = data.a_leg_label || '';
      legLabels.b = data.b_leg_label || '';
      ['a', 'b'].forEach(function(leg) {
        if (!audioFor(leg)) return;
        loadSpectrogram(leg).then(function(img) {
          if (img) redraw();
        });
      });
    })
    .catch(function(e) {
      console.warn('media timeline load failed', e);
      canvas.hidden = true;
      empty.hidden = false;
      empty.textContent = 'Chart load failed — see browser console.';
    });
})();
"##;

/// Render the media timeline panel — the server-rendered container with
/// a `<canvas>`, the playback controls and a tiny inline `<script>`
/// that fetches the chart data and draws it via Chart.js. Lazy-loads
/// Chart.js itself from a CDN on first use so the chart's bytes don't
/// block the rest of the page on every detail view (the call flow +
/// RTP stats panels above render server-side and don't depend on JS).
///
/// The chart has two y-axes: jitter (ms) on the left, MOS (1.0..=5.0)
/// on the right. Per-direction (A→B, B→A) rendered as two datasets so
/// the operator can compare upstream vs downstream behaviour at a
/// glance — the classic "is it the network or the codec?" question.
///
/// Above the lines sits the voice spectrogram of every leg, one row
/// each on the same time axis, and a marker shows where the running
/// audio is.
/// The per-leg quality metrics as JSON, for the small "quality per
/// leg" bar chart in the expanded media panel.
///
/// Numbers are the real values (not the `*_mult10` / `*_mult1000`
/// integers the DB stores): MOS and jitter in ms, loss as a fraction
/// of the packets, delay in ms. A missing metric is `null` — the chart
/// draws a dash instead of a zero bar, so "not measured" never reads
/// as "measured as perfect".
fn quality_json(rtp: &cdr::RtpLeg) -> String {
    fn num(v: Option<f64>) -> String {
        match v {
            Some(x) => format!("{x}"),
            None => "null".into(),
        }
    }
    format!(
        "{{\"mos\":{},\"jitter\":{},\"rtcp_jitter\":{},\"loss\":{},\"delay\":{}}}",
        num(rtp.mos_lqo_mult10.map(|v| v as f64 / 10.0)),
        num(rtp.avg_jitter_mult10.map(|v| v as f64 / 10.0)),
        // 65535 is VoIPmonitor's "no RTCP report received" sentinel.
        num(rtp.rtcp_maxjitter.filter(|v| *v != 65535).map(|v| v as f64)),
        num(rtp.loss_perc_mult1000.map(|v| v as f64 / 1000.0)),
        num(rtp.delay_avg_mult100.map(|v| v as f64 / 100.0)),
    )
}

fn render_rtp_chart_panel(
    base_path: &str,
    cdr_id: u64,
    rtp_a: &cdr::RtpLeg,
    rtp_b: &cdr::RtpLeg,
    rtpmap: &[cdr::RtpmapEntry],
) -> String {
    let js = MEDIA_TIMELINE_JS
        .replace("__CDR_ID__", &cdr_id.to_string())
        .replace("__BASE_PATH__", base_path);
    // Only legs whose codec we can decode have playable audio —
    // everything else would be a control that always fails.
    fn wav_leg(rtp: &cdr::RtpLeg, rtpmap: &[cdr::RtpmapEntry]) -> bool {
        rtp.payload
            .map(|pt| cdr::wav::resolve_codec(pt as u8, rtpmap).is_some())
            .unwrap_or(false)
    }
    let has_a = wav_leg(rtp_a, rtpmap);
    let has_b = wav_leg(rtp_b, rtpmap);
    // No playable leg at all -> hide the button instead of showing a
    // control that could only ever fail.
    let play_hidden = if has_a || has_b { "" } else { " hidden" };

    // Download buttons: one per leg plus the combined stereo file
    // (leg A in the left channel, leg B in the right).
    let mut downloads = String::new();
    if has_a {
        downloads.push_str(&format!(
            "<a class=\"link-btn media-dl\" href=\"{base_path}/cdr/{cdr_id}/audio.wav?leg=a&amp;download=1\" \
             download=\"cdr-{cdr_id}-leg-a.wav\">⬇ A leg (.wav)</a>"
        ));
    }
    if has_b {
        downloads.push_str(&format!(
            "<a class=\"link-btn media-dl\" href=\"{base_path}/cdr/{cdr_id}/audio.wav?leg=b&amp;download=1\" \
             download=\"cdr-{cdr_id}-leg-b.wav\">⬇ B leg (.wav)</a>"
        ));
    }
    if has_a || has_b {
        downloads.push_str(&format!(
            "<a class=\"link-btn media-dl\" href=\"{base_path}/cdr/{cdr_id}/audio.wav?leg=both&amp;download=1\" \
             download=\"cdr-{cdr_id}-both-legs.wav\">⬇ Both legs (stereo .wav)</a>"
        ));
    }
    let downloads_html = if downloads.is_empty() {
        String::new()
    } else {
        format!("<span class=\"media-downloads\">{downloads}</span>")
    };

    // The per-leg quality chart only makes sense when VoIPmonitor
    // actually recorded quality numbers.
    let has_quality = rtp_a.is_populated() || rtp_b.is_populated();
    let expand_hidden = if has_quality { "" } else { " hidden" };
    let quality = format!(
        "{{\"a\":{},\"b\":{}}}",
        quality_json(rtp_a),
        quality_json(rtp_b)
    );

    format!(
        "<h2>Media timeline</h2>\
         <p class=\"muted small\">\
           Per-second jitter (RFC 3550 smoothed) and MOS estimate \
           computed from the on-disk RTP pcap. Fetched lazily — no \
           blocking cost on initial page load.\
         </p>\
         <div class=\"media-controls\">\
           <button type=\"button\" id=\"media-play-all\" class=\"button media-play\"{play_hidden}>\
             ▶ Play all streams\
           </button>\
           <span id=\"media-position\" class=\"muted small\">—</span>\
           <span id=\"media-summary\" class=\"muted small\"></span>\
           {downloads_html}\
           <button type=\"button\" id=\"media-expand\" class=\"link-btn\" \
                   aria-expanded=\"false\"{expand_hidden}>⤢ Expand</button>\
         </div>\
         <div class=\"rtp-chart-container\" id=\"rtp-chart-container\">\
           <canvas id=\"rtp-chart\" height=\"440\" aria-label=\"RTP jitter / MOS timeline\"></canvas>\
           <p id=\"rtp-chart-empty\" class=\"muted small\" hidden>\
             No RTP packets found in the on-disk pcap archive.\
           </p>\
         </div>\
         <div class=\"quality-panel\" id=\"quality-panel\" hidden>\
           <h3>Quality per leg</h3>\
           <canvas id=\"quality-chart\" height=\"260\" \
                   aria-label=\"MOS and jitter per leg\"></canvas>\
           <p class=\"muted small\">\
             VoIPmonitor's stored aggregates per leg. \"Avg interarrival\" \
             is the average packet-to-packet gap, not RFC 3550 smoothed \
             jitter — see \"RTCP max jitter\" for the RFC estimate that \
             matches Wireshark.\
           </p>\
         </div>\
         <p class=\"muted small media-hint\">\
           Above the chart: the voice spectrogram of every leg, one row each \
           (A on top, B below) on the same time axis — frequency on the \
           vertical axis, logarithmic scale. The bracket under a row marks \
           where that leg actually carried RTP; the pink line is the \
           playback position of the running stream.\
         </p>\
         <script type=\"application/json\" id=\"rtp-quality\">{quality}</script>\
         <script>{js}</script>",
        downloads_html = downloads_html,
        quality = quality,
        js = js,
    )
}

/// Render the SIP message timeline as a collapsible list. Each row:
fn render_sip_timeline(messages: &[cdr::SipMessage]) -> String {
    if messages.is_empty() {
        return String::new();
    }
    // The same actor list the call-flow diagram uses, so the hop
    // column can name the peers with the diagram's letters.
    let actors = seq_actors(messages);
    let mut out = String::from("<h2>SIP message flow</h2>");
    out.push_str(&format!(
        "<p class=\"muted small\">{} message{} (capped at 500)</p>",
        messages.len(),
        if messages.len() == 1 { "" } else { "s" }
    ));
    out.push_str("<table class=\"cdrs sip-timeline\"><thead><tr>");
    out.push_str("<th class=\"num\">time</th>");
    out.push_str("<th class=\"num\">dir</th>");
    out.push_str("<th>hop</th>");
    out.push_str("<th>method</th>");
    out.push_str("<th class=\"num\">code</th>");
    out.push_str("<th>from</th>");
    out.push_str("<th>to</th>");
    out.push_str("<th></th>");
    out.push_str("</tr></thead><tbody>");
    for m in messages {
        let ts = m.calldate.format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let method_class = sip_method_class(&m.method);
        let dir_arrow = if m.direction == "out" { "→" } else { "←" };
        let dir_class = if m.direction == "out" { "dir-out" } else { "dir-in" };
        let code_class = sip_code_class(m.response_num);
        let resp_display = if m.response_num == 0 {
            String::new()
        } else {
            format!("{}", m.response_num)
        };
        let resp_text = html_escape(&m.response_text);
        let from = html_escape(&m.from_num);
        let to = html_escape(&m.to_num);
        let src = html_escape(&m.src_ip_str);
        let dst = html_escape(&m.dst_ip_str);
        let content_type = html_escape(&m.content_type);
        // Raw body goes in its own <tr> with colspan=8 so it spans
        // the full table width instead of being squeezed into the
        // last column. The message row keeps only a compact toggle;
        // `toggleSipBody` reveals the sibling row. Rows are emitted
        // as a pair (message row, then body row) so `nextElementSibling`
        // from the toggle's <tr> lands on the right body.
        //
        // No toggle at all when there's nothing to show -- bare
        // CANCEL/ACK messages often have empty content and a dead
        // toggle is just noise.
        let toggle_html = if m.content.trim().is_empty() {
            String::new()
        } else {
            // The content type is often empty in VoIPmonitor's rows;
            // "raw SIP body (, 117 bytes)" reads like a bug, so the
            // type is only named when it is known.
            let bytes = m.content.len();
            let body_label = if m.content_type.trim().is_empty() {
                format!("raw SIP body ({bytes} bytes)")
            } else {
                format!("raw SIP body ({content_type}, {bytes} bytes)")
            };
            format!(
                "<button type=\"button\" class=\"sip-body-toggle\" \
                         aria-expanded=\"false\" \
                         onclick=\"toggleSipBody(this)\">\
                   {body_label}\
                 </button>",
            )
        };
        let body_html = if m.content.trim().is_empty() {
            String::new()
        } else {
            let content = html_escape(&m.content);
            format!(
                "<tr class=\"sip-body-row\" hidden>\
                   <td colspan=\"8\"><pre class=\"sip-body-pre\">{content}</pre></td>\
                 </tr>"
            )
        };
        // The hop -- which peers this message went between, in the
        // same A / B / C letters the call-flow diagram above uses.
        // Empty when one of the ends is not one of the actors.
        // A response row carries no method. Rendering the pill anyway
        // draws an empty rounded box -- it reads like a rendering
        // glitch -- so the cell stays empty for those rows.
        let method_cell = if m.method.is_empty() {
            String::new()
        } else {
            format!(
                "<span class=\"sip-method {method_class}\">{method}</span>",
                method = html_escape(&m.method),
            )
        };
        let hop = actors.hop(&m.src_ip_str, &m.dst_ip_str);
        let (hop_class, hop_display) = if hop.is_empty() {
            (" hop-none", "\u{2014}".to_string())
        } else {
            ("", hop)
        };
        out.push_str(&format!(
            "<tr class=\"sip-row\">\
               <td class=\"num small ts\">{ts}</td>\
               <td class=\"num {dir_class} dir-cell\">{dir_arrow}</td>\
               <td class=\"hop{hop_class}\" title=\"{hop_title}\">{hop_display}</td>\
               <td>{method_cell}</td>\
               <td class=\"num {code_class}\" title=\"{resp_text}\">{resp_display}</td>\
               <td>{from}<br><span class=\"muted small\">{src}</span></td>\
               <td>{to}<br><span class=\"muted small\">{dst}</span></td>\
               <td>{toggle_html}</td>\
             </tr>{body_html}",
            method_cell = method_cell,
            hop_title = format!("{src} \u{2192} {dst}"),
        ));
    }
    out.push_str("</tbody></table>");
    out
}

/// CSS class for the response-code cell — colors 1xx / 2xx / 3xx /
/// 4xx / 5xx / 6xx distinctly so a glance at the column tells you
/// which leg failed.
fn sip_code_class(code: u16) -> &'static str {
    match code {
        100..=199 => "sip-1xx",
        200..=299 => "sip-2xx",
        300..=399 => "sip-3xx",
        400..=499 => "sip-4xx",
        500..=599 => "sip-5xx",
        600..=699 => "sip-6xx",
        _ => "sip-other",
    }
}

/// CSS class for the method cell — INVITE / BYE / CANCEL are the
/// "lifecycle" methods that matter when triaging a failed call;
/// the rest are answered with a neutral colour.
fn sip_method_class(method: &str) -> &'static str {
    match method {
        "INVITE" => "sip-method-invite",
        "BYE" => "sip-method-bye",
        "CANCEL" => "sip-method-cancel",
        "ACK" => "sip-method-ack",
        "REGISTER" => "sip-method-register",
        "OPTIONS" => "sip-method-options",
        "NOTIFY" => "sip-method-notify",
        "SUBSCRIBE" => "sip-method-subscribe",
        "REFER" => "sip-method-refer",
        "UPDATE" => "sip-method-update",
        "PRACK" => "sip-method-prack",
        "MESSAGE" => "sip-method-message",
        "PUBLISH" => "sip-method-publish",
        "INFO" => "sip-method-info",
        _ => "sip-method-other",
    }
}

/// Minimal HTML escape — good enough for v0.1 since headers come from
/// trusted admin-configured SIP traffic, but use a real sanitizer if you
/// ever start rendering attacker-controlled data.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Cap for the POST `/cdr/export.csv` batch path (ids or filter).
/// Matches `BATCH_MAX` in `routes::pcap` so the operator's mental model
/// ("zip / csv of selected / all matching") has one consistent limit.
/// Both batch caps now read `CSV_EXPORT_LIMIT` from config — the
/// historical hard-coded 100 was a footgun: operators with `CSV_EXPORT_LIMIT=10000`
/// in `.env` got the streaming CSV right but the batch endpoint silently
/// truncated at 100, which is what the WARN log `cap=100` was telling us.
fn csv_batch_limit(state: &crate::state::AppState) -> usize {
    state.config.csv_export_limit
}

/// Request body for `POST /cdr/export.csv`. Mirrors `BatchPcapRequest`
/// shape — the JS frontend uses the same `{ids, filter}` JSON for both
/// the bulk pcap zip and the bulk CSV download buttons.
///
/// Exactly one of two modes:
///   * `ids`    — explicit list of CDR IDs (per-row selection in the
///                UI, persisted in the session cookie).
///   * `filter` — raw URL-encoded query string mirroring the CDR list
///                page's filter form. Resolved server-side to all
///                matching CDR IDs (capped at `CSV_BATCH_MAX`).
///
/// Both fields are optional but at least one must produce a non-empty
/// result, otherwise we 400.
#[derive(serde::Deserialize)]
pub struct BatchCsvRequest {
    #[serde(default)]
    pub ids: Vec<u64>,
    #[serde(default)]
    pub filter: Option<String>,
}

/// CSV header bytes — sent once at the top of every CSV response.
const CSV_HEADER: &[u8] =
    b"id,calldate,callend,duration,caller,called,last_sip,reason,reason_q850_cause,mos,id_sensor\n";

/// Build the streaming CSV `Response` from a `Vec<CdrSummary>` (already
/// resolved + in output order). The summaries are formatted into rows
/// on a worker task and pushed into the response body via an mpsc;
/// `format_csv_line` is the shared per-row formatter.
///
/// No timeout here: the caller (POST batch or GET filter) is expected
/// to have already bounded the work. The GET filter path keeps its own
/// first-row timeout because `list_stream` can hang on a slow DB.
fn build_csv_response(summaries: Vec<CdrSummary>, cap: usize) -> AppResult<Response> {
    let (csv_tx, csv_rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    tokio::spawn(async move {
        if csv_tx.send(Ok(Bytes::from_static(CSV_HEADER))).await.is_err() {
            return;
        }
        let mut sent = 0usize;
        for s in summaries {
            let line = format_csv_line(&s);
            if csv_tx.send(Ok(Bytes::from(line))).await.is_err() {
                break; // client disconnected
            }
            sent += 1;
        }
        tracing::info!(rows_sent = sent, cap = cap, "CSV export done");
    });
    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(csv_rx));
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            "attachment; filename=\"cdr.csv\"",
        )
        .header("X-Export-Cap", cap.to_string())
        .body(body)
        .map_err(|e| AppError::Internal(format!("response build: {e}")))?)
}

pub async fn cdr_export_csv(
    State(state): State<AppState>,
    _user: SessionUser,
    raw_query: RawQuery,
) -> AppResult<Response> {
    let params = parse_query_params(raw_query.0.as_deref().unwrap_or(""));
    let q = SingleParams {
        from: params.first("from"),
        to: params.first("to"),
        caller: params.first("caller"),
        called: params.first("called"),
        mos_min: params.first("mos_min"),
        mos_max: params.first("mos_max"),
        loss_min: params.first("loss_min"),
        jitter_min: params.first("jitter_min"),
        delay_min: params.first("delay_min"),
        duration_min: params.first("duration_min"),
        duration_max: params.first("duration_max"),
        // src_port / dst_port are read directly via
        // params.all("src_port") in build_filters — they
        // support repeated keys + CSV, neither of which fits
        // the scalar shape of this struct.
        page: params.first("page"),
        page_size: params.first("page_size"),
    };
    let filters = build_filters(&q, &params);
    let tz = state.tz_default();
    let normalized = filters.normalized_for_export(tz);
    let timeout = state.config.query_timeout_secs;

    // Pull the env-configured row cap. Per-request `?csv_limit=N` can
    // override; this lets an admin temporarily allow a large export
    // without restarting the service.
    let per_request: Option<usize> = params
        .first("csv_limit")
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0);
    let cap = per_request.unwrap_or(state.config.csv_export_limit);

    // Spawn the streaming query (sync call). We can't time-bound it
    // directly — `list_stream` returns immediately and a background task
    // drives the cursor. Instead, we wait for the *first* row with the
    // configured timeout: if the server can't produce one within `timeout`
    // seconds, we 504 and drop the channel. Once rows start flowing, the
    // stream runs as long as needed (a 100k-row export shouldn't trip a
    // 30s cap).
    let mut row_stream = cdr::list_stream(
        &state.pool,
        &normalized,
        cap,
        *state.ip_shape,
        tz.local_minus_utc(),
        state.config.db_tz_offset_secs,
        &state.reason_schema,
    );
    // Move `tz` into the spawn so each row can be converted to the
    // operator's resolved offset before formatting. Without this the
    // CSV would be in wall-clock UTC regardless of the user's choice.
    let tz_for_stream = tz;

    // Channel of formatted CSV byte chunks for the HTTP response.
    let (csv_tx, csv_rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);

    tokio::spawn(async move {
        // Header row first.
        if csv_tx.send(Ok(Bytes::from_static(CSV_HEADER))).await.is_err() {
            return;
        }

        // Wait for the first row with a timeout — bounds the initial
        // query latency. Subsequent rows stream without a per-row cap.
        let first_row = if timeout > 0 {
            tokio::time::timeout(
                std::time::Duration::from_secs(timeout),
                row_stream.next(),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("first row not produced within {timeout}s"),
                )
            })
            .and_then(|v| match v {
                Some(r) => Ok(Some(r)),
                None => Ok(None),
            })
        } else {
            Ok(row_stream.next().await)
        };

        let mut next_row: Option<Result<CdrRow, sqlx::Error>> = match first_row {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(timeout, error = %e, "CSV export: first row timed out");
                let _ = csv_tx.send(Err(e)).await;
                return;
            }
        };

        let mut sent = 0usize;
        loop {
            let row_result = match next_row.take() {
                Some(v) => Some(v),
                None => row_stream.next().await,
            };
            let Some(row_result) = row_result else { break };
            match row_result {
                Ok(r) => {
                    let summary = CdrSummary::from_row(
                        r,
                        tz_for_stream,
                        state.config.db_tz_offset_secs);
                    let line = format_csv_line(&summary);
                    if csv_tx.send(Ok(Bytes::from(line))).await.is_err() {
                        break; // client disconnected
                    }
                    sent += 1;
                }
                Err(e) => {
                    tracing::error!(error = ?e, "CSV stream error");
                    break;
                }
            }
        }
        tracing::info!(rows_sent = sent, cap = cap, "CSV export done");
    });

    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(csv_rx));
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            "attachment; filename=\"cdr.csv\"",
        )
        .header("X-Export-Cap", cap.to_string())
        .body(body)
        .map_err(|e| AppError::Internal(format!("response build: {e}")))?)
}

/// Bulk CSV export — `POST /cdr/export.csv`. Mirrors the
/// `/pcap/batch` shape (`{ids, filter}` JSON) so the same
/// selection-clearing / cross-page checkbox state drives both
/// downloads.
///
/// Resolves the request to a concrete list of CDR IDs (capped at
/// `CSV_EXPORT_LIMIT` so the operator's `.env` cap applies to both the
/// streaming and batch paths), fetches each in a single SQL roundtrip
/// via `fetch_by_ids`, then streams them out as CSV. IDs not in the DB
/// are silently skipped (a deleted CDR in the middle of a session-cookie
/// selection isn't a hard error — the operator still gets the rows that
/// do exist).
pub async fn cdr_export_csv_batch(
    State(state): State<AppState>,
    user: SessionUser,
    axum::Json(req): axum::Json<BatchCsvRequest>,
) -> AppResult<Response> {
    // Same ids-vs-filter precedence rule as the pcap batch: explicit
    // IDs win over a filter if both come in. Empty both → 400.
    let cdr_ids: Vec<u64> = if !req.ids.is_empty() {
        let mut seen = std::collections::HashSet::with_capacity(req.ids.len());
        let mut out = Vec::with_capacity(req.ids.len());
        for &id in &req.ids {
            if id > 0 && seen.insert(id) {
                out.push(id);
            }
        }
        out
    } else if let Some(filter) = req.filter.as_deref() {
        let tz = state.tz_default();
        cdr::ids_for_query_string(
            &state.pool,
            filter,
            tz,
            csv_batch_limit(&state),
            *state.ip_shape,
            state.config.db_tz_offset_secs,
            &state.reason_schema,
        )
        .await?
    } else {
        return Err(AppError::BadRequest(
            "either `ids` or `filter` must be provided".into(),
        ));
    };

    if cdr_ids.is_empty() {
        return Err(AppError::BadRequest(
            "no CDRs matched the request".into(),
        ));
    }

    if cdr_ids.len() > csv_batch_limit(&state) {
        tracing::warn!(
            requested = cdr_ids.len(),
            cap = csv_batch_limit(&state),
            "CSV batch export exceeds cap; truncating"
        );
    }
    let cdr_ids = &cdr_ids[..cdr_ids.len().min(csv_batch_limit(&state))];

    // Use the operator's session TZ for the output so the CSV timestamps
    // match what the operator sees in the list view. The list view's
    // `?tz_offset_secs=` URL param is irrelevant here (the request is a
    // POST with no query string), so the cookie is the only signal.
    let (tz, _) = state.resolve_tz(&user, None);

    // Single SQL roundtrip, then preserve input order — the operator
    // expects the CSV rows to follow the order they ticked.
    let by_id = cdr::fetch_by_ids(
        &state.pool,
        cdr_ids,
        tz,
        state.config.db_tz_offset_secs,
        &state.reason_schema,
    )
    .await?;
    let mut summaries: Vec<CdrSummary> = Vec::with_capacity(cdr_ids.len());
    for &id in cdr_ids {
        if let Some(s) = by_id.get(&id) {
            summaries.push(s.clone());
        } else {
            tracing::warn!(cdr_id = id, "CSV batch: CDR not found, skipping");
        }
    }

    if summaries.is_empty() {
        return Err(AppError::BadRequest(
            "none of the requested CDRs exist in the database".into(),
        ));
    }

    build_csv_response(summaries, csv_batch_limit(&state))
}

pub(crate) fn build_filters(q: &SingleParams, params: &QueryParams) -> CdrFilters {
    CdrFilters {
        from: parse_dt(&q.from),
        to: parse_dt(&q.to),
        caller: q.caller.clone().filter(|s| !s.is_empty()),
        called: q.called.clone().filter(|s| !s.is_empty()),
        // `caller_in` / `called_in` are the multi-value exact-match fields.
        // Repeated keys (`?caller_in=A&caller_in=B`) AND a comma-joined
        // single key (`?caller_in=A,B`) both work — the SQL is a single
        // `caller IN (?, ?, ?)` rather than a chain of `LIKE OR LIKE`.
        caller_in: merge_str_list(params.all("caller_in")),
        called_in: merge_u64_list(params.all("called_in")),
        // Merge repeated-key values + comma-separated values for each
        // multi-value field into a single canonical comma-joined string.
        src_ip: merge_csv(params.all("src_ip")).filter(|s| !s.is_empty()),
        dst_ip: merge_csv(params.all("dst_ip")).filter(|s| !s.is_empty()),
        // The RTP media endpoints — the hosts that actually carried
        // the audio, which in a proxied call are not the hosts that
        // carried the signalling.
        media_ip: merge_csv(params.all("media_ip")).filter(|s| !s.is_empty()),
        sip_code: merge_csv(params.all("sip_code")).filter(|s| !s.is_empty()),
        // MOS thresholds: "4.2" → 42 (the column's own scale).
        // `parse_opt::<u8>` used to parse this, which silently dropped
        // every fractional MOS — the form invites 0.1 steps, so
        // "4.2" was discarded and the filter did nothing at all.
        mos_min: parse_mos(q.mos_min.as_deref()),
        mos_max: parse_mos(q.mos_max.as_deref()),
        // Quality thresholds, in the operator's units: percent, ms, ms.
        loss_min: parse_threshold(q.loss_min.as_deref()),
        jitter_min: parse_threshold(q.jitter_min.as_deref()),
        delay_min: parse_threshold(q.delay_min.as_deref()),
        min_duration: parse_opt(q.duration_min.as_deref()),
        max_duration: parse_opt(q.duration_max.as_deref()),
        // UDP source/dst port filters — typed numbers from the form
        // (e.g. `5060` for SIP over standard port, `5061` for TLS).
        // `parse_opt` drops empty + unparseable, so a blank input
        // becomes `None` and the port clause in `to_where()` is
        // omitted. We DON'T fall back to 0 — 0 in sip_msg is a
        // "we didn't record a port" sentinel, not a real value, and
        // matching it would silently swallow noise rows.
        // UDP source/dst port filters — typed numbers from the
        // form, comma-separated for multi (e.g. `5060,5061` for
        // either port). The form input may come as either
        //   ?src_port=5060&src_port=5061   (chip checkboxes)
        //   ?src_port=5060,5061            (text input with CSV)
        // or any mix. `merge_csv` collapses repeated keys into
        // a single CSV string, and `parse_csv_u16` then splits
        // + dedupes. `0` is filtered out at the normalized() step
        // because 0 in `sip_msg.port_*` is the "we didn't record
        // a port" sentinel, not a real value.
        src_port: parse_csv_u16(
            merge_csv(params.all("src_port")).as_deref(),
        ),
        dst_port: parse_csv_u16(
            merge_csv(params.all("dst_port")).as_deref(),
        ),
        id_sensor: merge_csv(params.all("id_sensor")).filter(|s| !s.is_empty()),
        // Termination reason — free-text patterns and/or the numeric
        // Q.850 cause codes. Repeated keys (`?reason=busy&reason=normal`)
        // AND a comma-joined single key (`?reason=busy,normal`) both
        // work: `merge_csv` collapses them into one canonical CSV
        // string, which `CdrFilters::normalized()` splits again.
        reason: merge_csv(params.all("reason")).filter(|s| !s.is_empty()),
        reason_cause: merge_csv(params.all("reason_cause")).filter(|s| !s.is_empty()),
        page: parse_opt(q.page.as_deref()),
        page_size: parse_opt(q.page_size.as_deref()),
    }
}

/// All query parameters parsed into a `name -> Vec<value>` map. We parse
/// manually because `serde_urlencoded` does not aggregate repeated keys
/// into `Vec<String>` — every `key=value` pair is delivered individually
/// as a String to deserialize, which fails for sequence types.
#[derive(Debug, Default, Clone)]
pub struct QueryParams {
    inner: HashMap<String, Vec<String>>,
}

impl QueryParams {
    fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, key: String, value: String) {
        self.inner.entry(key).or_default().push(value);
    }

    /// First value for a key, or `None`.
    pub fn first(&self, key: &str) -> Option<String> {
        self.inner.get(key).and_then(|v| v.first().cloned())
    }

    /// All values for a key (in submission order), or `None` if absent.
    pub fn all(&self, key: &str) -> Option<&[String]> {
        self.inner.get(key).map(Vec::as_slice)
    }

    /// Rebuild the query string with `key` set to `value`.
    ///
    /// The dashboard uses this for its "same filter, different view"
    /// links: switching the chart from "split by sensor" to "split by
    /// result" must not lose the time range, the source IP or the TZ
    /// override the operator has set.
    pub fn with(&self, key: &str, value: &str) -> String {
        self.with_all(&[(key, value)])
    }

    /// Rebuild the query string with the given keys set to the given
    /// values. A key that is not in the query is added; a key that is
    /// in it is replaced.
    pub fn with_all(&self, pairs: &[(&str, &str)]) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (k, values) in &self.inner {
            if pairs.iter().any(|(key, _)| key == k) {
                continue;
            }
            for v in values {
                parts.push(format!("{}={}", url_encode(k), url_encode(v)));
            }
        }
        for (k, v) in pairs {
            parts.push(format!("{}={}", url_encode(k), url_encode(v)));
        }
        // The map is unordered, so sort the parts — otherwise the same
        // link would come out in a different order on every render.
        parts.sort();
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }

    /// The query string without `key`.
    ///
    /// The dashboard's "show every sensor" link drops the tick list
    /// this way — the list is absent, so every sensor is shown.
    pub fn except(&self, key: &str) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (k, values) in &self.inner {
            if k == key {
                continue;
            }
            for v in values {
                parts.push(format!("{}={}", url_encode(k), url_encode(v)));
            }
        }
        parts.sort();
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }

    /// Rebuild the query string with the given keys set to the given
    /// values and the given keys dropped.
    ///
    /// The quality page drops the drill-down selection when the
    /// operator changes the dimension -- the selected member belongs
    /// to the old dimension and means nothing in the new one.
    pub fn with_all_except(&self, drop: &[&str], pairs: &[(&str, &str)]) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (k, values) in &self.inner {
            if drop.iter().any(|d| d == k) || pairs.iter().any(|(key, _)| key == k) {
                continue;
            }
            for v in values {
                parts.push(format!("{}={}", url_encode(k), url_encode(v)));
            }
        }
        for (k, v) in pairs {
            parts.push(format!("{}={}", url_encode(k), url_encode(v)));
        }
        // The map is unordered, so sort the parts -- otherwise the
        // same link would come out in a different order on every
        // render.
        parts.sort();
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }

    /// Every parameter except `key`, as (name, value) pairs.
    ///
    /// The dashboard's sensor form is a GET form: the fields it posts
    /// replace the query string, so the other filters have to ride
    /// along as hidden inputs.
    pub fn pairs_except(&self, key: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for (k, values) in &self.inner {
            if k == key {
                continue;
            }
            for v in values {
                out.push((k.clone(), v.clone()));
            }
        }
        out.sort();
        out
    }
}

/// Build the CDR filter from a raw query string.
///
/// The CDR list, the dashboard charts and the trigger rules all go
/// through here, so a rule can use exactly the filter language the
/// operator sees in the URL bar — and the dashboard is built from the
/// same WHERE clause as the list.
pub(crate) fn filters_from_query(raw: &str) -> (CdrFilters, QueryParams) {
    let params = parse_query_params(raw);
    let q = SingleParams {
        from: params.first("from"),
        to: params.first("to"),
        caller: params.first("caller"),
        called: params.first("called"),
        mos_min: params.first("mos_min"),
        mos_max: params.first("mos_max"),
        loss_min: params.first("loss_min"),
        jitter_min: params.first("jitter_min"),
        delay_min: params.first("delay_min"),
        duration_min: params.first("duration_min"),
        duration_max: params.first("duration_max"),
        // src_port / dst_port are read directly via
        // params.all("src_port") in build_filters — they
        // support repeated keys + CSV, neither of which fits
        // the scalar shape of this struct.
        page: params.first("page"),
        page_size: params.first("page_size"),
    };
    (build_filters(&q, &params), params)
}

/// Parse a raw query string into a `QueryParams`. Decodes percent-encoding,
/// splits on `&` and `=`, leaves invalid pairs as empty strings (the caller
/// filters them).
pub fn parse_query_params(raw: &str) -> QueryParams {
    let mut out = QueryParams::new();
    let raw = raw.trim_start_matches('?');
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode_str(k).decode_utf8_lossy().into_owned();
        let value = percent_decode_str(v).decode_utf8_lossy().into_owned();
        if !key.is_empty() {
            out.push(key, value);
        }
    }
    out
}

/// Scalar params only — multi-value fields are pulled separately from
/// `QueryParams` because of the serde_urlencoded limitation described
/// above.
#[derive(Debug, Default)]
pub(crate) struct SingleParams {
    pub from: Option<String>,
    pub to: Option<String>,
    pub caller: Option<String>,
    pub called: Option<String>,
    pub mos_min: Option<String>,
    pub mos_max: Option<String>,
    /// Minimum RTP loss, in percent, on either leg.
    pub loss_min: Option<String>,
    /// Minimum average RTP jitter, in milliseconds, on either leg.
    pub jitter_min: Option<String>,
    /// Minimum average one-way RTP delay, in milliseconds, on either
    /// leg.
    pub delay_min: Option<String>,
    pub duration_min: Option<String>,
    pub duration_max: Option<String>,
    // src_port / dst_port are intentionally absent here — they
    // arrive as repeated keys (`?src_port=A&src_port=B`) or a
    // single CSV value (`?src_port=A,B`), and `build_filters`
    // reads them via `params.all("src_port")` directly. They
    // don't fit the "single scalar" shape this struct exists
    // for.
    pub page: Option<String>,
    pub page_size: Option<String>,
}

/// Take repeated query values (from checkboxes) and split each one on
/// commas (from a text input). Return a single deduped, comma-joined string.
fn merge_csv(values: Option<&[String]>) -> Option<String> {
    let parts = merge_str_list(values);
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

/// Take repeated query values (from repeated keys like `?caller_in=A&caller_in=B`)
/// or comma-separated single keys (`?caller_in=A,B`), split, trim, dedupe.
/// Returns the cleaned list (empty when no valid values).
pub(crate) fn merge_str_list(values: Option<&[String]>) -> Vec<String> {
    let Some(vals) = values else { return Vec::new() };
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for v in vals {
        for part in v.split(',') {
            let t = part.trim();
            if t.is_empty() {
                continue;
            }
            if seen.insert(t.to_string()) {
                out.push(t.to_string());
            }
        }
    }
    out
}

/// Like `merge_str_list` but parses each value as `u64`. Non-numeric
/// entries are silently dropped — the URL contract is "list of numbers",
/// so `?called_in=abc` shouldn't blow up; it just contributes nothing.
pub(crate) fn merge_u64_list(values: Option<&[String]>) -> Vec<u64> {
    merge_str_list(values)
        .into_iter()
        .filter_map(|s| s.parse::<u64>().ok())
        .collect()
}

/// Parse a MOS threshold ("4.2") into the column's own scale (MOS ×
/// 10 — 4.2 becomes 42).
///
/// The value is a MOS score in the 0.0 .. 5.0 range, and the form
/// offers 0.1 steps, so the parse has to survive a fractional input:
/// `4.2` → 42, `4` → 40, `3.75` → 38 (rounded to the
/// nearest 0.1). Anything outside 0.0 .. 5.0, or unparseable, is
/// dropped with a warning — a threshold of 9 would match nothing and
/// look like a broken filter.
fn parse_mos(s: Option<&str>) -> Option<u8> {
    let s = s?.trim();
    if s.is_empty() {
        return None;
    }
    match s.parse::<f64>() {
        Ok(v) if v.is_finite() && (0.0..=5.0).contains(&v) => Some((v * 10.0).round() as u8),
        _ => {
            tracing::warn!(value = s, "ignored unparseable MOS filter");
            None
        }
    }
}

/// Parse a non-negative numeric threshold (loss %, jitter ms, delay
/// ms). Empty / whitespace / unparseable / negative → None.
fn parse_threshold(s: Option<&str>) -> Option<f64> {
    let s = s?.trim();
    if s.is_empty() {
        return None;
    }
    match s.parse::<f64>() {
        Ok(v) if v.is_finite() && v >= 0.0 => Some(v),
        _ => {
            tracing::warn!(value = s, "ignored unparseable threshold filter");
            None
        }
    }
}

/// Render a threshold for the form: no trailing zeros ("2" rather than
/// "2.0"), at most two decimals.
fn fmt_threshold(v: f64) -> String {
    let s = format!("{:.2}", v);
    let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
    if s.is_empty() {
        "0".to_string()
    } else {
        s
    }
}

/// Parse an optional form field. Empty / whitespace → None.
/// Non-empty but unparseable → also None (we log it as a warning).
fn parse_opt<T: std::str::FromStr>(s: Option<&str>) -> Option<T> {
    let s = s?.trim();
    if s.is_empty() {
        return None;
    }
    match s.parse::<T>() {
        Ok(v) => Some(v),
        Err(_) => {
            tracing::warn!(value = s, "ignored unparseable query field");
            None
        }
    }
}

/// Parse a comma-separated form field into a deduplicated `Vec<u16>`.
/// Used for the multi-value port filters where the operator can
/// type `5060,5061` to match either port. Empty / whitespace /
/// unparseable entries are dropped silently (the warn from
/// `parse_opt` would be misleading for partial lists). `0` is kept
/// here — the "0 is the no-port sentinel" filter lives in
/// `CdrFilters::normalized()`, where a Vec of ports becomes the
/// final SQL bind list.
fn parse_csv_u16(s: Option<&str>) -> Vec<u16> {
    let Some(raw) = s else { return Vec::new() };
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<u16> = Vec::new();
    for tok in raw.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = t.parse::<u16>() {
            if seen.insert(v) {
                out.push(v);
            }
        }
    }
    out
}

fn csv_field(s: &Option<String>) -> String {
    match s {
        Some(v) => csv_text(v),
        None => String::new(),
    }
}

/// CSV-escape a plain string. Quotes the value when it contains a
/// comma, a double quote or a newline — the reason text ("Call
/// forwarded, not answered") hits that case regularly.
fn csv_text(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Format one CDR as a single CSV data row (without trailing CR — `\n`
/// only). Used by both the streaming GET filter export and the POST
/// batch (ids or filter) export. Pure function — easy to unit-test
/// without spinning up a DB.
fn format_csv_line(s: &CdrSummary) -> String {
    format!(
        "{},{},{},{},{},{},{},{},{},{},{}\n",
        s.id,
        s.calldate.format("%Y-%m-%d %H:%M:%S"),
        s.callend.format("%Y-%m-%d %H:%M:%S"),
        s.duration.unwrap_or(0),
        csv_field(&s.caller),
        csv_field(&s.called),
        s.last_sip_response_num.unwrap_or(0),
        csv_text(&s.reason),
        s.reason_q850_cause.unwrap_or(0),
        s.mos_str,
        s.id_sensor.unwrap_or(0),
    )
}

fn parse_dt(s: &Option<String>) -> Option<NaiveDateTime> {
    let s = s.as_deref()?;
    if s.is_empty() {
        return None;
    }
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M").ok()
}

fn dt_input(d: NaiveDateTime) -> String {
    d.format("%Y-%m-%dT%H:%M").to_string()
}

/// Build a human-readable label for the active time window, shown above
/// the CDR list. Examples: "Today", "Yesterday", "2026-09-21", "Last 7 days".
fn label_for_window(
    from: Option<NaiveDateTime>,
    to: Option<NaiveDateTime>,
    tz: chrono::FixedOffset,
) -> String {
    use chrono::Utc;
    let now = Utc::now().with_timezone(&tz);
    let today = now.date_naive();
    match (from, to) {
        (Some(f), Some(t)) if f.date() == t.date() => {
            let d = f.date();
            if d == today {
                "Today".to_string()
            } else if d == today.pred_opt().unwrap() {
                "Yesterday".to_string()
            } else {
                d.format("%Y-%m-%d").to_string()
            }
        }
        (Some(_), Some(_)) => format!(
            "{} \u{2192} {}",
            from.unwrap().format("%Y-%m-%d %H:%M"),
            to.unwrap().format("%Y-%m-%d %H:%M")
        ),
        (Some(f), None) => format!("from {}", f.format("%Y-%m-%d %H:%M")),
        (None, Some(t)) => format!("until {}", t.format("%Y-%m-%d %H:%M")),
        (None, None) => "All time".to_string(),
    }
}

#[cfg(test)]
mod sip_render_tests {
    use super::*;

    fn mk_msg(method: &str, code: u16, seconds_offset: f64) -> cdr::SipMessage {
        let t0 = chrono::NaiveDate::from_ymd_opt(2026, 9, 25)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap();
        let delta_ms = (seconds_offset * 1000.0) as i64;
        // Mirror `fetch_sip_messages`'s toggle-body pattern: requests
        // populate `content` with the SIP request line, responses
        // with the SIP status line. `is_sip_message_row` keys off
        // `content`'s first whitespace-delimited token, so without
        // this the call-flow diagram's filter would drop every test
        // row.
        let content = if !method.is_empty() {
            format!("{method} sip:test@host SIP/2.0\r\n")
        } else if code != 0 {
            format!("SIP/2.0 {code} {reason}\r\n", reason = code)
        } else {
            String::new()
        };
        cdr::SipMessage {
            id: 0,
            calldate: t0 + chrono::Duration::milliseconds(delta_ms),
            method: method.into(),
            response_num: code,
            response_text: format!("{code}"),
            from_num: String::new(),
            to_num: String::new(),
            src_ip_str: String::new(),
            dst_ip_str: String::new(),
            // Default to standard SIP ports — most tests don't
            // exercise the port-rendering path so this stays
            // harmless. Tests that want to render `:5062`-style
            // ports override these after mk_msg returns.
            src_port: 5060,
            dst_port: 5060,
            direction: String::new(),
            content_type: String::new(),
            content,
            cseq_num: None,
            cseq_method: None,
        }
    }

    #[test]
    fn render_sip_timeline_empty_yields_empty_string() {
        // The template uses the empty string as a "section omitted"
        // signal; don't accidentally render an empty <h2> for CDRs
        // with no sip_msg rows.
        assert_eq!(render_sip_timeline(&[]), "");
    }

    #[test]
    fn render_sip_timeline_paints_class_for_failed_invite() {
        let mk = |method: &str, code: u16| cdr::SipMessage {
            id: 1,
            calldate: chrono::NaiveDate::from_ymd_opt(2026, 9, 25)
                .unwrap()
                .and_hms_opt(14, 30, 0)
                .unwrap(),
            method: method.into(),
            response_num: code,
            response_text: format!("{code}"),
            from_num: "+49123".into(),
            to_num: "49199".into(),
            src_ip_str: "10.0.0.1".into(),
            dst_ip_str: "10.0.0.2".into(),
            src_port: 5060,
            dst_port: 5060,
            direction: "out".into(),
            content_type: "application/sdp".into(),
            content: String::new(),
            cseq_num: None,
            cseq_method: None,
        };
        let html = render_sip_timeline(&[mk("INVITE", 200), mk("INVITE", 503)]);
        // First row: success — green 2xx class.
        assert!(html.contains(r#"class="num sip-2xx""#));
        // Second row: failure — red 5xx class + red 5xx method class.
        assert!(html.contains(r#"class="num sip-5xx""#));
    }

    #[test]
    fn audio_player_carries_the_base_path() {
        // Behind a path-prefixed reverse proxy the player's `src`
        // must point inside the prefix, or the browser asks the proxy
        // for `/cdr/42/audio.wav` — outside the app's mount point.
        let g711 = cdr::RtpLeg {
            payload: Some(0),
            ..leg_stub()
        };
        let html = render_audio_players("/app", 42, &g711, &g711, &[]);
        assert!(
            html.contains("/app/cdr/42/audio.wav?leg=a"),
            "got: {html}"
        );
        assert!(
            html.contains("/app/cdr/42/audio.wav?leg=b"),
            "got: {html}"
        );
        // And at the root the path is bare.
        let html = render_audio_players("", 42, &g711, &g711, &[]);
        assert!(html.contains("/cdr/42/audio.wav?leg=a"), "got: {html}");
        assert!(!html.contains("//cdr/42"), "got: {html}");
    }

    #[test]
    fn audio_player_only_renders_for_decodable_legs() {
        // A leg whose codec we cannot decode must get NO player -- a
        // button that can never work is worse than no button. The
        // endpoint returns 404 for those, so rendering one would
        // leave a dead control in the UI.
        let g711 = cdr::RtpLeg {
            payload: Some(0), // PCMU
            ..leg_stub()
        };
        let gsm = cdr::RtpLeg {
            payload: Some(3), // GSM — no decoder for it
            ..leg_stub()
        };

        // Both legs G.711 -> a player for each.
        let html = render_audio_players("", 42, &g711, &g711, &[]);
        assert!(html.contains("/cdr/42/audio.wav?leg=a"), "got: {html}");
        assert!(html.contains("/cdr/42/audio.wav?leg=b"), "got: {html}");

        // One leg G.711, one not -> only the G.711 leg gets a player.
        let html = render_audio_players("", 42, &g711, &gsm, &[]);
        assert!(html.contains("/cdr/42/audio.wav?leg=a"), "got: {html}");
        assert!(!html.contains("/cdr/42/audio.wav?leg=b"), "got: {html}");

        // Neither leg decodable -> no player row at all.
        let html = render_audio_players("", 42, &gsm, &gsm, &[]);
        assert_eq!(html, "", "no player row expected, got: {html}");
    }

    #[test]
    fn a_dynamic_payload_type_gets_a_player_only_through_the_sdp() {
        // Opus is nearly always carried on a dynamic payload type.
        // The SDP is what says what that type is — without it there
        // is no codec, and no player.
        let opus = cdr::RtpLeg {
            payload: Some(96),
            ..leg_stub()
        };
        let rtpmap = vec![cdr::RtpmapEntry {
            payload_type: 96,
            name: "opus".to_string(),
            clock_rate: 48000,
        }];

        // Without the SDP: no codec, no player.
        assert_eq!(render_audio_players("", 42, &opus, &opus, &[]), "");

        // With it: a player, labelled with the codec.
        let html = render_audio_players("", 42, &opus, &opus, &rtpmap);
        assert!(html.contains("/cdr/42/audio.wav?leg=a"), "got: {html}");
        assert!(html.contains("Opus"), "the codec must be named; got: {html}");
    }

    #[test]
    fn the_player_names_the_codec_it_decodes() {
        // The label under the player tells the analyst what they are
        // about to hear — G.729 and Opus sound very different.
        let g729 = cdr::RtpLeg {
            payload: Some(18),
            ..leg_stub()
        };
        let html = render_audio_players("", 42, &g729, &g729, &[]);
        assert!(html.contains("G.729"), "got: {html}");
    }

    #[test]
    fn audio_player_hides_itself_when_the_endpoint_404s() {
        // The pcap may hold no decodable media even when VoIPmonitor
        // recorded a G.711 payload type. The <audio> element then
        // fires `error`, and the handler empties the cell so the UI
        // doesn't show a broken player.
        let g711 = cdr::RtpLeg {
            payload: Some(8), // PCMA
            ..leg_stub()
        };
        let html = render_audio_players("", 7, &g711, &g711, &[]);
        assert!(
            html.contains("onerror="),
            "the player must hide itself on a failed load; got: {html}"
        );
        assert!(html.contains("preload=\"none\""), "got: {html}");
    }

    /// A minimal `RtpLeg` for the audio-player tests: everything
    /// empty except the fields they set.
    fn leg_stub() -> cdr::RtpLeg {
        cdr::RtpLeg {
            mos_lqo_mult10: None,
            lost: None,
            received: None,
            avg_jitter_mult10: None,
            max_jitter: None,
            loss_perc_mult1000: None,
            delay_avg_mult100: None,
            rtcp_loss: None,
            rtcp_maxjitter: None,
            payload: None,
            ptime: None,
            codec_name: String::new(),
            src_ip_str: String::new(),
            dst_ip_str: String::new(),
        }
    }

    #[test]
    fn sip_body_toggle_targets_a_full_width_sibling_row() {
        // The raw body must live in its own <tr> with colspan=8, not
        // inside the message row's last column. `toggleSipBody`
        // finds it via `toggle.closest('tr').nextElementSibling`, so
        // the two rows must be emitted adjacently and the body row
        // must carry the `sip-body-row` class it keys on.
        //
        // This also pins that no `showOnlyThisSipOverlay` call
        // survives: that helper existed only to reposition a floating
        // `position: fixed` overlay, and it is what threw
        // `ReferenceError: showOnlyThisSipOverlay is not defined` on
        // the detail page (built via format!, not askama).
        let html = render_sip_timeline(&[mk_msg("INVITE", 200, 0.0)]);
        assert!(
            html.contains("class=\"sip-body-toggle\""),
            "toggle button missing; got:\n{html}"
        );
        assert!(
            html.contains("<tr class=\"sip-body-row\" hidden>"),
            "body row must be a hidden sibling <tr>; got:\n{html}"
        );
        assert!(
            html.contains("colspan=\"8\""),
            "body row must span all 8 columns; got:\n{html}"
        );
        assert!(
            html.contains("class=\"sip-body-pre\""),
            "raw body must be a <pre class=\"sip-body-pre\">; got:\n{html}"
        );
        assert!(
            html.contains("onclick=\"toggleSipBody(this)\""),
            "toggle must call toggleSipBody; got:\n{html}"
        );
        assert!(
            !html.contains("showOnlyThisSipOverlay"),
            "obsolete overlay helper must not reappear; got:\n{html}"
        );
        assert!(
            !html.contains("sip-body-close"),
            "obsolete X close button must not reappear; got:\n{html}"
        );
    }

    #[test]
    fn sip_body_row_follows_its_message_row() {
        // The toggle lives in the message row's <td>; the body row is
        // the immediately-following sibling. If anything is ever
        // emitted between the two, `nextElementSibling` finds the
        // wrong element and clicking the toggle silently does nothing.
        let html = render_sip_timeline(&[mk_msg("INVITE", 200, 0.0)]);
        let btn = html
            .find("class=\"sip-body-toggle\"")
            .expect("toggle button must be present");
        let body = html
            .find("class=\"sip-body-row\"")
            .expect("body row must be present");
        // The toggle sits inside the message row, which closes with
        // </tr>; the body row opens right after. Assert the body row
        // index is past the toggle and that exactly one `</tr>`
        // separates them (no stray row in between).
        assert!(
            body > btn,
            "body row must come after the toggle; btn={btn} body={body}\n{html}"
        );
        let between = &html[btn..body];
        assert_eq!(
            between.matches("</tr>").count(),
            1,
            "exactly the message row's own </tr> should sit between the \
             toggle and the body row -- an extra row would break \
             nextElementSibling:\n{html}"
        );
    }

    #[test]
    fn sip_timeline_names_the_peer_hop_of_every_message() {
        // Proxy scenario: A invites B, B invites C. The hop column
        // spells the hop out with the same letters the call-flow
        // diagram gives its lifelines, so the table and the picture
        // above it read the same way.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.0.0.1".into();
        invite.dst_ip_str = "10.0.0.2".into();
        let mut relayed = mk_msg("INVITE", 0, 0.1);
        relayed.src_ip_str = "10.0.0.2".into();
        relayed.dst_ip_str = "10.0.0.3".into();
        let html = render_sip_timeline(&[invite, relayed]);
        assert!(
            html.contains(">A \u{2192} B<"),
            "the first hop must read A -> B; got:\n{html}"
        );
        assert!(
            html.contains(">B \u{2192} C<"),
            "the relayed hop must read B -> C; got:\n{html}"
        );
    }

    #[test]
    fn sip_timeline_hop_is_blank_for_an_unknown_endpoint() {
        // A non-SIP row (the RTP / DTMF-event rows VoIPmonitor keeps
        // in the same table) whose endpoints are not actors gets a
        // dash, not a made-up letter.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.0.0.1".into();
        invite.dst_ip_str = "10.0.0.2".into();
        let mut rtp = mk_msg("", 0, 0.2);
        rtp.src_ip_str = "198.51.100.5".into();
        rtp.dst_ip_str = "198.51.100.6".into();
        let html = render_sip_timeline(&[invite, rtp]);
        assert!(
            html.contains("hop-none"),
            "an unknown endpoint must not get a hop; got:\n{html}"
        );
    }

    #[test]
    fn seq_diagram_gives_a_relayed_peer_its_own_lifeline() {
        // A -> B, then B -> C. The peer the proxy invites in turn is
        // a full participant: it needs a lifeline of its own, or the
        // second INVITE has nowhere to go.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.0.0.1".into();
        invite.dst_ip_str = "10.0.0.2".into();
        let mut relayed = mk_msg("INVITE", 0, 0.1);
        relayed.src_ip_str = "10.0.0.2".into();
        relayed.dst_ip_str = "10.0.0.3".into();
        let html = render_sngrep_flow(
            &[invite, relayed],
            None,
            None,
            "",
            "",
            None,
            None,
            "",
            "",
        );
        // Three actor boxes at the top and three at the bottom.
        assert_eq!(
            html.matches("class=\"seq-actor-letter\"").count(),
            6,
            "the relayed peer must get its own lifeline; got:\n{html}"
        );
        assert!(
            html.contains("10.0.0.3"),
            "the relayed peer must be labelled; got:\n{html}"
        );
        // The arrow tooltip names the hop with the same letters.
        assert!(
            html.contains("A \u{2192} B \u{b7}"),
            "the arrow tooltip must name the hop; got:\n{html}"
        );
    }

    #[test]
    fn a_response_row_has_no_method_pill() {
        // A response row carries no method. Rendering the pill anyway
        // draws an empty rounded box in the METHOD column, which reads
        // like a rendering glitch.
        let html = render_sip_timeline(&[mk_msg("", 180, 0.0)]);
        assert!(
            !html.contains("sip-method"),
            "a response row must not draw a method pill; got:\n{html}"
        );
    }

    #[test]
    fn the_body_button_does_not_name_an_empty_content_type() {
        // "raw SIP body (, 117 bytes)" reads like a bug -- VoIPmonitor
        // leaves the content type empty on plenty of rows.
        let mut m = mk_msg("INVITE", 0, 0.0);
        m.content_type = String::new();
        let html = render_sip_timeline(&[m]);
        assert!(
            !html.contains("(,"),
            "an empty content type must not be named; got:\n{html}"
        );
        assert!(
            html.contains("raw SIP body ("),
            "the button must still name the body; got:\n{html}"
        );
    }

    #[test]
    fn the_rtp_row_names_its_peers_with_the_letter() {
        // The actor boxes already carry the addresses, so the media
        // line under the RTP arrow says "media A -> B" instead of
        // repeating the same two IPs.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.101.1.1".into();
        invite.dst_ip_str = "10.101.1.112".into();
        let mut ok = mk_msg("", 200, 0.2);
        ok.src_ip_str = "10.101.1.112".into();
        ok.dst_ip_str = "10.101.1.1".into();
        let mut ack = mk_msg("ACK", 0, 0.3);
        ack.src_ip_str = "10.101.1.1".into();
        ack.dst_ip_str = "10.101.1.112".into();
        let html = render_sngrep_flow(
            &[invite, ok, ack],
            Some(6739),
            Some("G.722".into()),
            "10.101.1.1",
            "10.101.1.112",
            Some(6763),
            Some("G.722".into()),
            "10.101.1.112",
            "10.101.1.1",
        );
        assert!(
            html.contains("media A \u{2192} B"),
            "the RTP row must name its peers; got:\n{html}"
        );
    }

    #[test]
    fn seq_diagram_omitted_for_empty_messages() {
        assert_eq!(render_sngrep_flow(&[], None, None, "", "", None, None, "", ""), "");
    }

    #[test]
    fn seq_diagram_renders_one_row_per_message() {
        // INVITE / 100 / 200 / ACK / BYE / 200 — six messages, six rows.
        // Direction must be set explicitly; empty defaults to "out"
        // (m.direction != "in"), which would lump all messages into
        // the outgoing lane.
        let mut invite = mk_msg("INVITE", 0, 0.0); invite.direction = "out".into();
        let mut r100 = mk_msg("", 100, 0.1); r100.direction = "in".into();
        let mut r200a = mk_msg("", 200, 0.2); r200a.direction = "in".into();
        let mut ack = mk_msg("ACK", 0, 0.3); ack.direction = "out".into();
        let mut bye = mk_msg("BYE", 0, 5.0); bye.direction = "out".into();
        let mut r200b = mk_msg("", 200, 5.1); r200b.direction = "in".into();
        // Set src/dst IPs so the actor list is non-empty (the new
        // sequence-diagram layout needs at least 2 actors).
        for m in [&mut invite, &mut r100, &mut r200a, &mut ack, &mut bye, &mut r200b] {
            m.src_ip_str = "10.0.0.1".into();
            m.dst_ip_str = "10.0.0.2".into();
        }
        let msgs = vec![invite, r100, r200a, ack, bye, r200b];
        let html = render_sngrep_flow(&msgs, None, None, "", "", None, None, "", "");
        // Six message rows + two RTP-flow rows (one per direction) = 8 <tr> rows.
        assert_eq!(html.matches(r#"class="seq-row seq-row-"#).count(), 8);
        // 3 outgoing SIP + 1 outgoing RTP = 4 rows carrying seq-row-out.
        assert_eq!(html.matches(r" seq-row-out").count(), 4);
        // 3 incoming SIP + 1 incoming RTP = 4 rows carrying seq-row-in.
        assert_eq!(html.matches(r" seq-row-in").count(), 4);
        // Two RTP rows total (one per direction).
        assert_eq!(html.matches(r"seq-row-rtp").count(), 2);
    }

    #[test]
    fn seq_diagram_relative_time_offsets_in_each_row() {
        // Each row shows the time offset relative to the first message.
        let msgs = vec![
            mk_msg("INVITE", 0, 0.0),
            mk_msg("BYE", 0, 5.0),
        ];
        let html = render_sngrep_flow(&msgs, None, None, "", "", None, None, "", "");
        assert!(html.contains("+0.0s"));
        assert!(html.contains("+5.0s"));
    }

    #[test]
    fn seq_diagram_rtp_row_includes_codec_and_packet_counts() {
        // When the caller passes rtp_a / rtp_b info, the RTP row
        // surfaces it inline. Need src/dst IPs on the messages so
        // the renderer can build the actor list — the codec + packet
        // count live inside the per-actor cells.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.101.1.1".into();
        invite.dst_ip_str = "10.101.1.112".into();
        let mut ok = mk_msg("", 200, 0.5);
        ok.src_ip_str = "10.101.1.112".into();
        ok.dst_ip_str = "10.101.1.1".into();
        let mut ack = mk_msg("ACK", 0, 0.6);
        ack.src_ip_str = "10.101.1.1".into();
        ack.dst_ip_str = "10.101.1.112".into();
        let mut bye = mk_msg("BYE", 0, 5.0);
        bye.src_ip_str = "10.101.1.1".into();
        bye.dst_ip_str = "10.101.1.112".into();
        let mut bye_ok = mk_msg("", 200, 5.1);
        bye_ok.src_ip_str = "10.101.1.112".into();
        bye_ok.dst_ip_str = "10.101.1.1".into();
        let html = render_sngrep_flow(
            &[invite, ok, ack, bye, bye_ok],
            Some(6739),
            Some("G.722".into()),
            "10.101.1.1",
            "10.101.1.112",
            Some(6763),
            Some("G.722".into()),
            "10.101.1.112",
            "10.101.1.1",
        );
        assert!(html.contains("G.722"), "RTP row should show the codec");
        assert!(html.contains("6739 pkts"));
        assert!(html.contains("6763 pkts"));
    }

    #[test]
    fn seq_diagram_actor_headers_show_endpoint_ips() {
        // The header row labels caller / callee by their first-observed
        // IPs from the SIP message stream.
        let t0 = chrono::NaiveDate::from_ymd_opt(2026, 9, 29)
            .unwrap()
            .and_hms_opt(2, 9, 46)
            .unwrap();
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.101.1.1".into();
        invite.dst_ip_str = "10.101.1.112".into();
        let html = render_sngrep_flow(&[invite], None, None, "", "", None, None, "", "");
        assert!(html.contains("caller"));
        assert!(html.contains("callee"));
        assert!(html.contains("10.101.1.1"));
        assert!(html.contains("10.101.1.112"));
        let _ = t0;
    }

    #[test]
    fn seq_diagram_marks_sdp_discovered_actor_as_advertised() {
        // End-to-end check that the third actor surfaced from an
        // SDP c= line (Asterisk `external_media_address`,
        // RTPEngine advertise, MediaProxy, etc.) gets the new
        // `advertised` role + caption — NOT the old `media` role
        // that operators were reading as "a separate SIP peer".
        //
        // Caller on 10.0.0.1 sends INVITE to B at 10.0.0.2 with an
        // SDP body advertising media on 198.51.100.7 (the typical
        // external_media scenario). The diagram should show A, B,
        // and a third lane labelled C with `data-role="advertised"`.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.0.0.1".into();
        invite.dst_ip_str = "10.0.0.2".into();
        invite.content = concat!(
            "v=0\r\n",
            "o=- 0 0 IN IP4 10.0.0.1\r\n",
            "s=-\r\n",
            "c=IN IP4 198.51.100.7\r\n",
            "t=0 0\r\n",
            "m=audio 5004 RTP/AVP 0\r\n",
        )
        .into();
        let html = render_sngrep_flow(
            &[invite],
            None,
            None,
            "",
            "",
            None,
            None,
            "",
            "",
        );

        // Three actor letters: A, B, C.
        assert!(html.contains("\"seq-actor-letter\">A<"), "actor A should be a letter");
        assert!(html.contains("\"seq-actor-letter\">B<"), "actor B should be a letter");
        assert!(html.contains("\"seq-actor-letter\">C<"), "actor C should be a letter");

        // First and last actors keep their real SIP roles.
        assert!(
            html.contains(r#"data-role="caller""#),
            "actor A should remain a SIP caller"
        );
        assert!(
            html.contains(r#"data-role="callee""#),
            "actor B should remain a SIP callee"
        );

        // Actor C (the SDP-advertised IP) gets the new role, NOT
        // the old "media" role that operators confused for a peer.
        assert!(
            html.contains(r#"data-role="advertised""#),
            "actor C should be tagged with data-role=\"advertised\""
        );
        assert!(
            !html.contains(r#"data-role="media""#),
            "the SDP-discovered actor must NOT carry the old data-role=\"media\""
        );

        // The dim treatment is a CSS class — verify the caption
        // element is present so the box has something to style.
        assert!(
            html.contains("seq-actor-source"),
            "advertised actor should carry the seq-actor-source caption element"
        );
        assert!(
            html.contains(">advertised<"),
            "advertised actor should display the literal \"advertised\" caption"
        );

        // The advertised IP is shown verbatim in the actor box.
        assert!(
            html.contains("198.51.100.7"),
            "advertised actor should show the SDP c= IP literally"
        );

        // The diagram header now mentions the new "advertised"
        // terminology so operators don't have to guess.
        assert!(
            html.contains("<em>advertised</em>"),
            "the call-flow header should mention \"advertised\" to teach the new dim style"
        );
    }

    /// When the message carries port info (pcap-parsed), the
    /// actor box shows the IP with a `:N` suffix. Caller port
    /// taken from `m.src_port`, callee from the *same* message's
    /// `m.dst_port` (so the listening port on each side is
    /// captured at the moment that IP is first observed).
    #[test]
    fn seq_diagram_actor_ip_carries_port_suffix_when_known() {
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "192.168.129.200".into();
        invite.dst_ip_str = "172.29.31.103".into();
        // Real SIP on 5060 ↔ SIP/TLS reply coming back on 5061 —
        // a kind of asymmetric config you sometimes see on
        // misconfigured endpoints. Distinguishing the two would
        // not be possible from IP alone.
        invite.src_port = 5060;
        invite.dst_port = 5061;
        let html = render_sngrep_flow(
            &[invite],
            None,
            None,
            "",
            "",
            None,
            None,
            "",
            "",
        );
        // The port suffix rides on its own line below the IP so the
        // IP itself stays inside the actor column even on long-IP +
        // port combinations (the cosmetic fix the diagram needed
        // when B's `:5060` started overlapping with C's lifeline).
        assert!(
            html.contains("class=\"seq-actor-ip\">192.168.129.200</text>"),
            "actor A's box should render the IP"
        );
        assert!(
            html.contains("class=\"seq-actor-port\">:5060</text>"),
            "actor A's box should render the port on its own line"
        );
        assert!(
            html.contains("class=\"seq-actor-ip\">172.29.31.103</text>"),
            "actor B's box should render the IP"
        );
        assert!(
            html.contains("class=\"seq-actor-port\">:5061</text>"),
            "actor B's box should render the port on its own line"
        );
    }

    /// DB-path and SDP-discovered actors land with `port == 0`
    /// (the schema doesn't carry per-message ports; SDP c= lines
    /// only have the connection address). The renderer must
    /// omit the suffix in that case — printing `:0` would be
    /// noisy and misleading.
    #[test]
    fn seq_diagram_omits_port_suffix_when_unknown() {
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "192.168.129.200".into();
        invite.dst_ip_str = "172.29.31.103".into();
        // Default mk_msg has 5060/5060 — clear it to test the
        // "no port info" path explicitly.
        invite.src_port = 0;
        invite.dst_port = 0;
        let html = render_sngrep_flow(
            &[invite],
            None,
            None,
            "",
            "",
            None,
            None,
            "",
            "",
        );
        assert!(
            !html.contains(":0<"),
            "no `:0` suffix when port info is missing"
        );
        // IP alone (no colon, no port suffix) is still rendered.
        assert!(
            html.contains("192.168.129.200<"),
            "ip alone renders without a port suffix"
        );
    }

    #[test]
    fn seq_diagram_arrow_direction_matches_message_direction() {
        // Outgoing messages get the right-arrow class; incoming get
        // the left-arrow class. The CSS uses this to colour and
        // style the arrow differently. Need src/dst IPs set so the
        // renderer can place the arrow in the right actor cell.
        let mut out = mk_msg("INVITE", 0, 0.0);
        out.direction = "out".into();
        out.src_ip_str = "10.0.0.1".into();
        out.dst_ip_str = "10.0.0.2".into();
        let mut inc = mk_msg("", 200, 0.5);
        inc.direction = "in".into();
        inc.src_ip_str = "10.0.0.2".into();
        inc.dst_ip_str = "10.0.0.1".into();
        let html = render_sngrep_flow(
            &[out, inc],
            None, None, "", "",
            None, None, "", "",
        );
        assert!(html.contains("seq-arrow-out"));
        assert!(html.contains("seq-arrow-in"));
    }

    #[test]
    fn seq_diagram_method_text_appears_only_once_per_row() {
        // In the new UML sequence-diagram layout each message row
        // has a single spanning `seq-msg-cell` carrying the label
        // (method/code) plus the CSS-drawn arrow. So the test
        // asserts exactly one `seq-msg-label` per message row.
        let mut out = mk_msg("INVITE", 0, 0.0);
        out.direction = "out".into();
        out.src_ip_str = "10.0.0.1".into();
        out.dst_ip_str = "10.0.0.2".into();
        let html = render_sngrep_flow(
            &[out],
            None, None, "", "",
            None, None, "", "",
        );
        assert_eq!(
            html.matches("seq-msg-label").count(),
            1,
            "method/code label should appear in exactly one msg-cell per row"
        );
    }

    #[test]
    fn seq_diagram_rtp_rows_appear_before_bye_not_after() {
        // Regression: the media flow should be shown between
        // setup and teardown, not stacked under the BYE/200 OK to
        // BYE exchange. The renderer has to push the RTP rows
        // BEFORE the BYE row to keep the timeline ordering.
        let mut invite = mk_msg("INVITE", 0, 0.0);
        invite.src_ip_str = "10.0.0.1".into();
        invite.dst_ip_str = "10.0.0.2".into();
        let mut ok = mk_msg("", 200, 0.5);
        ok.src_ip_str = "10.0.0.2".into();
        ok.dst_ip_str = "10.0.0.1".into();
        let mut ack = mk_msg("ACK", 0, 0.6);
        ack.src_ip_str = "10.0.0.1".into();
        ack.dst_ip_str = "10.0.0.2".into();
        let mut bye = mk_msg("BYE", 0, 5.0);
        bye.src_ip_str = "10.0.0.1".into();
        bye.dst_ip_str = "10.0.0.2".into();
        let mut bye_ok = mk_msg("", 200, 5.1);
        bye_ok.src_ip_str = "10.0.0.2".into();
        bye_ok.dst_ip_str = "10.0.0.1".into();
        let html = render_sngrep_flow(
            &[invite, ok, ack, bye, bye_ok],
            Some(6739),
            Some("PCMA (G.711 A-law)".into()),
            "10.0.0.1",
            "10.0.0.2",
            Some(6763),
            Some("PCMA (G.711 A-law)".into()),
            "10.0.0.2",
            "10.0.0.1",
        );
        // The compact codec form (no parenthetical) is what lands
        // in the rendered HTML — make sure both the long form's
        // tail ("G.711 A-law)") is stripped AND the row layout
        // puts RTP before BYE. The codec and count are wrapped in
        // separate <span>s in the new layout, so check for the
        // codec token + count token near each other.
        assert!(
            html.contains("PCMA"),
            "RTP row should include the short codec token"
        );
        assert!(
            html.contains("6739 pkts"),
            "RTP row should show the A-leg packet count"
        );
        assert!(
            html.contains("6763 pkts"),
            "RTP row should show the B-leg packet count"
        );
        assert!(
            !html.contains("G.711 A-law"),
            "RTP row should NOT include the parenthetical codec description"
        );
        let rtp_pos = html.find("seq-row-rtp").expect("RTP row missing");
        let bye_pos = html
            .find(">BYE<")
            .or_else(|| html.find("&gt;BYE&lt;"))
            .expect("BYE row missing");
        assert!(
            rtp_pos < bye_pos,
            "RTP row must appear BEFORE the BYE row in the timeline"
        );
    }
}

#[cfg(test)]
mod tz_label_tests {
    //! Unit tests for the seconds-precision TZ label / dropdown
    //! renderer. Whole-hour offsets print the short form (`UTC+5`),
    //! non-whole-hour offsets print `:MM` (`UTC+5:30` for IST,
    //! `UTC+5:45` for Nepal, `UTC+12:45` for Chatham Islands).
    //! The dropdown must include every half/quarter-hour entry in
    //! the canonical list, with no duplicates or omissions.

    use super::*;

    /// Whole-hour offsets use the short form, no `:MM` suffix.
    #[test]
    fn label_for_whole_hour_offsets() {
        assert_eq!(tz_label(0), "UTC");
        assert_eq!(tz_label(3 * 3600), "UTC+3");
        assert_eq!(tz_label(-3 * 3600), "UTC-3");
        assert_eq!(tz_label(8 * 3600), "UTC+8");
        assert_eq!(tz_label(-12 * 3600), "UTC-12");
    }

    /// Non-whole-hour offsets print the `:MM` suffix.
    #[test]
    fn label_for_half_and_quarter_hour_offsets() {
        assert_eq!(tz_label(19800), "UTC+5:30"); // India
        assert_eq!(tz_label(-19800), "UTC-5:30");
        assert_eq!(tz_label(20700), "UTC+5:45"); // Nepal
        assert_eq!(tz_label(16200), "UTC+4:30"); // Iran / Afghanistan
        assert_eq!(tz_label(23400), "UTC+6:30"); // Myanmar
        assert_eq!(tz_label(34200), "UTC+9:30"); // Japan / Aus Central
        assert_eq!(tz_label(37800), "UTC+10:30"); // Lord Howe
        assert_eq!(tz_label(45900), "UTC+12:45"); // Chatham Islands
        assert_eq!(tz_label(-12600), "UTC-3:30"); // Newfoundland
        assert_eq!(tz_label(-34200), "UTC-9:30"); // Marquesas
    }

    /// The dropdown must include every half/quarter-hour zone we
    /// promise in the label, AND a representative whole-hour zone
    /// for each region. Counts the number of <option> entries that
    /// actually carry one of the non-whole-hour seconds values; if
    /// the array silently drops an entry, this test fails.
    #[test]
    fn dropdown_includes_all_half_and_quarter_hour_zones() {
        let html = render_tz_options_html(0, 0);
        for (secs, hint_substring) in &[
            (-34200i32, "Marquesas"),
            (-12600, "Newfoundland"),
            (16200, "Iran"),
            (19800, "India"),
            (20700, "Nepal"),
            (23400, "Myanmar"),
            (34200, "Japan"),
            (37800, "Lord Howe"),
            (45900, "Chatham"),
        ] {
            let needle = format!("value=\"{secs}\"");
            assert!(
                html.contains(&needle),
                "dropdown is missing tz_offset_secs={secs} ({hint_substring})"
            );
            assert!(
                html.contains(hint_substring),
                "dropdown entry for {secs} should mention {hint_substring}"
            );
        }
    }

    /// The `selected` attribute must land on exactly one option —
    /// the operator's chosen offset, regardless of whether it's
    /// a whole-hour, half-hour, or quarter-hour entry. The
    /// env-default option gets a `(server default)` *text marker*
    /// (so operators can see which option the system uses when
    /// no per-operator TZ is set) but never `selected` unless
    /// `selected_secs == default_secs`.
    #[test]
    fn dropdown_marks_selected_and_default() {
        // IST is selected, env default is +3 (different).
        let html = render_tz_options_html(19800, 3 * 3600);

        // 1. Exactly one option carries `selected` (HTML semantics:
        //    multiple would be invalid and the browser would honor
        //    only the last).
        assert_eq!(
            html.matches(" selected").count(),
            1,
            "exactly one <option> should be marked selected"
        );

        // 2. The selected option is IST.
        assert!(
            html.contains("value=\"19800\" selected"),
            "IST (19800) should be the selected option"
        );

        // 3. The env-default offset +3 carries the marker text but
        //    NOT the `selected` attribute.
        assert!(
            html.contains("UTC+3 — Moscow / Istanbul (server default)"),
            "env default +3 should carry the (server default) text marker"
        );
        assert!(
            !html.contains("value=\"10800\" selected"),
            "env default +3 should NOT carry `selected` when operator picked IST"
        );

        // 4. IST itself is in the dropdown exactly once (no
        //    duplicate entry, no accidental second `<option>`).
        assert_eq!(
            html.matches("value=\"19800\"").count(),
            1,
            "IST (19800) should appear exactly once in the dropdown"
        );

        // 5. IST does NOT carry the (server default) marker when
        //    the env default is +3.
        assert!(
            !html.contains("UTC+5:30 — India / Sri Lanka (server default)"),
            "IST should not be marked as (server default) when env default is +3"
        );
    }

    /// When `selected_secs == default_secs`, the same option gets
    /// both `selected` AND the `(server default)` marker — the
    /// typical case for a fresh operator who hasn't picked a TZ
    /// yet, so the cookie has no value and we render the env
    /// default as the chosen one.
    #[test]
    fn dropdown_selected_and_default_can_coincide() {
        let html = render_tz_options_html(3 * 3600, 3 * 3600);
        assert_eq!(
            html.matches(" selected").count(),
            1,
            "exactly one option should be marked selected"
        );
        assert!(
            html.contains("value=\"10800\" selected>UTC+3 — Moscow / Istanbul (server default)"),
            "+3 should be both selected and the server default"
        );
    }
}

#[cfg(test)]
mod reason_filter_tests {
    //! The multi-value termination-reason filter on `GET /`:
    //! repeated `reason=` / `reason_cause=` keys, comma-joined values,
    //! and the round-trip through the export query string (which the
    //! CSV export and the "zip of all matching" button both reuse).

    use super::*;

    fn filters_from(raw: &str) -> crate::cdr::CdrFilters {
        let params = parse_query_params(raw);
        let q = SingleParams::default();
        build_filters(&q, &params)
    }

    /// `?reason=busy&reason=normal` — repeated keys are merged.
    #[test]
    fn repeated_reason_keys_are_merged() {
        let f = filters_from("reason=busy&reason=normal%20clearing");
        assert_eq!(f.reason.as_deref(), Some("busy,normal clearing"));
        let n = f.normalized(chrono::FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.reason_patterns, vec!["busy", "normal clearing"]);
    }

    /// `?reason=busy,normal` — one key, comma-joined values.
    #[test]
    fn comma_joined_reason_values_are_split() {
        let f = filters_from("reason=busy,normal");
        let n = f.normalized(chrono::FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.reason_patterns, vec!["busy", "normal"]);
    }

    /// The numeric Q.850 causes work the same way.
    #[test]
    fn reason_cause_values_are_parsed() {
        let f = filters_from("reason_cause=16&reason_cause=17,18");
        let n = f.normalized(chrono::FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.reason_causes, vec![16, 17, 18]);
    }

    /// No reason filter → no filter at all (not an empty-string
    /// pattern that would match every row).
    #[test]
    fn absent_reason_filter_is_none() {
        let f = filters_from("caller=123");
        assert!(f.reason.is_none());
        assert!(f.reason_cause.is_none());
        let n = f.normalized(chrono::FixedOffset::east_opt(0).unwrap());
        assert!(n.reason_patterns.is_empty());
        assert!(n.reason_causes.is_empty());
    }

    /// The export query string carries the reason filter, so the CSV
    /// export and the "zip of all matching" button apply the same
    /// filter as the page.
    #[test]
    fn export_query_carries_the_reason_filter() {
        let mut raw = crate::cdr::CdrFilters::default();
        raw.reason = Some("busy,normal".into());
        raw.reason_cause = Some("17".into());
        let view = FiltersView::from(&raw, chrono::FixedOffset::east_opt(0).unwrap(), true);
        let qs = view.export_query();
        assert!(qs.contains("reason=busy%2Cnormal"), "qs = {qs}");
        // `url_encode` percent-encodes every non-alphanumeric byte,
        // `_` included — the key still decodes back to `reason_cause`.
        assert!(qs.contains("reason%5Fcause=17"), "qs = {qs}");
        let params = parse_query_params(&qs);
        assert_eq!(params.first("reason_cause").as_deref(), Some("17"));
    }

    /// The media-IP filter travels with the export query, so the CSV
    /// export and the "zip of all matching" button apply the same
    /// filter as the page — otherwise the operator would scope the
    /// list and then download everything.
    #[test]
    fn export_query_carries_the_media_ip_filter() {
        let mut raw = crate::cdr::CdrFilters::default();
        raw.media_ip = Some("10.0.0.1,10.0.0.2".into());
        let view = FiltersView::from(&raw, chrono::FixedOffset::east_opt(0).unwrap(), true);
        let qs = view.export_query();
        // `url_encode` percent-encodes every non-alphanumeric byte,
        // `_` and `.` included — the key and the value still decode
        // back to what the operator typed.
        assert!(qs.contains("media%5Fip="), "qs = {qs}");
        let params = parse_query_params(&qs);
        assert_eq!(
            params.first("media_ip").as_deref(),
            Some("10.0.0.1,10.0.0.2")
        );
    }

    /// The media-IP chip lights up when the operator picked that
    /// address — the same rule the other chip groups follow, so the
    /// form shows what is actually filtered on.
    #[test]
    fn the_media_chip_is_checked_when_its_ip_is_selected() {
        let d = crate::cdr::DistinctValues {
            sip_codes: vec![],
            sensor_ids: vec![],
            src_ips: vec![],
            dst_ips: vec![],
            media_ips: vec![
                crate::cdr::ip::IpAddr::V4(0x0A00_0001),
                crate::cdr::ip::IpAddr::V4(0x0A00_0002),
            ],
            reasons: vec![],
        };
        let selected = vec!["10.0.0.2".to_string()];
        let view = DistinctView::from(
            d,
            &[],
            &[],
            &selected,
            &[],
            &[],
            &[],
        );
        assert_eq!(view.media_ips.len(), 2);
        assert_eq!(view.media_ips[0].value, "10.0.0.1");
        assert!(!view.media_ips[0].is_checked);
        assert_eq!(view.media_ips[1].value, "10.0.0.2");
        assert!(view.media_ips[1].is_checked);
        // The header badge counts the checked chips.
        assert_eq!(view.total_selected, 1);
    }

    /// The filter panel reports whether the live schema can actually
    /// resolve reasons — the UI greys the inputs out otherwise.
    #[test]
    fn filters_view_reports_reason_support() {
        let view = FiltersView::from(
            &crate::cdr::CdrFilters::default(),
            chrono::FixedOffset::east_opt(0).unwrap(),
            false,
        );
        assert!(!view.reason_supported);
        assert_eq!(view.reason_display, "any");
    }
}

#[cfg(test)]
mod csv_tests {
    //! Pure-function tests for the CSV exporter helpers. The
    //! streaming Response builder needs a tokio runtime + axum
    //! routing infra to exercise end-to-end, so it stays in the
    //! manual smoke-test path — these tests cover the parts that
    //! actually contain formatting logic.

    use super::*;
    use crate::cdr::{CdrSummary, RtpLeg};

    /// Build a minimal `CdrSummary` for the tests. Only the fields
    /// `format_csv_line` actually reads are populated; everything
    /// else gets `Default::default()`. The `calldate` is anchored in
    /// UTC (the column's storage convention) — `from_row` will
    /// convert it to the operator's TZ at the boundary.
    fn mk_summary(id: u64, caller: Option<&str>, called: Option<&str>) -> CdrSummary {
        let calldate_utc = chrono::NaiveDate::from_ymd_opt(2026, 9, 25)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap();
        let callend_utc = calldate_utc + chrono::Duration::seconds(42);
        let utc = chrono::FixedOffset::east_opt(0).unwrap();
        CdrSummary {
            id,
            calldate: chrono::Utc.from_utc_datetime(&calldate_utc).with_timezone(&utc),
            callend: chrono::Utc.from_utc_datetime(&callend_utc).with_timezone(&utc),
            duration: Some(42),
            connect_duration: None,
            caller: caller.map(String::from),
            callername: None,
            called: called.map(String::from),
            src_ip_str: "10.0.0.1".into(),
            dst_ip_str: "10.0.0.2".into(),
            src_port_str: "5060".into(),
            dst_port_str: "5061".into(),
            last_sip_response_num: Some(200),
            mos_str: "4.2".into(),
            a_lost: Some(0),
            b_lost: Some(2),
            id_sensor: Some(1),
            reason: String::new(),
            reason_title: String::new(),
            reason_q850_text: String::new(),
            reason_sip_text: String::new(),
            reason_q850_cause: None,
            reason_sip_cause: None,
            rtp_a: RtpLeg::default(),
            rtp_b: RtpLeg::default(),
        }
    }

    #[test]
    fn csv_field_escapes_quotes_commas_and_newlines() {
        assert_eq!(csv_field(&None), "");
        assert_eq!(csv_field(&Some("plain".into())), "plain");
        // Comma must trigger quoting (otherwise the column count breaks).
        assert_eq!(csv_field(&Some("a,b".into())), "\"a,b\"");
        // Embedded double-quote → doubled-up inside the surrounding quotes.
        assert_eq!(csv_field(&Some("a\"b".into())), "\"a\"\"b\"");
        // Newline must also be quoted — Excel treats a bare \n as a
        // record terminator inside an unquoted field.
        assert_eq!(csv_field(&Some("a\nb".into())), "\"a\nb\"");
    }

    #[test]
    fn format_csv_line_emits_one_record_per_summary() {
        let s = mk_summary(123, Some("+15551234567"), Some("+15559876543"));
        let line = format_csv_line(&s);
        assert_eq!(
            line,
            "123,2026-09-25 14:30:00,2026-09-25 14:30:42,42,+15551234567,+15559876543,200,,0,4.2,1\n"
        );
    }

    /// The termination reason is part of the CSV export — both the
    /// human-readable text and the numeric Q.850 cause. A reason text
    /// containing a comma must be quoted so the column count stays
    /// right.
    #[test]
    fn format_csv_line_carries_the_termination_reason() {
        let mut s = mk_summary(5, Some("+15551234567"), Some("+15559876543"));
        s.reason = "Call forwarded, not answered".into();
        s.reason_q850_text = "Call forwarded, not answered".into();
        s.reason_q850_cause = Some(16);
        let line = format_csv_line(&s);
        assert!(
            line.contains("\"Call forwarded, not answered\""),
            "reason with comma must be quoted: {line}"
        );
        assert!(line.contains(",16,"), "Q.850 cause column: {line}");
        // 11 columns: id, calldate, callend, duration, caller, called,
        // last_sip, reason, reason_q850_cause, mos, id_sensor — plus
        // one extra split because the quoted reason contains a comma.
        assert_eq!(line.split(',').count(), 12);
    }

    #[test]
    fn format_csv_line_handles_missing_optional_fields() {
        // CDR with no caller, no called, no MOS, no sensor. The
        // CSV row should still have the right number of columns.
        let mut s = mk_summary(7, None, None);
        s.last_sip_response_num = None;
        s.mos_str = String::new();
        s.id_sensor = None;
        let line = format_csv_line(&s);
        // 11 columns: id, calldate, callend, duration, caller, called,
        // last_sip, reason, reason_q850_cause, mos, id_sensor — even
        // with all optionals empty.
        // Note: `mos_str` is rendered as an empty cell (None-like),
        // while numeric optionals (`last_sip_response_num`,
        // `reason_q850_cause`, `id_sensor`) fall back to 0 via
        // `unwrap_or(0)`. That's the contract both the GET streaming
        // path and the POST batch path share.
        assert_eq!(line.split(',').count(), 11);
        // Numeric optionals (`last_sip_response_num`, `id_sensor`) fall
        // back to 0 via `unwrap_or(0)`. That's the contract both the GET
        // streaming path and the POST batch path share.
        assert!(line.contains(",0,,"), "last_sip falls back to 0, mos is empty");
        assert!(line.ends_with(",0\n"), "sensor column falls back to 0");
    }

    #[test]
    fn format_csv_line_quotes_caller_with_comma() {
        // Real CDR data has callers like "John, Jr." — the CSV has
        // to escape them so they don't break column alignment.
        let s = mk_summary(1, Some("Doe, John"), Some("Smith, Jane"));
        let line = format_csv_line(&s);
        assert!(
            line.contains("\"Doe, John\""),
            "caller with comma must be quoted: {line}"
        );
        assert!(
            line.contains("\"Smith, Jane\""),
            "called with comma must be quoted: {line}"
        );
    }

    #[test]
    fn csv_header_is_a_single_static_line() {
        // The constant is referenced by every CSV-emitting code
        // path; if it ever drifts (e.g. someone adds a column),
        // both the GET streaming path and the POST batch path need
        // to be updated in lockstep. This test pins the shape so
        // the drift is loud.
        assert_eq!(
            std::str::from_utf8(CSV_HEADER).unwrap().trim_end(),
            "id,calldate,callend,duration,caller,called,last_sip,reason,reason_q850_cause,mos,id_sensor"
        );
        assert!(CSV_HEADER.ends_with(b"\n"));
    }

    /// Sanity: the `BatchCsvRequest` deserialises from the JS
    /// frontend's exact JSON shape. We don't construct one via axum
    /// here (that needs the full router) — just exercise serde to
    /// guard against a rename of the field name breaking the wire
    /// contract silently.
    #[test]
    fn batch_csv_request_deserialises_js_payload_shape() {
        let by_ids: BatchCsvRequest = serde_json::from_str(
            r#"{"ids":[1,2,3],"filter":null}"#,
        )
        .expect("ids payload must deserialise");
        assert_eq!(by_ids.ids, vec![1, 2, 3]);
        assert_eq!(by_ids.filter, None);

        let by_filter: BatchCsvRequest = serde_json::from_str(
            r#"{"filter":"from=2026-09-25T00:00&to=2026-09-25T23:59"}"#,
        )
        .expect("filter payload must deserialise");
        assert!(by_filter.ids.is_empty());
        assert_eq!(
            by_filter.filter.as_deref(),
            Some("from=2026-09-25T00:00&to=2026-09-25T23:59")
        );

        // Empty body — both fields default-initialised, mirrors the
        // behaviour the server checks for and 400s on.
        let empty: BatchCsvRequest = serde_json::from_str("{}")
            .expect("empty JSON must deserialise to defaults");
        assert!(empty.ids.is_empty());
        assert!(empty.filter.is_none());
    }

    /// Compile-time guard: `CdrSummary` is `Serialize`, so the
    /// `format_csv_line` shape can't drift from the underlying
    /// columns without a build break. If you remove / rename any
    /// field used in the formatter, this fails first.
    #[test]
    fn cdr_summary_is_serializable() {
        let s = mk_summary(99, Some("caller"), Some("called"));
        let json = serde_json::to_string(&s).expect("CdrSummary must serialize");
        assert!(json.contains("\"id\":99"));
        assert!(json.contains("\"mos_str\":\"4.2\""));
    }
}

#[cfg(test)]
mod media_panel_tests {
    use super::*;

    fn panel() -> String {
        let a = cdr::RtpLeg {
            mos_lqo_mult10: Some(44),
            avg_jitter_mult10: Some(5),
            payload: Some(0),
            ..Default::default()
        };
        let b = cdr::RtpLeg {
            mos_lqo_mult10: Some(41),
            avg_jitter_mult10: Some(1),
            payload: Some(0),
            ..Default::default()
        };
        render_rtp_chart_panel("", 42, &a, &b, &[])
    }

    /// The panel text is built with Rust `\` line continuations, which
    /// swallow the newline AND the indentation of the next line. A
    /// missing space before the continuation therefore welds two words
    /// together ("MOS estimatecomputed"). These assertions pin the
    /// sentence spacing so it cannot silently rot again.
    #[test]
    fn the_panel_text_keeps_its_word_spacing() {
        let html = panel();
        for expected in [
            "MOS estimate computed from the on-disk RTP pcap",
            "no blocking cost on initial page load",
            "\"Avg interarrival\" is the average packet-to-packet gap",
            "the RFC estimate that matches Wireshark",
            "one row each (A on top, B below)",
            "The bracket under a row marks where that leg actually carried RTP",
            "the pink line is the playback position of the running stream",
        ] {
            assert!(
                html.contains(expected),
                "panel text lost a space: expected {expected:?} in the rendered panel"
            );
        }
        for welded in [
            "estimatecomputed",
            "noblocking",
            "each(A on top",
            "markswhere",
            "thepink",
            "theplayback",
            "thatmatches",
        ] {
            assert!(
                !html.contains(welded),
                "panel text welded two words together: {welded:?}"
            );
        }
    }

    /// The three lanes of the media panel -- the A spectrogram row, the
    /// B spectrogram row and the jitter/MOS plot area -- must come out
    /// the same height. The band height is computed at runtime, so the
    /// helpers have to stay in place.
    #[test]
    fn the_media_panel_computes_equal_lane_heights() {
        let js = MEDIA_TIMELINE_JS;
        assert!(js.contains("let specBandPx"));
        assert!(js.contains("function syncBandHeight()"));
        assert!(js.contains("function respecIfNeeded()"));
        assert!(js.contains("function specImageHeight()"));
        // The band must no longer be a fixed pixel constant: the layout
        // is solved from the canvas height instead.
        assert!(!js.contains("const SPEC_BAND_PX"));
    }
}

#[cfg(test)]
mod list_render_tests {
    //! The list page is the screen an operator looks at all day, so a
    //! broken template must never reach it. These tests render the
    //! real template with one fake row and check what the media
    //! column and the media-IP filter put on the page.

    use super::*;
    use crate::cdr::{CdrSummary, RtpLeg};

    /// One CDR row with the media endpoints of a proxied call: the
    /// signalling goes 10.0.0.1 → 10.0.0.2, the audio goes
    /// 192.168.5.10 → 192.168.5.11.
    fn mk_summary() -> CdrSummary {
        let calldate_utc = chrono::NaiveDate::from_ymd_opt(2026, 9, 25)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap();
        let utc = chrono::FixedOffset::east_opt(0).unwrap();
        let mut rtp_a = RtpLeg::default();
        rtp_a.src_ip_str = "192.168.5.10".into();
        rtp_a.dst_ip_str = "192.168.5.11".into();
        let mut rtp_b = RtpLeg::default();
        rtp_b.src_ip_str = "192.168.5.11".into();
        rtp_b.dst_ip_str = "192.168.5.10".into();
        CdrSummary {
            id: 1,
            calldate: chrono::Utc.from_utc_datetime(&calldate_utc).with_timezone(&utc),
            callend: chrono::Utc
                .from_utc_datetime(&(calldate_utc + chrono::Duration::seconds(42)))
                .with_timezone(&utc),
            duration: Some(42),
            connect_duration: None,
            caller: Some("+15551234567".into()),
            callername: None,
            called: Some("+15559876543".into()),
            src_ip_str: "10.0.0.1".into(),
            dst_ip_str: "10.0.0.2".into(),
            src_port_str: "5060".into(),
            dst_port_str: "5061".into(),
            last_sip_response_num: Some(200),
            mos_str: "4.2".into(),
            a_lost: Some(0),
            b_lost: Some(2),
            id_sensor: Some(1),
            reason: String::new(),
            reason_title: String::new(),
            reason_q850_text: String::new(),
            reason_sip_text: String::new(),
            reason_q850_cause: None,
            reason_sip_cause: None,
            rtp_a,
            rtp_b,
        }
    }

    fn render(rows: Vec<CdrSummary>, filters: FiltersView, distinct: DistinctView) -> String {
        render_with_sensor_names(rows, filters, distinct, &HashMap::new())
    }

    /// The same page, with the sensor names known.
    fn render_with_sensor_names(
        rows: Vec<CdrSummary>,
        filters: FiltersView,
        distinct: DistinctView,
        names: &HashMap<u16, String>,
    ) -> String {
        let flags = vec![false; rows.len()];
        let labels: Vec<String> = rows
            .iter()
            .map(|c| crate::sensors::display(c.id_sensor.unwrap_or(0), names))
            .collect();
        let chips = sensor_chips(&distinct, names);
        let tmpl = CdrListTemplate {
            base_path: String::new(),
            // A signed-in operator: the topbar — and with it the
            // timezone picker — only exists for one.
            user: Some(crate::auth::session::SessionUser::new(
                1,
                "alice".to_string(),
                true,
                true,
                true,
            )),
            cdrs: rows,
            page: 1,
            page_size: 50,
            has_more: false,
            has_prev: false,
            filters,
            distinct,
            sensor_labels: labels,
            sensor_chips: chips,
            export_url: String::new(),
            dashboard_url: String::new(),
            pcap_zip_all_url: String::new(),
            next_url: String::new(),
            prev_url: String::new(),
            day_label: "today".into(),
            tz_offset_secs: 0,
            tz_default_secs: 0,
            tz_options_html: render_tz_options_html(0, 0),
            selected_cdr_ids: vec![],
            selected_flags: flags,
            selected_count: 0,
        };
        tmpl.render().expect("the list template must render")
    }

    /// The list page still carries the timezone picker. It is a shared
    /// include now (the dashboard uses the same one), so a broken
    /// include would take the picker off both pages.
    #[test]
    fn the_list_page_carries_the_timezone_picker() {
        let html = render(vec![], FiltersView::default(), DistinctView::default());
        assert!(html.contains("id=\"tz-select\""), "got: {html}");
        assert!(html.contains("name=\"tz_offset_secs\""), "got: {html}");
        assert!(html.contains("action=\"/tz\""), "got: {html}");
        // The handler is in a <script> block, not as loose text on the
        // page.
        assert!(html.contains("<script>"), "got: {html}");
        assert!(!html.contains("form.submit(); }\n</script>"), "got: {html}");
    }

    /// The sensor column shows the sensor's name, not a bare number —
    /// the operator has to be able to tell the probes apart.
    #[test]
    fn the_sensor_column_shows_the_sensor_name() {
        let mut s = mk_summary();
        s.id_sensor = Some(3);
        let mut names = HashMap::new();
        names.insert(3u16, "probe-north".to_string());
        let html = render_with_sensor_names(
            vec![s],
            FiltersView::default(),
            DistinctView::default(),
            &names,
        );
        assert!(html.contains("probe-north (3)"), "got: {html}");
    }

    /// A sensor without a name still reads as a sensor, not as a number.
    #[test]
    fn a_sensor_without_a_name_falls_back_to_its_id() {
        let mut s = mk_summary();
        s.id_sensor = Some(3);
        let html = render(vec![s], FiltersView::default(), DistinctView::default());
        assert!(html.contains("sensor 3"), "got: {html}");
    }

    /// The media column shows the two RTP endpoints — the hosts that
    /// actually carried the audio, which are not the hosts that
    /// carried the signalling.
    #[test]
    fn the_media_column_shows_both_rtp_endpoints() {
        let html = render(
            vec![mk_summary()],
            FiltersView::default(),
            DistinctView::default(),
        );
        assert!(
            html.contains("192.168.5.10 &rarr; 192.168.5.11"),
            "got: {html}"
        );
    }

    /// The "Sensor ID(s)" filter chips carry the sensor's name <<EM>> but
    /// the checkbox still matches on the id.
    #[test]
    fn the_sensor_chips_carry_the_sensor_name() {
        let mut d = DistinctView::default();
        d.sensor_ids = vec![DistinctItem {
            value: "3".to_string(),
            is_checked: false,
        }];
        let mut names = HashMap::new();
        names.insert(3u16, "probe-north".to_string());
        let html = render_with_sensor_names(
            Vec::new(),
            FiltersView::default(),
            d,
            &names,
        );
        assert!(html.contains("probe-north (3)"), "got: {html}");
        assert!(
            html.contains("name=\"id_sensor\" value=\"3\""),
            "the filter still matches on the id: {html}"
        );
    }

    /// A call VoIPmonitor recorded no RTP for (a failed call, a
    /// rejected INVITE) has no media endpoints — the cell stays
    /// empty rather than showing a dangling arrow.
    #[test]
    fn a_call_without_media_has_no_media_cell() {
        let mut s = mk_summary();
        s.rtp_a.src_ip_str = String::new();
        s.rtp_b.src_ip_str = String::new();
        let html = render(
            vec![s],
            FiltersView::default(),
            DistinctView::default(),
        );
        assert!(!html.contains("&rarr;"), "got: {html}");
    }

    /// The media-IP filter is in the form: a text input for a custom
    /// address plus the chips of the addresses seen in the last week.
    #[test]
    fn the_media_filter_is_in_the_form() {
        let mut filters = FiltersView::default();
        filters.media_ip = "192.168.5.10".into();
        let mut distinct = DistinctView::default();
        distinct.media_ips = vec![DistinctItem {
            value: "192.168.5.10".into(),
            is_checked: true,
        }];
        let html = render(
            vec![mk_summary()],
            filters,
            distinct,
        );
        assert!(html.contains("name=\"media_ip\""), "got: {html}");
        assert!(html.contains("value=\"192.168.5.10\""), "got: {html}");
    }

    /// The quality thresholds are in the filter form, next to the MOS
    /// ones — they are the same kind of input, and an operator looking
    /// for a bad call reaches for all of them at once.
    #[test]
    fn the_quality_thresholds_are_in_the_form() {
        let html = render(vec![], FiltersView::default(), DistinctView::default());
        assert!(html.contains("name=\"loss_min\""), "got: {html}");
        assert!(html.contains("name=\"jitter_min\""), "got: {html}");
        assert!(html.contains("name=\"delay_min\""), "got: {html}");
    }


    /// The empty-state row must span exactly as many columns as the
    /// header has. Adding a column without touching the colspan
    /// leaves the "no CDRs" row narrower than the table.
    #[test]
    fn the_empty_row_spans_every_column() {
        let html = render(vec![], FiltersView::default(), DistinctView::default());
        let head = html
            .split("<thead>")
            .nth(1)
            .and_then(|s| s.split("</thead>").next())
            .expect("the list table has a header");
        let columns = head.matches("<th").count();
        assert!(columns > 0, "no header cells found in: {html}");
        assert!(
            html.contains(&format!("colspan=\"{columns}\"")),
            "the empty row must span {columns} columns; got: {html}"
        );
    }
}

#[cfg(test)]
mod quality_filter_tests {
    //! The numeric quality thresholds on `GET /` — packet loss,
    //! jitter and one-way delay — plus the MOS threshold that had to
    //! be repaired for fractional MOS to work at all.

    use super::*;

    /// A fractional MOS threshold must survive the query-string parse:
    /// the form offers 0.1 steps, and "4.2" used to be dropped
    /// entirely (it was parsed as an integer, so the filter silently
    /// did nothing).
    #[test]
    fn a_fractional_mos_threshold_is_parsed() {
        assert_eq!(parse_mos(Some("4.2")), Some(42));
        assert_eq!(parse_mos(Some("4")), Some(40));
        assert_eq!(parse_mos(Some("0")), Some(0));
        assert_eq!(parse_mos(Some(" 3.5 ")), Some(35));
        // Out of the 0.0 .. 5.0 MOS range, or unparseable → no filter.
        assert_eq!(parse_mos(Some("5.1")), None);
        assert_eq!(parse_mos(Some("-1")), None);
        assert_eq!(parse_mos(Some("abc")), None);
        assert_eq!(parse_mos(Some("")), None);
        assert_eq!(parse_mos(None), None);
    }

    /// The quality thresholds are plain non-negative numbers.
    #[test]
    fn a_quality_threshold_is_parsed() {
        assert_eq!(parse_threshold(Some("2")), Some(2.0));
        assert_eq!(parse_threshold(Some("0.5")), Some(0.5));
        assert_eq!(parse_threshold(Some("30")), Some(30.0));
        // Negative / unparseable → no filter.
        assert_eq!(parse_threshold(Some("-1")), None);
        assert_eq!(parse_threshold(Some("abc")), None);
        assert_eq!(parse_threshold(Some("")), None);
        assert_eq!(parse_threshold(None), None);
    }

    /// A threshold comes back into the form without trailing zeros —
    /// "2", not "2.00".
    #[test]
    fn a_threshold_is_rendered_without_trailing_zeros() {
        assert_eq!(fmt_threshold(2.0), "2");
        assert_eq!(fmt_threshold(0.5), "0.5");
        assert_eq!(fmt_threshold(30.0), "30");
        assert_eq!(fmt_threshold(100.0), "100");
        assert_eq!(fmt_threshold(0.0), "0");
    }

    /// The MOS filter comes back as the operator typed it. It used to
    /// divide a whole-number MOS by 10 — a 4.0 threshold came back
    /// as "0.4" in the form.
    #[test]
    fn the_mos_filter_is_rendered_in_mos_units() {
        let mut raw = crate::cdr::CdrFilters::default();
        raw.mos_min = Some(42); // 4.2
        raw.mos_max = Some(30); // 3.0
        let view = FiltersView::from(&raw, chrono::FixedOffset::east_opt(0).unwrap(), true);
        assert_eq!(view.mos_min_str, "4.2");
        assert_eq!(view.mos_max_str, "3.0");
    }

    /// The quality filters travel with the export query, so the CSV
    /// export and the "zip of all matching" button apply the same
    /// filter as the page — otherwise the operator would scope the
    /// list and then download everything.
    #[test]
    fn export_query_carries_the_quality_filters() {
        let mut raw = crate::cdr::CdrFilters::default();
        raw.loss_min = Some(2.0);
        raw.jitter_min = Some(30.0);
        raw.delay_min = Some(150.0);
        let view = FiltersView::from(&raw, chrono::FixedOffset::east_opt(0).unwrap(), true);
        let qs = view.export_query();
        let params = parse_query_params(&qs);
        assert_eq!(params.first("loss_min").as_deref(), Some("2"));
        assert_eq!(params.first("jitter_min").as_deref(), Some("30"));
        assert_eq!(params.first("delay_min").as_deref(), Some("150"));
    }
}

#[cfg(test)]
mod query_filter_tests {
    //! The filter helper is the one place where a query string becomes
    //! a filter — the list, the dashboard and the trigger rules all
    //! read the same language, so a rule can use exactly the filters
    //! the operator sees in the URL bar.

    use super::*;

    #[test]
    fn the_filter_helper_reads_the_same_language_as_the_list() {
        let (filters, params) = filters_from_query("sip_code=4,5&loss_min=2&caller=145");
        assert_eq!(filters.sip_code.as_deref(), Some("4,5"));
        assert_eq!(filters.loss_min, Some(2.0));
        assert_eq!(filters.caller.as_deref(), Some("145"));
        assert_eq!(params.first("loss_min").as_deref(), Some("2"));
    }
}
