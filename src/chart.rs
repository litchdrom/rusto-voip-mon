//! Server-rendered SVG charts for the dashboard.
//!
//! The charts are inline SVG rather than a canvas fed by a JSON
//! endpoint: the page then works with JavaScript switched off, and the
//! numbers live in the markup — a screenshot, a copy-paste or a screen
//! reader all see them.
//!
//! **Every chart carries its own stylesheet.** The page's CSS is
//! served from disk while the HTML comes from the binary, so a stale
//! `style.css` on the server must not be able to turn the charts into
//! grey mush. The rules therefore live inside the `<svg>` element and
//! every colour carries a fallback, so a chart stays legible even when
//! the page stylesheet is missing or out of date.

/// Palette — the app's CSS custom properties, with a literal fallback
/// so the chart reads correctly even without the stylesheet.
pub const ACCENT: &str = "var(--accent, #4a9eff)";
pub const DANGER: &str = "var(--danger, #ff5470)";
pub const WARN: &str = "var(--warn, #fbbf24)";
pub const SUCCESS: &str = "var(--success, #4ade80)";
pub const MUTED: &str = "var(--fg-muted, #8a93a6)";

/// A categorical palette for multi-series charts — distinct hues that
/// stay apart on the dark background. The first four are the theme's
/// own colours; the rest are picked to sit next to them without
/// collapsing into one another.
pub const SERIES: [&str; 12] = [
    "var(--accent, #4a9eff)",
    "var(--success, #4ade80)",
    "var(--warn, #fbbf24)",
    "var(--danger, #ff5470)",
    "#c084fc",
    "#22d3ee",
    "#fb923c",
    "#a3e635",
    "#f472b6",
    "#94a3b8",
    "#2dd4bf",
    "#818cf8",
];

/// The colour of the n-th series.
pub fn series_color(n: usize) -> &'static str {
    SERIES[n % SERIES.len()]
}

/// The chart's own stylesheet, embedded in every SVG.
fn svg_style() -> &'static str {
    "<style>\
     .ch-title{fill:var(--fg,#e6e9ef);font-size:14px;font-weight:600}\
     .ch-axis{fill:var(--fg,#e6e9ef);opacity:.72;font-size:11px}\
     .ch-day{fill:var(--fg,#e6e9ef);opacity:.55;font-size:11px;font-weight:600}\
     .ch-label{fill:var(--fg,#e6e9ef);opacity:.82;font-size:11px}\
     .ch-value{fill:var(--fg,#e6e9ef);font-size:11px}\
     .ch-legend-text{fill:var(--fg,#e6e9ef);opacity:.8;font-size:11px}\
     .ch-grid{stroke:var(--border,#2a3142);stroke-width:1}\
     .ch-cell{fill:var(--fg,#e6e9ef);font-size:10px;font-weight:600}\
     .ch-plot{fill:var(--bg-elev-2,#232938)}\
     .ch-track{fill:var(--bg-elev-2,#232938)}\
     </style>"
}

/// A stacked segment of a column (stacked bottom-up).
#[derive(Debug, Clone)]
pub struct Segment {
    pub color: &'static str,
    pub value: f64,
}

/// One column of a column chart.
#[derive(Debug, Clone)]
pub struct Column {
    pub label: String,
    /// A second label, drawn in place of `label` — the date of a
    /// new day, for example. The axis then reads "04:00" for every
    /// hour and "12-15" where the day turns over, instead of a smear
    /// of full timestamps.
    pub note: String,
    /// Hover tooltip — the full timestamp, the counts. Empty when the
    /// column says everything its label says.
    pub title: String,
    /// Stacked bottom-up. A single-segment column is a plain bar.
    pub segments: Vec<Segment>,
}

impl Column {
    /// A column with one segment — a plain bar.
    pub fn single(label: impl Into<String>, value: f64, color: &'static str) -> Self {
        Self {
            label: label.into(),
            note: String::new(),
            title: String::new(),
            segments: vec![Segment { color, value }],
        }
    }

    /// A column with any number of bands — the stacked
    /// series of a multi-sensor chart.
    pub fn multi(label: impl Into<String>, segments: Vec<Segment>) -> Self {
        Self {
            label: label.into(),
            note: String::new(),
            title: String::new(),
            segments,
        }
    }

    /// A column with two stacked segments (e.g. failed + successful).
    pub fn stacked(
        label: impl Into<String>,
        bottom: (f64, &'static str),
        top: (f64, &'static str),
    ) -> Self {
        Self {
            label: label.into(),
            note: String::new(),
            title: String::new(),
            segments: vec![
                Segment {
                    color: bottom.1,
                    value: bottom.0,
                },
                Segment {
                    color: top.1,
                    value: top.0,
                },
            ],
        }
    }

    /// Attach a hover tooltip to the column.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// Draw a second label under the axis instead of the column's own
    /// one — the date where the day turns over.
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    /// The column's full height.
    pub fn total(&self) -> f64 {
        self.segments.iter().map(|s| s.value).sum()
    }
}

/// One row of a horizontal bar chart.
#[derive(Debug, Clone)]
pub struct Bar {
    pub label: String,
    pub value: f64,
    /// Right-hand annotation — the talk time, the share, …
    pub note: String,
    pub color: &'static str,
}

impl Bar {
    pub fn new(label: impl Into<String>, value: f64, color: &'static str) -> Self {
        Self {
            label: label.into(),
            value,
            note: String::new(),
            color,
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }
}

/// Escape text for XML content.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Truncate to `max` characters, with an ellipsis when it had to cut.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// Format a number for an axis label — integers without a decimal
/// point, fractions with one.
pub fn fmt_num(v: f64) -> String {
    if (v - v.round()).abs() < f64::EPSILON {
        format!("{}", v.round() as i64)
    } else {
        format!("{:.1}", v)
    }
}

/// A number with thousands separators ("1,204").
///
/// The legend of the calls chart carries the call count of every
/// sensor, and a count without separators is hard to read at a glance.
pub fn fmt_count(v: i64) -> String {
    let neg = v < 0;
    let digits = v.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if neg {
        format!("-{out}")
    } else {
        out
    }
}

/// The width of a piece of text in pixels.
///
/// A rough advance width for the 11px chart font — enough to tell
/// whether two labels would touch. Every axis works its label step out
/// from this, so a long label ("12-14 04:00") thins the axis out more
/// than a short one ("04:00") instead of overlapping it.
pub fn text_width(s: &str) -> f64 {
    s.chars().count() as f64 * 6.2 + 2.0
}

/// A count in a form that fits into a small cell: "1,204" → "1.2k",
/// "1,234,430" → "1.2M".
pub fn fmt_compact(v: i64) -> String {
    let a = v.unsigned_abs() as f64;
    if a < 1_000.0 {
        v.to_string()
    } else if a < 1_000_000.0 {
        trim_zero(v as f64 / 1_000.0, "k")
    } else {
        trim_zero(v as f64 / 1_000_000.0, "M")
    }
}

/// "1.2k" — but "2k" when the fraction is zero.
fn trim_zero(v: f64, suffix: &str) -> String {
    let s = format!("{v:.1}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    format!("{s}{suffix}")
}

/// Round a maximum up to a "nice" axis top (1, 2, 5, 10 × 10^n), so
/// the gridlines land on round numbers.
fn nice_max(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        return 1.0;
    }
    let exp = v.log10().floor();
    let base = 10f64.powf(exp);
    let n = v / base;
    let step = if n <= 1.0 {
        1.0
    } else if n <= 2.0 {
        2.0
    } else if n <= 5.0 {
        5.0
    } else {
        10.0
    };
    step * base
}

/// How far apart two legend rows sit.
const LEGEND_ROW_H: f64 = 16.0;

/// The width one legend entry takes.
fn legend_item_width(label: &str) -> f64 {
    15.0 + text_width(label) + 20.0
}

/// How many rows the legend needs at this width.
///
/// Public so the caller can size the chart to the legend it is about to
/// draw — a chart with a tall legend needs a taller plot
/// area, not a squashed one.
pub fn legend_rows(items: &[(&str, &str)], width: u32) -> u32 {
    if items.is_empty() {
        return 0;
    }
    let max_x = width as f64 - 8.0;
    let mut x = 4.0f64;
    let mut rows = 1u32;
    let mut first = true;
    for (_, label) in items {
        let w = legend_item_width(label);
        if !first && x + w > max_x {
            x = 4.0;
            rows += 1;
        }
        first = false;
        x += w;
    }
    rows
}

/// The legend, drawn inside the SVG so it cannot be separated from the
/// chart it explains. A chart with many series wraps the legend into
/// as many rows as it needs.
fn svg_legend(items: &[(&str, &str)], width: u32, bottom_y: f64) -> String {
    if items.is_empty() {
        return String::new();
    }
    let rows = legend_rows(items, width) as f64;
    let mut out = String::from("<g>");
    let max_x = width as f64 - 8.0;
    let mut x = 4.0f64;
    // The rows grow upwards, so the first items have to start on the top
    // row \u{2014} otherwise the legend reads bottom-up.
    let mut row = 0.0f64;
    let mut y = bottom_y - (rows - 1.0) * LEGEND_ROW_H;
    let mut first = true;
    for (color, label) in items {
        let w = legend_item_width(label);
        if !first && x + w > max_x {
            x = 4.0;
            row += 1.0;
            y = bottom_y - (rows - 1.0 - row) * LEGEND_ROW_H;
        }
        first = false;
        out.push_str(&format!(
            "<rect x=\"{x:.1}\" y=\"{:.1}\" width=\"10\" height=\"10\" rx=\"2\" fill=\"{color}\"/>",
            y - 9.0
        ));
        out.push_str(&format!(
            "<text class=\"ch-legend-text\" x=\"{:.1}\" y=\"{y:.1}\">{}</text>",
            x + 15.0,
            esc(label)
        ));
        x += w;
    }
    out.push_str("</g>");
    out
}

/// A vertical column chart with an optional stack per column.
///
/// * `y_suffix` is appended to the top axis label ("calls", "%", …).
/// * X labels are thinned out when the columns are too narrow to carry
///   them — a 24-hour chart shows every other hour instead of a smear
///   of overlapping text.
/// * `legend` is drawn inside the SVG, under the plot.
pub fn column_chart(
    title: &str,
    columns: &[Column],
    y_suffix: &str,
    legend: &[(&str, &str)],
    width: u32,
    height: u32,
) -> String {
    // The left margin carries the value axis. Its top label is
    // "200k calls" — ten characters — so it needs the room.
    const LEFT: u32 = 74;
    const RIGHT: u32 = 14;
    const TOP: u32 = 38;
    const BOTTOM: u32 = 30;

    let legend_h = legend_rows(legend, width) * LEGEND_ROW_H as u32
        + if legend.is_empty() { 0 } else { 8 };
    let plot_w = width.saturating_sub(LEFT + RIGHT).max(1);
    let plot_h = height.saturating_sub(TOP + BOTTOM + legend_h).max(1);
    let max = columns.iter().map(|c| c.total()).fold(0.0f64, f64::max);
    let top = nice_max(max);

    let mut svg = String::with_capacity(2048 + columns.len() * 160);
    svg.push_str(&format!(
        "<svg class=\"chart\" viewBox=\"0 0 {width} {height}\" role=\"img\" aria-label=\"{}\" \
         preserveAspectRatio=\"xMidYMid meet\" xmlns=\"http://www.w3.org/2000/svg\">",
        esc(title)
    ));
    svg.push_str(svg_style());
    svg.push_str(&format!(
        "<text class=\"ch-title\" x=\"{LEFT}\" y=\"20\">{}</text>",
        esc(title)
    ));

    // The plot area — a shade lighter than the card, so the gridlines
    // and the columns have something to sit on.
    svg.push_str(&format!(
        "<rect class=\"ch-plot\" x=\"{LEFT}\" y=\"{TOP}\" width=\"{plot_w}\" height=\"{plot_h}\" rx=\"4\"/>"
    ));

    // Gridlines + the value axis.
    for i in 0..=4 {
        let frac = i as f64 / 4.0;
        let y = TOP as f64 + plot_h as f64 * (1.0 - frac);
        svg.push_str(&format!(
            "<line class=\"ch-grid\" x1=\"{LEFT}\" y1=\"{y:.1}\" x2=\"{}\" y2=\"{y:.1}\"/>",
            LEFT + plot_w
        ));
        // The axis counts are shortened ("200k"), so a six-digit
        // number cannot push the plot off the card.
        let label = if i == 4 && !y_suffix.is_empty() {
            format!("{} {}", fmt_compact(top as i64), y_suffix)
        } else {
            fmt_compact((top * frac) as i64)
        };
        svg.push_str(&format!(
            "<text class=\"ch-axis\" x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
            LEFT - 8,
            y + 4.0,
            esc(&label)
        ));
    }

    // The columns themselves.
    let n = columns.len().max(1);
    let col_w = plot_w as f64 / n as f64;
    let bar_w = (col_w * 0.68).min(30.0).max(1.5);
    for (i, col) in columns.iter().enumerate() {
        let cx = LEFT as f64 + col_w * (i as f64 + 0.5);
        let mut y = TOP as f64 + plot_h as f64;
        // A <title> inside the column group is the hover tooltip —
        // the browser shows it without a line of JavaScript.
        if !col.title.is_empty() {
            svg.push_str(&format!("<g><title>{}</title>", esc(&col.title)));
        }
        for seg in &col.segments {
            let h = if top > 0.0 {
                plot_h as f64 * (seg.value / top)
            } else {
                0.0
            };
            if h <= 0.0 {
                continue;
            }
            y -= h;
            svg.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" fill=\"{}\"/>",
                cx - bar_w / 2.0,
                y,
                bar_w,
                h,
                seg.color
            ));
        }
        // The value on top of the column, when there is room for it.
        // The room is measured against the *text*: a six-digit count
        // is wider than the column it belongs to, and two of them side
        // by side overlap into a smear.
        if col.total() > 0.0 {
            let value = fmt_count(col.total() as i64);
            if col_w >= text_width(&value) + 6.0 {
                svg.push_str(&format!(
                    "<text class=\"ch-value\" x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\">{}</text>",
                    y - 5.0,
                    esc(&value)
                ));
            }
        }
        if !col.title.is_empty() {
            svg.push_str("</g>");
        }
    }

    // X labels — thinned out so they never overlap. The step comes
    // from the widest label in this chart, so a "04:00" axis stays
    // dense while a "12-14 04:00" one thins itself out to fit.
    // A column that carries a note shows the note instead of the time
    // — that is how a day turn-over is marked.
    let label_w = columns
        .iter()
        .map(|c| text_width(&c.label))
        .fold(0.0f64, f64::max);
    let step = ((label_w / col_w).ceil() as usize).max(1);
    for (i, col) in columns.iter().enumerate() {
        let cx = LEFT as f64 + col_w * (i as f64 + 0.5);
        if !col.note.is_empty() {
            svg.push_str(&format!(
                "<text class=\"ch-day\" x=\"{cx:.1}\" y=\"{}\" text-anchor=\"middle\">{}</text>",
                TOP + plot_h + 18,
                esc(&col.note)
            ));
            continue;
        }
        if i % step != 0 {
            continue;
        }
        svg.push_str(&format!(
            "<text class=\"ch-axis\" x=\"{cx:.1}\" y=\"{}\" text-anchor=\"middle\">{}</text>",
            TOP + plot_h + 18,
            esc(&col.label)
        ));
    }

    if legend_h > 0 {
        svg.push_str(&svg_legend(legend, width, (height - 8) as f64));
    }
    svg.push_str("</svg>");
    svg
}

/// One cell of a heatmap.
#[derive(Debug, Clone)]
pub struct HeatCell {
    /// The cell's fill colour — what happened.
    pub color: &'static str,
    /// How strongly the cell is filled, 0..1 — how much.
    pub intensity: f64,
    /// The text drawn in the cell.
    pub value: String,
    /// The hover tooltip.
    pub title: String,
}

/// One column of the heatmap — one time bucket.
#[derive(Debug, Clone)]
pub struct HeatColumn {
    /// The time label under the column ("04:00").
    pub label: String,
    /// The day the column belongs to ("2026-12-14"). Empty when the
    /// whole window is a single day — the day row is then left out
    /// and the time row carries the whole axis.
    pub day: String,
    /// The hover tooltip.
    pub title: String,
}

/// The narrowest a heatmap cell may get, in pixels. A grid with more
/// buckets than fit on the page scrolls sideways instead of shrinking
/// the cells into an unreadable smear.
const HEAT_CELL_MIN_W: f64 = 46.0;

/// A heatmap as an HTML table — one row per sensor, one column per
/// time bucket.
///
/// A table rather than an SVG, because a grid this wide has to
/// scroll: the time header and the sensor-name column stick while the
/// buckets scroll under them. Pure CSS — the page still needs no
/// JavaScript.
///
/// The colour of a cell is the class of the SIP code, the shade is the
/// number of calls, and the tooltip carries the breakdown.
pub fn heatmap_table(
    title: &str,
    rows: &[String],
    cols: &[HeatColumn],
    cells: &[Vec<Option<HeatCell>>],
    legend: &[(&str, &str)],
) -> String {
    let mut out = String::with_capacity(2048 + cells.len() * 96);
    out.push_str("<div class=\"hm\">");
    out.push_str(heatmap_style());
    out.push_str(&format!(
        "<span class=\"hm-title\">{}</span>",
        esc(title)
    ));
    out.push_str("<div class=\"hm-scroll\"><table class=\"hm-table\">");

    // --- the header. The day row groups the columns of the same day;
    // it is left out when the whole window is a single day.
    let has_days = cols.iter().any(|c| !c.day.is_empty());
    out.push_str("<thead>");
    if has_days {
        out.push_str("<tr class=\"hm-dayrow\"><th class=\"hm-corner\"></th>");
        let mut i = 0usize;
        while i < cols.len() {
            let day = cols[i].day.clone();
            let mut span = 1usize;
            while i + span < cols.len() && cols[i + span].day == day {
                span += 1;
            }
            out.push_str(&format!(
                "<th class=\"hm-day\" colspan=\"{span}\">{}</th>",
                esc(&day)
            ));
            i += span;
        }
        out.push_str("</tr>");
    }
    out.push_str("<tr class=\"hm-timerow\"><th class=\"hm-corner\">sensor</th>");
    // The time labels are thinned out to the width of the narrowest
    // cell, so they never touch.
    let label_w = cols
        .iter()
        .map(|c| text_width(&c.label))
        .fold(0.0f64, f64::max);
    let step = ((label_w / HEAT_CELL_MIN_W).ceil() as usize).max(1);
    for (j, col) in cols.iter().enumerate() {
        if j % step == 0 {
            out.push_str(&format!(
                "<th title=\"{}\">{}</th>",
                esc(&col.title),
                esc(&col.label)
            ));
        } else {
            out.push_str(&format!("<th title=\"{}\"></th>", esc(&col.title)));
        }
    }
    out.push_str("</tr></thead><tbody>");

    // --- the rows.
    for (i, row) in rows.iter().enumerate() {
        out.push_str(&format!(
            "<tr><th class=\"hm-row\" scope=\"row\">{}</th>",
            esc(row)
        ));
        let row_cells = cells.get(i);
        for j in 0..cols.len() {
            match row_cells.and_then(|r| r.get(j)).and_then(|c| c.as_ref()) {
                Some(c) => {
                    out.push_str(&format!(
                        "<td title=\"{}\"><span class=\"hm-fill\" style=\"background:{};opacity:{:.2}\"></span><span class=\"hm-num\">{}</span></td>",
                        esc(&c.title),
                        c.color,
                        c.intensity.clamp(0.08, 1.0),
                        esc(&c.value)
                    ));
                }
                None => {
                    // An empty bucket still gets a cell, so the grid
                    // reads as a grid.
                    out.push_str("<td class=\"hm-empty\"></td>");
                }
            }
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");

    // --- the legend.
    if !legend.is_empty() {
        out.push_str("<div class=\"hm-legend\">");
        for (color, label) in legend {
            out.push_str(&format!(
                "<span class=\"hm-chip\"><i style=\"background:{}\"></i>{}</span>",
                color,
                esc(label)
            ));
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
    out
}

/// The heatmap's own stylesheet, embedded in the markup it styles.
///
/// The page's CSS is served from disk while the HTML comes from the
/// binary, so a stale style.css must not be able to turn the heatmap
/// into an unreadable grid.
fn heatmap_style() -> &'static str {
    r#"<style>
     .hm{--hm-cell-min:46px}
     .hm-title{display:block;font-weight:600;font-size:.95rem;margin:0 0 8px}
     .hm-scroll{overflow-x:auto;border:1px solid var(--border,#2a3142);border-radius:6px}
     .hm-table{border-collapse:separate;border-spacing:0;width:100%}
     .hm-table th,.hm-table td{padding:0;margin:0}
     .hm-corner{position:sticky;left:0;z-index:3;background:var(--bg-elev,#1a1f2b);
        text-align:left;padding:4px 8px;font-weight:600;white-space:nowrap;min-width:110px}
     .hm-dayrow th{position:sticky;top:0;z-index:2;background:var(--bg-elev,#1a1f2b);
        padding:3px 6px;font-size:.72rem;color:var(--fg-muted,#8a93a6);font-weight:600;
        text-align:left;border-bottom:1px solid var(--border,#2a3142);white-space:nowrap}
     .hm-timerow th{position:sticky;top:0;z-index:1;background:var(--bg-elev,#1a1f2b);
        padding:3px 4px;font-size:.7rem;color:var(--fg-muted,#8a93a6);font-weight:400;
        min-width:var(--hm-cell-min);white-space:nowrap}
     .hm-row{position:sticky;left:0;z-index:1;background:var(--bg-elev,#1a1f2b);
        text-align:left;padding:3px 8px;font-weight:400;white-space:nowrap;
        max-width:190px;overflow:hidden;text-overflow:ellipsis}
     .hm-table td{position:relative;min-width:var(--hm-cell-min);height:22px;
        border-left:1px solid var(--border,#2a3142);
        border-top:1px solid var(--border,#2a3142);
        text-align:center;font-size:.72rem;font-variant-numeric:tabular-nums}
     .hm-fill{position:absolute;top:0;left:0;right:0;bottom:0}
     .hm-num{position:relative;color:var(--fg,#e6e9ef);
        text-shadow:0 0 2px #0b0e14,0 0 2px #0b0e14}
     .hm-empty{background:var(--bg-elev-2,#232938)}
     .hm-legend{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:10px;
        font-size:.78rem;color:var(--fg,#e6e9ef)}
     .hm-chip{display:inline-flex;align-items:center;gap:6px}
     .hm-chip i{width:10px;height:10px;border-radius:2px;display:inline-block}
     </style>"#
}


/// One segment of a composition bar: one (code, reason) pair.
///
/// The segments carry their own tooltip, because a bare colour does
/// not say what happened — the same code means different things with
/// different reasons.
#[derive(Debug, Clone)]
pub struct MixSegment {
    /// The fill colour — the class of the SIP code.
    pub color: &'static str,
    /// The number of calls in the segment.
    pub value: i64,
    /// The hover tooltip: the code, the reason and the count.
    pub title: String,
}

/// One cell of the composition matrix: the code mix of one member in
/// one time bucket.
#[derive(Debug, Clone)]
pub struct MixCell {
    /// The segments of the stacked bar, in draw order.
    pub segments: Vec<MixSegment>,
    /// The total number of calls in the cell.
    pub value: String,
    /// The hover tooltip — the breakdown, in full.
    pub title: String,
}

/// The markup of a stacked bar of a code mix.
///
/// The bar is a flex row of segments: one per (code, reason) pair,
/// each as wide as its share of the total, each with its own tooltip.
pub fn mix_bar(segments: &[MixSegment], total: i64) -> String {
    let mut out = String::from("<span class=\"mx-bar\">");
    for seg in segments {
        if seg.value <= 0 || total <= 0 {
            continue;
        }
        let pct = seg.value as f64 * 100.0 / total as f64;
        out.push_str(&format!(
            "<i style=\"background:{};width:{pct:.2}%\" title=\"{}\"></i>",
            seg.color,
            esc(&seg.title)
        ));
    }
    out.push_str("</span>");
    out
}

/// The composition matrix: one row per member, one column per time
/// bucket, and a stacked bar of the code mix in every cell.
///
/// A table, like the heatmap, because a grid this wide has to scroll:
/// the time header and the member-name column stick while the buckets
/// scroll under them. Pure CSS — the page still needs no JavaScript.
///
/// The bar shows the *mix* (the shares of each code class), not the
/// volume: a member whose traffic halved and still fails everything
/// looks exactly the same as one that always failed everything, and
/// the number under the bar is what tells the two apart.
pub fn composition_matrix(
    title: &str,
    rows: &[String],
    cols: &[HeatColumn],
    cells: &[Vec<Option<MixCell>>],
    legend: &[(&str, &str)],
) -> String {
    let mut out = String::with_capacity(2048 + cells.len() * 96);
    out.push_str("<div class=\"mx\">");
    out.push_str(composition_style());
    // The panel around the matrix may already carry a heading, so an
    // empty title renders no title at all.
    if !title.is_empty() {
        out.push_str(&format!(
            "<span class=\"mx-title\">{}</span>",
            esc(title)
        ));
    }
    out.push_str("<div class=\"mx-scroll\"><table class=\"mx-table\">");

    // --- the header: a row per day, then the times.
    let has_days = cols.iter().any(|c| !c.day.is_empty());
    out.push_str("<thead>");
    if has_days {
        out.push_str("<tr class=\"mx-dayrow\"><th class=\"mx-corner\"></th>");
        let mut i = 0usize;
        while i < cols.len() {
            let day = cols[i].day.clone();
            let mut span = 1usize;
            while i + span < cols.len() && cols[i + span].day == day {
                span += 1;
            }
            out.push_str(&format!(
                "<th class=\"mx-day\" colspan=\"{span}\">{}</th>",
                esc(&day)
            ));
            i += span;
        }
        out.push_str("</tr>");
    }
    out.push_str("<tr class=\"mx-timerow\"><th class=\"mx-corner\">member</th>");
    // The time labels are thinned out to the width of the narrowest
    // cell, so they never touch.
    let label_w = cols
        .iter()
        .map(|c| text_width(&c.label))
        .fold(0.0f64, f64::max);
    let step = ((label_w / MIX_CELL_MIN_W).ceil() as usize).max(1);
    for (j, col) in cols.iter().enumerate() {
        if j % step == 0 {
            out.push_str(&format!(
                "<th title=\"{}\">{}</th>",
                esc(&col.title),
                esc(&col.label)
            ));
        } else {
            out.push_str(&format!("<th title=\"{}\"></th>", esc(&col.title)));
        }
    }
    out.push_str("</tr></thead><tbody>");

    // --- the rows.
    for (i, row) in rows.iter().enumerate() {
        out.push_str(&format!(
            "<tr><th class=\"mx-row\" scope=\"row\">{}</th>",
            esc(row)
        ));
        let row_cells = cells.get(i);
        for j in 0..cols.len() {
            match row_cells.and_then(|r| r.get(j)).and_then(|c| c.as_ref()) {
                Some(c) => {
                    let total: i64 = c.segments.iter().map(|s| s.value).sum();
                    let bar = mix_bar(&c.segments, total);
                    out.push_str(&format!(
                        "<td title=\"{}\">{bar}<span class=\"mx-num\">{}</span></td>",
                        esc(&c.title),
                        esc(&c.value)
                    ));
                }
                None => {
                    // An empty bucket still gets a cell, so the grid
                    // reads as a grid.
                    out.push_str("<td class=\"mx-empty\"></td>");
                }
            }
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");

    // --- the legend.
    if !legend.is_empty() {
        out.push_str("<div class=\"mx-legend\">");
        for (color, label) in legend {
            out.push_str(&format!(
                "<span class=\"mx-chip\"><i style=\"background:{}\"></i>{}</span>",
                color,
                esc(label)
            ));
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
    out
}

/// The narrowest a matrix cell may get, in pixels. A grid with more
/// buckets than fit on the page scrolls sideways instead of shrinking
/// the cells into an unreadable smear.
const MIX_CELL_MIN_W: f64 = 64.0;

/// The matrix's own stylesheet, embedded in the markup it styles.
///
/// The page's CSS is served from disk while the HTML comes from the
/// binary, so a stale style.css must not be able to turn the matrix
/// into an unreadable grid.
fn composition_style() -> &'static str {
    r#"<style>
     .mx{--mx-cell-min:64px}
     .mx-title{display:block;font-weight:600;font-size:.95rem;margin:0 0 8px}
     .mx-scroll{overflow-x:auto;border:1px solid var(--border,#2a3142);border-radius:6px}
     .mx-table{border-collapse:separate;border-spacing:0;width:100%}
     .mx-table th,.mx-table td{padding:0;margin:0}
     .mx-corner{position:sticky;left:0;z-index:3;background:var(--bg-elev,#1a1f2b);
        text-align:left;padding:4px 8px;font-weight:600;white-space:nowrap;min-width:130px}
     .mx-dayrow th{position:sticky;top:0;z-index:2;background:var(--bg-elev,#1a1f2b);
        padding:3px 6px;font-size:.72rem;color:var(--fg-muted,#8a93a6);font-weight:600;
        text-align:left;border-bottom:1px solid var(--border,#2a3142);white-space:nowrap}
     .mx-timerow th{position:sticky;top:0;z-index:1;background:var(--bg-elev,#1a1f2b);
        padding:3px 4px;font-size:.7rem;color:var(--fg-muted,#8a93a6);font-weight:400;
        min-width:var(--mx-cell-min);white-space:nowrap}
     .mx-row{position:sticky;left:0;z-index:1;background:var(--bg-elev,#1a1f2b);
        text-align:left;padding:3px 8px;font-weight:400;white-space:nowrap;
        max-width:200px;overflow:hidden;text-overflow:ellipsis}
     .mx-table td{position:relative;min-width:var(--mx-cell-min);
        border-left:1px solid var(--border,#2a3142);
        border-top:1px solid var(--border,#2a3142);
        padding:3px 4px;text-align:center}
     .mx-bar{display:block;height:8px;border-radius:2px;overflow:hidden;
        background:var(--bg-elev-2,#232938);display:flex}
     .mx-bar i{display:block;height:100%}
     .mx-num{display:block;color:var(--fg,#e6e9ef);font-size:.68rem;
        font-variant-numeric:tabular-nums;margin-top:1px}
     .mx-empty{background:var(--bg-elev-2,#232938)}
     .mx-legend{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:10px;
        font-size:.78rem;color:var(--fg,#e6e9ef)}
     .mx-chip{display:inline-flex;align-items:center;gap:6px}
     .mx-chip i{width:10px;height:10px;border-radius:2px;display:inline-block}
     </style>"#
}

/// A horizontal bar chart — the shape that fits phone numbers, sensor
/// names and SIP codes, where the label matters more than the shape.
///
/// The height follows the number of rows, so the caller only picks the
/// row height.
pub fn bar_chart(
    title: &str,
    bars: &[Bar],
    legend: &[(&str, &str)],
    width: u32,
    row_h: u32,
) -> String {
    const LABEL_W: u32 = 150;
    const RIGHT: u32 = 70;
    const TOP: u32 = 38;
    const BOTTOM: u32 = 12;

    let legend_h = legend_rows(legend, width) * LEGEND_ROW_H as u32
        + if legend.is_empty() { 0 } else { 8 };
    let height = TOP + rows_len(bars) * row_h + BOTTOM + legend_h;
    let plot_x = LABEL_W + 10;
    let plot_w = width.saturating_sub(plot_x + RIGHT).max(10);
    let max = bars.iter().map(|b| b.value).fold(0.0f64, f64::max);
    let top = nice_max(max);

    let mut svg = String::with_capacity(1024 + bars.len() * 160);
    svg.push_str(&format!(
        "<svg class=\"chart\" viewBox=\"0 0 {width} {height}\" role=\"img\" aria-label=\"{}\" \
         preserveAspectRatio=\"xMidYMid meet\" xmlns=\"http://www.w3.org/2000/svg\">",
        esc(title)
    ));
    svg.push_str(svg_style());
    svg.push_str(&format!(
        "<text class=\"ch-title\" x=\"4\" y=\"20\">{}</text>",
        esc(title)
    ));

    for (i, bar) in bars.iter().enumerate() {
        let y = TOP + i as u32 * row_h;
        let bar_h = row_h.saturating_sub(8).max(4);
        let w = if top > 0.0 {
            (plot_w as f64 * (bar.value / top)).max(if bar.value > 0.0 { 2.0 } else { 0.0 })
        } else {
            0.0
        };
        // The label on the left, right-aligned against the bars.
        svg.push_str(&format!(
            "<text class=\"ch-label\" x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
            LABEL_W,
            y as f64 + bar_h as f64 / 2.0 + 4.0,
            esc(&truncate(&bar.label, 22))
        ));
        // A faint track, so a zero-value row still reads as a row.
        svg.push_str(&format!(
            "<rect class=\"ch-track\" x=\"{plot_x}\" y=\"{y}\" width=\"{plot_w}\" height=\"{bar_h}\" rx=\"3\"/>"
        ));
        if w > 0.0 {
            svg.push_str(&format!(
                "<rect x=\"{plot_x}\" y=\"{y}\" width=\"{w:.1}\" height=\"{bar_h}\" fill=\"{}\" rx=\"3\"/>",
                bar.color
            ));
        }
        // The value (and the note) to the right of the bar.
        let mut text = fmt_num(bar.value);
        if !bar.note.is_empty() {
            text.push_str(&format!(" \u{b7} {}", bar.note));
        }
        svg.push_str(&format!(
            "<text class=\"ch-value\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
            plot_x as f64 + w + 8.0,
            y as f64 + bar_h as f64 / 2.0 + 4.0,
            esc(&text)
        ));
    }

    if legend_h > 0 {
        svg.push_str(&svg_legend(legend, width, (height - 8) as f64));
    }
    svg.push_str("</svg>");
    svg
}

fn rows_len(bars: &[Bar]) -> u32 {
    bars.len().max(1) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_escaped_for_xml() {
        assert_eq!(esc("a & b < c"), "a &amp; b &lt; c");
        assert_eq!(esc("\"quoted\""), "&quot;quoted&quot;");
    }

    #[test]
    fn long_labels_are_truncated_with_an_ellipsis() {
        assert_eq!(truncate("short", 10), "short");
        let t = truncate("+1555123456789", 8);
        assert_eq!(t.chars().count(), 8);
        assert!(t.ends_with('\u{2026}'));
    }

    #[test]
    fn the_axis_top_is_a_round_number() {
        assert_eq!(nice_max(0.0), 1.0);
        assert_eq!(nice_max(3.0), 5.0);
        assert_eq!(nice_max(12.0), 20.0);
        assert_eq!(nice_max(230.0), 500.0);
    }

    #[test]
    fn a_column_chart_carries_its_title_and_values() {
        let cols = vec![
            Column::single("00:00", 3.0, ACCENT),
            Column::single("01:00", 7.0, ACCENT),
        ];
        let svg = column_chart("Calls", &cols, "calls", &[], 480, 200);
        assert!(svg.starts_with("<svg "), "got: {svg}");
        assert!(svg.contains("Calls"), "got: {svg}");
        assert!(svg.contains("00:00"), "got: {svg}");
        assert!(svg.contains(">7<"), "the column value must be on the chart: {svg}");
        assert!(svg.ends_with("</svg>"));
    }

    #[test]
    fn every_chart_carries_its_own_stylesheet() {
        // The stylesheet is served from disk, the HTML from the binary —
        // a stale style.css must not be able to grey out the charts.
        let cols = vec![Column::single("00:00", 3.0, ACCENT)];
        let svg = column_chart("Calls", &cols, "calls", &[], 480, 200);
        assert!(svg.contains("<style>"), "the chart must carry its styles: {svg}");
        assert!(svg.contains(".ch-title"), "got: {svg}");
        // And the colours carry a fallback, so the chart reads even
        // with no stylesheet at all.
        assert!(svg.contains("var(--fg,#e6e9ef)"), "got: {svg}");
    }

    #[test]
    fn the_legend_is_drawn_inside_the_svg() {
        let cols = vec![Column::single("00:00", 3.0, ACCENT)];
        let svg = column_chart(
            "Calls",
            &cols,
            "calls",
            &[(DANGER, "failed"), (ACCENT, "answered")],
            480,
            200,
        );
        assert!(svg.contains("failed"), "got: {svg}");
        assert!(svg.contains("answered"), "got: {svg}");
        // The swatches are rectangles inside the SVG, not HTML spans.
        assert!(svg.contains("<rect x=\"4.0\""), "got: {svg}");
    }

    #[test]
    fn a_long_legend_wraps_into_several_rows() {
        let items: Vec<(&str, &str)> = (0..12)
            .map(|i| (ACCENT, "a rather long sensor name"))
            .collect();
        assert!(legend_rows(&items, 480) > 1, "the legend must wrap");
        // A short legend fits on one row.
        assert_eq!(legend_rows(&[(ACCENT, "one")], 480), 1);
    }

    #[test]
    fn the_series_palette_wraps_around() {
        assert_eq!(series_color(0), SERIES[0]);
        assert_eq!(series_color(SERIES.len()), SERIES[0]);
        assert_ne!(series_color(0), series_color(1));
    }

    #[test]
    fn a_stacked_column_sums_its_segments() {
        let col = Column::stacked("10:00", (2.0, DANGER), (5.0, ACCENT));
        assert_eq!(col.total(), 7.0);
    }

    #[test]
    fn a_bar_chart_carries_the_labels_and_the_values() {
        let bars = vec![
            Bar::new("+15551234567", 12.0, ACCENT).with_note("4m"),
            Bar::new("+15559876543", 3.0, MUTED),
        ];
        let svg = bar_chart("Top callers", &bars, &[], 480, 22);
        assert!(svg.contains("Top callers"), "got: {svg}");
        assert!(svg.contains("+15551234567"), "got: {svg}");
        assert!(svg.contains("12 \u{b7} 4m"), "got: {svg}");
    }

    /// The x-axis labels must never overlap. The step is worked out
    /// from the widest label in the chart, so a chart of full
    /// timestamps thins itself out instead of turning into a smear.
    #[test]
    fn the_axis_labels_never_overlap() {
        let cols: Vec<Column> = (0..24)
            .map(|i| Column::single(format!("12-14 {:02}:00", i), 10.0, ACCENT))
            .collect();
        let svg = column_chart("Calls", &cols, "calls", &[], 980, 240);
        // Every drawn x-axis label. The value axis on the left is
        // right-aligned, the x-axis labels are centred.
        let mut xs: Vec<f64> = Vec::new();
        for part in svg.split("<text ").skip(1) {
            if !part.contains("class=\"ch-axis\"") || !part.contains("text-anchor=\"middle\"") {
                continue;
            }
            if let Some(rest) = part.split("x=\"").nth(1) {
                if let Some(x) = rest.split('"').next() {
                    if let Ok(v) = x.parse::<f64>() {
                        xs.push(v);
                    }
                }
            }
        }
        assert!(xs.len() >= 2, "the chart must draw more than one label: {svg}");
        let label_w = text_width("12-14 04:00");
        for pair in xs.windows(2) {
            assert!(
                pair[1] - pair[0] >= label_w,
                "the axis labels overlap: {:?} in {svg}",
                pair
            );
        }
    }

    /// A day turn-over is marked by the date, in place of the hour.
    #[test]
    fn a_day_marker_replaces_the_time_label() {
        let cols = vec![
            Column::single("23:00", 1.0, ACCENT),
            Column::single("00:00", 2.0, ACCENT).with_note("12-15"),
        ];
        let svg = column_chart("Calls", &cols, "calls", &[], 980, 240);
        assert!(svg.contains("ch-day"), "got: {svg}");
        assert!(svg.contains(">12-15<"), "got: {svg}");
    }

    /// The heatmap is a table: a cell per (sensor, bucket), a header
    /// row per day, and the sensor names in a column of their own.
    #[test]
    fn the_heatmap_is_a_table_with_a_cell_per_bucket() {
        let cols = vec![
            HeatColumn {
                label: "14:00".into(),
                day: "2026-12-14".into(),
                title: "2026-12-14 14:00".into(),
            },
            HeatColumn {
                label: "14:30".into(),
                day: "2026-12-14".into(),
                title: "2026-12-14 14:30".into(),
            },
        ];
        let cell = HeatCell {
            color: DANGER,
            intensity: 1.0,
            value: "12".into(),
            title: "probe — 4xx".into(),
        };
        let cells = vec![vec![Some(cell), None]];
        let html = heatmap_table(
            "SIP codes per sensor",
            &["probe-north".to_string()],
            &cols,
            &cells,
            &[(DANGER, "4xx client error")],
        );
        assert!(html.contains("<table class=\"hm-table\">"), "got: {html}");
        assert!(html.contains("14:00"), "got: {html}");
        assert!(html.contains("2026-12-14"), "got: {html}");
        assert!(html.contains("probe-north"), "got: {html}");
        assert!(html.contains("opacity:1.00"), "got: {html}");
        // The empty bucket still gets a cell, so the grid reads as a
        // grid.
        assert!(html.contains("hm-empty"), "got: {html}");
        // The legend rides along.
        assert!(html.contains("4xx client error"), "got: {html}");
    }


    /// The composition matrix is a table: one row per member, one
    /// column per bucket, and a stacked bar of the code mix in every
    /// cell.
    #[test]
    fn the_composition_matrix_has_a_bar_per_bucket() {
        let cols = vec![
            HeatColumn {
                label: "14:00".into(),
                day: "2026-12-14".into(),
                title: "2026-12-14 14:00".into(),
            },
            HeatColumn {
                label: "14:15".into(),
                day: "2026-12-14".into(),
                title: "2026-12-14 14:15".into(),
            },
        ];
        let cell = MixCell {
            segments: vec![
                MixSegment {
                    color: SUCCESS,
                    value: 8,
                    title: "200 — Normal clearing — 8 calls (80.0%)".into(),
                },
                MixSegment {
                    color: DANGER,
                    value: 2,
                    title: "486 — Busy Here — 2 calls (20.0%)".into(),
                },
            ],
            value: "10".into(),
            title: "probe — 200: 8, 486 Busy Here: 2".into(),
        };
        let cells = vec![vec![Some(cell), None]];
        let html = composition_matrix(
            "Code composition over time",
            &["probe-north".to_string()],
            &cols,
            &cells,
            &[(SUCCESS, "2xx answered"), (DANGER, "4xx client error")],
        );
        assert!(html.contains("<table class=\"mx-table\">"), "got: {html}");
        assert!(html.contains("14:00"), "got: {html}");
        assert!(html.contains("probe-north"), "got: {html}");
        assert!(html.contains("mx-bar"), "the cell carries a bar: {html}");
        // The bar segments carry their share of the cell.
        assert!(html.contains("width:80.00%"), "got: {html}");
        assert!(html.contains("width:20.00%"), "got: {html}");
        // The tooltip carries the breakdown, and every segment says
        // what it means on its own.
        assert!(html.contains("200: 8, 486 Busy Here: 2"), "got: {html}");
        assert!(html.contains("486 — Busy Here"), "got: {html}");
        // The empty bucket still gets a cell.
        assert!(html.contains("mx-empty"), "got: {html}");
        // The legend rides along.
        assert!(html.contains("2xx answered"), "got: {html}");
    }

    #[test]
    fn an_empty_chart_still_renders() {
        let svg = column_chart("Nothing", &[], "calls", &[], 480, 200);
        assert!(svg.starts_with("<svg "));
        assert!(svg.ends_with("</svg>"));
    }
}
