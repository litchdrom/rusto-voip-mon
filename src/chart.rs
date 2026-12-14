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
            title: String::new(),
            segments: vec![Segment { color, value }],
        }
    }

    /// A column with any number of bands — the stacked
    /// series of a multi-sensor chart.
    pub fn multi(label: impl Into<String>, segments: Vec<Segment>) -> Self {
        Self {
            label: label.into(),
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
    // A rough advance width — 11px text averages ~6.2px a glyph.
    15.0 + label.chars().count() as f64 * 6.2 + 20.0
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
    const LEFT: u32 = 52;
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
        let label = if i == 4 && !y_suffix.is_empty() {
            format!("{} {}", fmt_num(top), y_suffix)
        } else {
            fmt_num(top * frac)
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
        if col_w >= 26.0 && col.total() > 0.0 {
            svg.push_str(&format!(
                "<text class=\"ch-value\" x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\">{}</text>",
                y - 5.0,
                esc(&fmt_num(col.total()))
            ));
        }
        if !col.title.is_empty() {
            svg.push_str("</g>");
        }
    }

    // X labels — thinned out so they never overlap.
    let min_label_w = 38.0;
    let step = ((min_label_w / col_w).ceil() as usize).max(1);
    for (i, col) in columns.iter().enumerate() {
        if i % step != 0 {
            continue;
        }
        let cx = LEFT as f64 + col_w * (i as f64 + 0.5);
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

/// A heatmap: rows of sensors, columns of time buckets.
///
/// The colour says *what* happened, the intensity says *how much*, and
/// the tooltip carries the breakdown. A grid rather than a stack of
/// bars, so a week of 10-minute buckets still fits on the page.
pub fn heatmap(
    title: &str,
    rows: &[String],
    cols: &[String],
    cells: &[Vec<Option<HeatCell>>],
    legend: &[(&str, &str)],
    width: u32,
    row_h: u32,
) -> String {
    const LEFT: u32 = 150;
    const RIGHT: u32 = 14;
    const TOP: u32 = 46;
    const BOTTOM: u32 = 10;

    let legend_h = legend_rows(legend, width) * LEGEND_ROW_H as u32
        + if legend.is_empty() { 0 } else { 8 };
    let n_cols = cols.len().max(1);
    let grid_w = width.saturating_sub(LEFT + RIGHT).max(1);
    let cell_w = grid_w as f64 / n_cols as f64;
    let grid_h = rows.len() as u32 * row_h;
    let height = TOP + grid_h + BOTTOM + legend_h;

    let mut svg = String::with_capacity(2048 + cells.len() * 96);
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

    // The column labels — the start of each bucket. They are thinned
    // out when the buckets are too narrow to carry them.
    let label_step = ((22.0 / cell_w).ceil() as usize).max(1);
    for (j, col) in cols.iter().enumerate() {
        if j % label_step != 0 {
            continue;
        }
        let cx = LEFT as f64 + cell_w * (j as f64 + 0.5);
        svg.push_str(&format!(
            "<text class=\"ch-axis\" x=\"{cx:.1}\" y=\"{}\" text-anchor=\"middle\">{}</text>",
            TOP - 10,
            esc(col)
        ));
    }

    // The rows.
    for (i, row) in rows.iter().enumerate() {
        let y = TOP + i as u32 * row_h;
        let bar_h = row_h.saturating_sub(1).max(1);
        svg.push_str(&format!(
            "<text class=\"ch-label\" x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
            LEFT - 8,
            y as f64 + bar_h as f64 / 2.0 + 4.0,
            esc(&truncate(row, 22))
        ));
        let row_cells = cells.get(i);
        for j in 0..n_cols {
            let x = LEFT as f64 + cell_w * j as f64;
            match row_cells.and_then(|r| r.get(j)).and_then(|c| c.as_ref()) {
                Some(c) => {
                    svg.push_str(&format!("<g><title>{}</title>", esc(&c.title)));
                    svg.push_str(&format!(
                        "<rect x=\"{x:.1}\" y=\"{y}\" width=\"{:.1}\" height=\"{bar_h}\" rx=\"1\" fill=\"{}\" fill-opacity=\"{:.2}\"/>",
                        cell_w - 1.0,
                        c.color,
                        c.intensity.clamp(0.08, 1.0)
                    ));
                    // The count in the cell, with a dark halo so it reads
                    // on a pale cell as well as on a saturated one.
                    if cell_w >= 20.0 && !c.value.is_empty() {
                        svg.push_str(&format!(
                            "<text class=\"ch-cell\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" \
                             stroke=\"#0b0e14\" stroke-width=\"2.4\" paint-order=\"stroke\">{}</text>",
                            x + (cell_w - 1.0) / 2.0,
                            y as f64 + bar_h as f64 / 2.0 + 4.0,
                            esc(&c.value)
                        ));
                    }
                    svg.push_str("</g>");
                }
                None => {
                    // An empty bucket still gets a cell, so the grid reads
                    // as a grid.
                    svg.push_str(&format!(
                        "<rect class=\"ch-track\" x=\"{x:.1}\" y=\"{y}\" width=\"{:.1}\" height=\"{bar_h}\" rx=\"1\"/>",
                        cell_w - 1.0
                    ));
                }
            }
        }
    }

    if legend_h > 0 {
        svg.push_str(&svg_legend(legend, width, (height - 8) as f64));
    }
    svg.push_str("</svg>");
    svg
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

    #[test]
    fn an_empty_chart_still_renders() {
        let svg = column_chart("Nothing", &[], "calls", &[], 480, 200);
        assert!(svg.starts_with("<svg "));
        assert!(svg.ends_with("</svg>"));
    }
}
