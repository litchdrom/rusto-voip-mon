//! Server-rendered SVG charts for the dashboard.
//!
//! The charts are inline SVG rather than a canvas fed by a JSON
//! endpoint: the page then works with JavaScript switched off, and the
//! numbers live in the markup — a screenshot, a copy-paste or a screen
//! reader all see them.
//!
//! Colours are the app's CSS custom properties, so a chart follows the
//! theme instead of hard-coding hex values.

/// Palette — the CSS custom properties of the app's dark theme.
pub const ACCENT: &str = "var(--accent)";
pub const DANGER: &str = "var(--danger)";
pub const WARN: &str = "var(--warn)";
pub const SUCCESS: &str = "var(--success)";
pub const MUTED: &str = "var(--fg-muted)";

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

    /// Attach a hover tooltip to the column.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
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

/// A vertical column chart with an optional stack per column.
///
/// * `y_suffix` is appended to the top axis label ("calls", "%", …).
/// * X labels are thinned out when the columns are too narrow to carry
///   them — a 24-hour chart shows every other hour instead of a smear
///   of overlapping text.
pub fn column_chart(
    title: &str,
    columns: &[Column],
    y_suffix: &str,
    width: u32,
    height: u32,
) -> String {
    const LEFT: u32 = 48;
    const RIGHT: u32 = 12;
    const TOP: u32 = 34;
    const BOTTOM: u32 = 30;

    let plot_w = width.saturating_sub(LEFT + RIGHT).max(1);
    let plot_h = height.saturating_sub(TOP + BOTTOM).max(1);
    let max = columns.iter().map(|c| c.total()).fold(0.0f64, f64::max);
    let top = nice_max(max);

    let mut svg = String::with_capacity(2048 + columns.len() * 160);
    svg.push_str(&format!(
        "<svg class=\"chart\" viewBox=\"0 0 {width} {height}\" role=\"img\" aria-label=\"{}\" \
         preserveAspectRatio=\"xMidYMid meet\" xmlns=\"http://www.w3.org/2000/svg\">",
        esc(title)
    ));
    svg.push_str(&format!(
        "<text class=\"chart-title\" x=\"{LEFT}\" y=\"18\">{}</text>",
        esc(title)
    ));

    // Gridlines + the value axis.
    for i in 0..=4 {
        let frac = i as f64 / 4.0;
        let y = TOP as f64 + plot_h as f64 * (1.0 - frac);
        svg.push_str(&format!(
            "<line class=\"chart-gridline\" x1=\"{LEFT}\" y1=\"{y:.1}\" x2=\"{}\" y2=\"{y:.1}\"/>",
            LEFT + plot_w
        ));
        let label = if i == 4 && !y_suffix.is_empty() {
            format!("{} {}", fmt_num(top), y_suffix)
        } else {
            fmt_num(top * frac)
        };
        svg.push_str(&format!(
            "<text class=\"chart-axis\" x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
            LEFT - 6,
            y + 3.5,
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
            svg.push_str(&format!(
                "<g><title>{}</title>",
                esc(&col.title)
            ));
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
        if col_w >= 24.0 && col.total() > 0.0 {
            svg.push_str(&format!(
                "<text class=\"chart-value\" x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\">{}</text>",
                y - 4.0,
                esc(&fmt_num(col.total()))
            ));
        }
        if !col.title.is_empty() {
            svg.push_str("</g>");
        }
    }

    // X labels — thinned out so they never overlap.
    let min_label_w = 34.0;
    let step = ((min_label_w / col_w).ceil() as usize).max(1);
    for (i, col) in columns.iter().enumerate() {
        if i % step != 0 {
            continue;
        }
        let cx = LEFT as f64 + col_w * (i as f64 + 0.5);
        svg.push_str(&format!(
            "<text class=\"chart-axis\" x=\"{cx:.1}\" y=\"{}\" text-anchor=\"middle\">{}</text>",
            TOP + plot_h + 16,
            esc(&col.label)
        ));
    }

    svg.push_str("</svg>");
    svg
}

/// A horizontal bar chart — the shape that fits phone numbers and SIP
/// codes, where the label matters more than the shape.
///
/// The height follows the number of rows, so the caller only picks the
/// row height.
pub fn bar_chart(title: &str, bars: &[Bar], width: u32, row_h: u32) -> String {
    const LABEL_W: u32 = 150;
    const RIGHT: u32 = 70;
    const TOP: u32 = 34;
    const BOTTOM: u32 = 12;

    let height = TOP + rows_len(bars) * row_h + BOTTOM;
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
    svg.push_str(&format!(
        "<text class=\"chart-title\" x=\"4\" y=\"18\">{}</text>",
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
            "<text class=\"chart-label\" x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
            LABEL_W,
            y as f64 + bar_h as f64 / 2.0 + 4.0,
            esc(&truncate(&bar.label, 22))
        ));
        // A faint track, so a zero-value row still reads as a row.
        svg.push_str(&format!(
            "<rect x=\"{plot_x}\" y=\"{y}\" width=\"{plot_w}\" height=\"{bar_h}\" fill=\"var(--bg-elev-2)\" rx=\"3\"/>"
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
            "<text class=\"chart-value\" x=\"{:.1}\" y=\"{:.1}\">{}</text>",
            plot_x as f64 + w + 6.0,
            y as f64 + bar_h as f64 / 2.0 + 4.0,
            esc(&text)
        ));
    }

    svg.push_str("</svg>");
    svg
}

fn rows_len(bars: &[Bar]) -> u32 {
    bars.len().max(1) as u32
}

/// A legend row — a swatch and a label per series.
pub fn legend(items: &[(&str, &str)]) -> String {
    let mut out = String::from("<div class=\"chart-legend\">");
    for (color, label) in items {
        out.push_str(&format!(
            "<span class=\"lg-item\"><span class=\"lg-swatch\" style=\"background:{color}\"></span>{}</span>",
            esc(label)
        ));
    }
    out.push_str("</div>");
    out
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
        let svg = column_chart("Calls", &cols, "calls", 480, 200);
        assert!(svg.starts_with("<svg "), "got: {svg}");
        assert!(svg.contains("Calls"), "got: {svg}");
        assert!(svg.contains("00:00"), "got: {svg}");
        assert!(svg.contains(">7<"), "the column value must be on the chart: {svg}");
        assert!(svg.ends_with("</svg>"));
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
        let svg = bar_chart("Top callers", &bars, 480, 22);
        assert!(svg.contains("Top callers"), "got: {svg}");
        assert!(svg.contains("+15551234567"), "got: {svg}");
        assert!(svg.contains("12 \u{b7} 4m"), "got: {svg}");
    }

    #[test]
    fn an_empty_chart_still_renders() {
        let svg = column_chart("Nothing", &[], "calls", 480, 200);
        assert!(svg.starts_with("<svg "));
        assert!(svg.ends_with("</svg>"));
    }
}
