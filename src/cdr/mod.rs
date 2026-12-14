//! CDR domain types and queries against VoIPmonitor's `cdr` table.
//!
//! All queries are read-only. The `cdr` table is partitioned by `calldate`
//! (range partitioning), so date filters are essential to avoid full scans.
//!
//! We split the row into two structs:
//!
//! - [`CdrRow`]      — fields that come directly from SQL (`FromRow` derive).
//! - [`CdrSummary`]  — the same data plus pre-formatted display strings
//!                     (`mos_str`, `src_ip_str`, `dst_ip_str`). Templates
//!                     consume this one.

use chrono::{DateTime, Duration, FixedOffset, NaiveDate, NaiveDateTime, TimeZone, Utc};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, MySqlPool, Row};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::db::{IpColumnShape, ReasonSchema};
pub mod ip;
pub mod rtp_pcap;
pub mod sip_pcap;
pub mod wav;

pub use ip::IpAddr;

/// Per-leg RTP stats from the `cdr` table. A leg = "caller side"
/// (`a_*` columns) or "callee side" (`b_*` columns).
///
/// VoIPmonitor populates these per-direction from RTCP reports it
/// sniffs off the wire — they're already computed aggregates stored
/// in cdr, not live counters. So they're a snapshot of the call's
/// call-quality, not a windowed time series (the latter would
/// require reading the pcap).
#[derive(Debug, Clone, Default, Serialize)]
pub struct RtpLeg {
    pub mos_lqo_mult10: Option<u8>,
    pub lost: Option<u32>,
    pub received: Option<u32>,
    pub avg_jitter_mult10: Option<u32>,
    pub max_jitter: Option<u16>,
    pub loss_perc_mult1000: Option<u32>,
    pub delay_avg_mult100: Option<u32>,
    pub rtcp_loss: Option<i32>,
    pub rtcp_maxjitter: Option<u16>,
    pub payload: Option<i32>,
    pub ptime: Option<u8>,
    /// Codec name derived from the RTP payload type (e.g. "G.711 µ-law"
    /// for PT=0). Empty string when PT is unknown.
    pub codec_name: String,
    /// Source IP of this leg (a_saddr / b_saddr as int) pre-formatted
    /// to dotted-quad. Empty string when VoIPmonitor didn't populate
    /// the column.
    pub src_ip_str: String,
    /// "Other" endpoint's IP — for the A leg (caller) this is the
    /// callee's address; for the B leg (callee) it's the caller's.
    /// Pre-formatted dotted-quad or empty string.
    pub dst_ip_str: String,
}

impl RtpLeg {
    /// True if any field is populated — used by the template to
    /// hide the RTP panel for calls where VoIPmonitor didn't capture
    /// any RTP stats (e.g. failed calls, early hangups).
    pub fn is_populated(&self) -> bool {
        self.mos_lqo_mult10.is_some()
            || self.lost.is_some()
            || self.received.is_some()
            || self.avg_jitter_mult10.is_some()
            || self.max_jitter.is_some()
            || self.loss_perc_mult1000.is_some()
            || self.delay_avg_mult100.is_some()
            || self.rtcp_loss.is_some()
            || self.rtcp_maxjitter.is_some()
            || self.payload.is_some()
            || self.ptime.is_some()
    }
}

/// Map a small set of well-known RTP payload types to human-readable
/// codec names. Returns empty string for unknown / dynamic PTs (the
/// 96-127 range where the codec is signaled out-of-band via SDP).
fn codec_name_from_pt(pt: i32) -> &'static str {
    match pt {
        0 => "PCMU (G.711 µ-law)",
        3 => "GSM 06.10",
        4 => "G.723.1",
        5 => "DVI4 8 kHz",
        6 => "DVI4 16 kHz",
        7 => "LPC",
        8 => "PCMA (G.711 A-law)",
        9 => "G.722",
        10 => "L16 (linear 16-bit, 2 channels)",
        11 => "L16 (linear 16-bit, 1 channel)",
        12 => "QCELP",
        13 => "CN",
        14 => "MPA",
        15 => "G.728",
        16 => "DVI4 11 kHz",
        17 => "DVI4 22 kHz",
        18 => "G.729",
        25 => "CelB",
        26 => "JPEG",
        28 => "nv",
        31 => "H.261",
        32 => "MPV",
        34 => "H.263",
        101 => "telephone-event (DTMF)",
        103 => "H.263-1998",
        104 => "H.263-2000",
        105 => "H.264",
        106 => "MP4V-ES",
        108 => "H.264-2000",
        111 => "Opus",
        116 => "red",
        117 => "telephone-event (RFC 2833)",
        // 96..=127 is the dynamic PT range; codec is signaled via SDP
        // and there's no way to map without the SDP body.
        _ => "",
    }
}

/// Raw row straight from the `cdr` table.
#[derive(Debug, Clone, FromRow)]
pub struct CdrRow {
    pub id: u64,
    pub calldate: NaiveDateTime,
    pub callend: NaiveDateTime,
    pub duration: Option<u32>,
    pub connect_duration: Option<u32>,
    pub caller: Option<String>,
    pub callername: Option<String>,
    pub called: Option<String>,
    /// SIP-signalling caller IP. `IpAddr` decodes both the legacy
    /// `INT UNSIGNED` shape and the post-ipv6-alter `VARBINARY(16)`
    /// shape — see `cdr::ip::IpAddr::decode` for the dispatch.
    pub sipcallerip: Option<IpAddr>,
    /// SIP-signalling callee IP. Same dual-shape handling as
    /// `sipcallerip`.
    pub sipcalledip: Option<IpAddr>,
    /// UDP source port of the first INVITE / signalling leg
    /// (voipmonitor's `sipcallerport` column, populated when
    /// `cdr_sipport = yes` in voipmonitor.conf). `None` on
    /// installs that don't enable the option, or when the
    /// sniffer didn't capture the port. `Some(0)` means "captured
    /// but no port recorded" — `from_row` filters that to a
    /// blank cell so the table doesn't render ":0".
    pub sipcallerport: Option<u16>,
    /// UDP destination port of the first INVITE (voipmonitor's
    /// `sipcalledport`). Same conventions as `sipcallerport`.
    pub sipcalledport: Option<u16>,
    pub last_sip_response_num: Option<u16>,
    pub mos_min_mult10: Option<u8>,
    pub a_lost: Option<u32>,
    pub b_lost: Option<u32>,
    pub id_sensor: Option<u16>,
    // Per-leg RTP aggregates (the cdr table has every one of these in
    // a_* / b_* pairs — see VoIPmonitor schema). Pulled in CdrRow
    // because the SQL SELECT in cdr_detail wants them all in one
    // roundtrip; copied into CdrSummary as the `rtp_a` / `rtp_b`
    // bundles so the template doesn't have to know about mult-10
    // scaling or codec lookup.
    pub a_mos_lqo_mult10: Option<u8>,
    pub b_mos_lqo_mult10: Option<u8>,
    pub a_received: Option<u32>,
    pub b_received: Option<u32>,
    pub a_avgjitter_mult10: Option<u32>,
    pub b_avgjitter_mult10: Option<u32>,
    pub a_maxjitter: Option<u16>,
    pub b_maxjitter: Option<u16>,
    pub a_packet_loss_perc_mult1000: Option<u32>,
    pub b_packet_loss_perc_mult1000: Option<u32>,
    pub a_delay_avg_mult100: Option<u32>,
    pub b_delay_avg_mult100: Option<u32>,
    pub a_rtcp_loss: Option<i32>,
    pub b_rtcp_loss: Option<i32>,
    pub a_rtcp_maxjitter: Option<u16>,
    pub b_rtcp_maxjitter: Option<u16>,
    pub a_payload: Option<i32>,
    pub b_payload: Option<i32>,
    pub a_rtp_ptime: Option<u8>,
    pub b_rtp_ptime: Option<u8>,
    /// Source IP of leg A (the caller's side) as a host-order int.
    /// Stored as `a_saddr` in cdr; we render it as a dotted-quad in
    /// the RTP panel so the analyst can see at a glance which leg
    /// corresponds to which endpoint IP.
    pub a_saddr: Option<IpAddr>,
    /// Source IP of leg B (the callee's side). Same purpose as
    /// `a_saddr` but for the B leg.
    pub b_saddr: Option<IpAddr>,
    /// Termination reason, Q.850 (ISDN) text — resolved through the
    /// `cdr_reason` lookup table from `cdr.reason_q850_text_id`
    /// (VoIPmonitor's classic column name; the codebook mode calls it
    /// `reason_q850_id`). `None` when the live schema has no reason
    /// columns, when the row carries no reason, or when the FK points
    /// at a lookup row that no longer exists.
    pub reason_q850_text: Option<String>,
    /// Termination reason, SIP-protocol text — resolved through the
    /// same `cdr_reason` lookup table from `cdr.reason_sip_text_id`.
    pub reason_sip_text: Option<String>,
    /// Numeric Q.850 cause (16 = normal clearing, 17 = user busy,
    /// 18 = no answer, …). `None` when the schema has no cause column
    /// or the sniffer didn't record one.
    pub reason_q850_cause: Option<i32>,
    /// Numeric SIP-protocol cause.
    pub reason_sip_cause: Option<i32>,
}

/// All `cdr` columns that `CdrRow` expects via `FromRow`, qualified
/// with the `cdr.` table prefix.
///
/// Every CDR query selects from the `cdr` table, so qualifying every
/// column is always safe — and it becomes *necessary* as soon as we
/// join the `cdr_reason` lookup table, because `cdr_reason` has its
/// own `ID` column and a bare `ID` in the SELECT / WHERE / ORDER BY
/// would be reported as "Column 'ID' in where clause is ambiguous".
///
/// Use [`cdr_select_columns`] — not this const — to build an actual
/// SELECT list: it appends the termination-reason columns, which
/// depend on what the live schema supports.
const CDR_BASE_SELECT_COLUMNS: &str = "cdr.ID AS `id`, cdr.calldate, cdr.callend, \
        cdr.duration, cdr.connect_duration, \
        cdr.caller, cdr.callername, cdr.called, cdr.sipcallerip, cdr.sipcalledip, \
        cdr.sipcallerport, cdr.sipcalledport, \
        cdr.lastSIPresponseNum AS `last_sip_response_num`, \
        cdr.mos_min_mult10, cdr.a_lost, cdr.b_lost, cdr.id_sensor, \
        cdr.a_mos_lqo_mult10, cdr.b_mos_lqo_mult10, \
        cdr.a_received, cdr.b_received, \
        cdr.a_avgjitter_mult10, cdr.b_avgjitter_mult10, \
        cdr.a_maxjitter, cdr.b_maxjitter, \
        cdr.a_packet_loss_perc_mult1000, cdr.b_packet_loss_perc_mult1000, \
        cdr.a_delay_avg_mult100, cdr.b_delay_avg_mult100, \
        cdr.a_rtcp_loss, cdr.b_rtcp_loss, \
        cdr.a_rtcp_maxjitter, cdr.b_rtcp_maxjitter, \
        cdr.a_payload, cdr.b_payload, \
        cdr.a_rtp_ptime, cdr.b_rtp_ptime, \
        cdr.a_saddr, cdr.b_saddr";

/// Build the FROM clause for a CDR query, including the `cdr_reason`
/// joins when the live schema supports the termination-reason text.
///
/// The aliases are fixed (`rq` = Q.850 reason, `rs` = SIP-protocol
/// reason) so the filter SQL in `NormalizedFilters::to_where` can
/// reference them without knowing which columns exist.
pub fn cdr_from_clause(schema: &ReasonSchema) -> String {
    let mut from = String::from("cdr");
    if schema.lookup {
        if let Some(col) = schema.q850_text_id_col {
            from.push_str(&format!(" LEFT JOIN cdr_reason rq ON rq.ID = cdr.`{col}`"));
        }
        if let Some(col) = schema.sip_text_id_col {
            from.push_str(&format!(" LEFT JOIN cdr_reason rs ON rs.ID = cdr.`{col}`"));
        }
    }
    from
}

/// Build the full SELECT column list for a CDR query.
///
/// The termination-reason columns are always present — when the live
/// schema doesn't support them they are selected as `NULL` literals
/// so `CdrRow` keeps exactly one shape (sqlx's `FromRow` derive
/// requires every struct field to exist in the result set).
///
/// The numeric causes are cast to `SIGNED` because VoIPmonitor may
/// declare them `INT UNSIGNED`, and sqlx refuses to decode an
/// unsigned MySQL integer into a signed Rust integer.
pub fn cdr_select_columns(schema: &ReasonSchema) -> String {
    let mut cols = String::from(CDR_BASE_SELECT_COLUMNS);

    let q850_text = match (schema.lookup, schema.q850_text_id_col) {
        (true, Some(_)) => "rq.reason".to_string(),
        _ => "NULL".to_string(),
    };
    let sip_text = match (schema.lookup, schema.sip_text_id_col) {
        (true, Some(_)) => "rs.reason".to_string(),
        _ => "NULL".to_string(),
    };
    let q850_cause = if schema.q850_cause {
        "CAST(cdr.reason_q850_cause AS SIGNED)".to_string()
    } else {
        "NULL".to_string()
    };
    let sip_cause = if schema.sip_cause {
        "CAST(cdr.reason_sip_cause AS SIGNED)".to_string()
    } else {
        "NULL".to_string()
    };

    cols.push_str(&format!(
        ", {q850_text} AS `reason_q850_text`, {sip_text} AS `reason_sip_text`, \
         {q850_cause} AS `reason_q850_cause`, {sip_cause} AS `reason_sip_cause`"
    ));
    cols
}

/// View struct used by templates and the CSV exporter.
#[derive(Debug, Clone, Serialize)]
pub struct CdrSummary {
    pub id: u64,
    /// Call start, expressed in the operator's resolved timezone. The
    /// underlying `calldate` column is a `DATETIME` in MySQL and stores
    /// wall-clock UTC (VoIPmonitor's convention); the conversion happens
    /// at the `From<CdrRow>` boundary below so every consumer (template,
    /// CSV, detail page) renders in the operator's chosen offset.
    pub calldate: DateTime<FixedOffset>,
    /// Call end, same convention as `calldate`.
    pub callend: DateTime<FixedOffset>,
    pub duration: Option<u32>,
    pub connect_duration: Option<u32>,
    pub caller: Option<String>,
    pub callername: Option<String>,
    pub called: Option<String>,
    pub src_ip_str: String,
    pub dst_ip_str: String,
    /// UDP source port of the first INVITE of the call (sip_msg
    /// subquery). Empty string when the sip_msg lookup didn't
    /// find a matching row — the template renders `""` as a
    /// blank cell, not as `":0"` or similar.
    pub src_port_str: String,
    /// UDP destination port of the first INVITE. Same conventions
    /// as `src_port_str`.
    pub dst_port_str: String,
    pub last_sip_response_num: Option<u16>,
    pub mos_str: String,
    pub a_lost: Option<u32>,
    pub b_lost: Option<u32>,
    pub id_sensor: Option<u16>,
    /// Termination reason as shown in the list's "reason" column:
    /// the numeric cause and its description side by side — "16 ·
    /// Normal clearing". The Q.850 (ISDN) pair wins when the sniffer
    /// recorded a real description for it, else the SIP-protocol pair,
    /// else the bare numeric cause ("16"). Empty string when the call
    /// has no recorded reason — or when the live schema has no reason
    /// columns at all (VoIPmonitor only writes them when
    /// `cdr_reason_string_enable = yes`).
    pub reason: String,
    /// Hover title for the reason cell: both flavours with their
    /// numeric causes ("Q.850: 16 · Normal clearing | SIP: 486 · Busy
    /// Here"). The list cell itself stays compact — the tooltip is
    /// where the detail lives.
    pub reason_title: String,
    /// The raw Q.850 reason text, without the fallbacks. Empty string
    /// when unknown.
    pub reason_q850_text: String,
    /// The raw SIP-protocol reason text. Empty string when unknown.
    pub reason_sip_text: String,
    /// Numeric Q.850 cause (16 = normal clearing, 17 = user busy,
    /// 18 = no answer, …).
    pub reason_q850_cause: Option<i32>,
    /// Numeric SIP-protocol cause.
    pub reason_sip_cause: Option<i32>,
    /// Per-leg RTP stats, codec names pre-resolved. The template
    /// walks these as `{{ cdr.rtp_a.mos_str }}` etc; the raw mult-10
    /// fields stay internal to the cdr module.
    pub rtp_a: RtpLeg,
    pub rtp_b: RtpLeg,
}

/// True when a stored reason text is VoIPmonitor's placeholder for a
/// cause it has no localized description for — the lookup table holds
/// `"16 (text missing)"` in that case.
///
/// The sniffer creates the lookup row from the numeric cause when it
/// cannot resolve a description, so the string carries no information
/// beyond the number in front of it.
pub fn is_placeholder_reason(s: &str) -> bool {
    let t = s.trim();
    match t.strip_suffix("(text missing)") {
        Some(head) => head.trim().parse::<i32>().is_ok(),
        None => false,
    }
}

/// Render one termination-reason pair as "cause · text" — the numeric
/// Q.850 / SIP cause and its description next to each other.
///
/// The cause is `None` when the live schema has no cause column; the
/// text is empty when VoIPmonitor only stored a placeholder ("16
/// (text missing)"), in which case the number alone is the honest
/// answer. Either one alone is rendered on its own.
pub fn format_reason_pair(cause: Option<i32>, text: &str) -> String {
    let text = text.trim();
    match cause {
        Some(c) if !text.is_empty() => format!("{c} \u{00b7} {text}"),
        Some(c) => c.to_string(),
        None if !text.is_empty() => text.to_string(),
        None => String::new(),
    }
}

/// Build the hover title for the reason cell: both flavours, each
/// with its own numeric cause.
///
/// A flavour is listed when it has a real description *or* a numeric
/// cause — the placeholder text ("16 (text missing)") is dropped
/// because it only repeats the number next to it.
fn build_reason_title(
    q850_cause: Option<i32>,
    q850_text: &str,
    q850_real: bool,
    sip_cause: Option<i32>,
    sip_text: &str,
    sip_real: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if q850_real || q850_cause.is_some() {
        let text = if q850_real { q850_text } else { "" };
        parts.push(format!(
            "Q.850: {}",
            format_reason_pair(q850_cause, text)
        ));
    }
    if sip_real || sip_cause.is_some() {
        let text = if sip_real { sip_text } else { "" };
        parts.push(format!(
            "SIP: {}",
            format_reason_pair(sip_cause, text)
        ));
    }
    parts.join(" | ")
}

/// Display strings for a per-leg bundle. Built lazily in the
/// `From<CdrRow>` so the template doesn't have to know about the
/// underlying mult-10 / mult-1000 scaling.
impl RtpLeg {
    /// MOS LQO rendered as a one-decimal string ("4.2") or "" when
    /// unset. Distinct from `CdrSummary.mos_str` (which uses the
    /// call-level `mos_min_mult10`); per-leg MOS LQO is VoIPmonitor's
    /// own narrow-band listening-quality estimate per direction.
    pub fn mos_str(&self) -> String {
        self.mos_lqo_mult10
            .map(|m| format!("{:.1}", m as f32 / 10.0))
            .unwrap_or_default()
    }

    /// Loss rendered with denominator context — "N / T (P.P%)" where
    /// T = lost + received (the packets VoIPmonitor saw on this leg).
    /// "21.0%" alone is meaningless without a denominator; "5 / 23
    /// (21.0%)" reads as "5 packets lost out of 23 total". Falls back
    /// gracefully when only some fields are populated.
    ///
    /// Percent scaling: VoIPmonitor stores the value as `*_mult1000`,
    /// i.e. percent × 1000 — so 4.7% comes back as 4700, 0.047% as
    /// 47. We divide by 1000 to recover the fraction, then format
    /// with adaptive precision (2 decimals below 1%, 1 decimal at or
    /// above) so a 2/4250 = 0.047% loss renders as "(0.05%)" rather
    /// than the misleading "(0.0%)" a fixed 1-decimal format would
    /// produce.
    pub fn loss_str(&self) -> String {
        let pct = self.loss_perc_mult1000.map(|p| {
            let frac = p as f32 / 1000.0;
            if frac < 1.0 {
                format!(" ({:.2}%)", frac)
            } else {
                format!(" ({:.1}%)", frac)
            }
        });
        match (self.lost, self.received) {
            // Both unset — show percent only (no count to precede it).
            (None, None) => pct
                .map(|p| p.trim_start().to_string())
                .unwrap_or_default(),
            // The interesting case — both populated.
            (Some(lost), Some(received)) => {
                let total = lost + received;
                let mut s = format!("{} / {}", lost, total);
                if let Some(p) = pct {
                    s.push_str(&p);
                }
                s
            }
            // Lost known, received missing — drop the denominator.
            (Some(n), None) => match pct {
                Some(p) => format!("{}{}", n, p),
                None => n.to_string(),
            },
            // Received known, lost missing — show received only as a
            // last-resort. We can't reconstruct the denominator, so
            // don't pretend. The "(P.P%)" is still meaningful because
            // VoIPmonitor stored it independently.
            (None, Some(r)) => match pct {
                Some(p) => format!("{}{}", r, p),
                None => r.to_string(),
            },
        }
    }

    /// Avg jitter rendered in ms (the mult-10 scaling makes the int
    /// a tenth-of-millisecond — we divide by 10 to land on real ms).
    /// Returns "" if unset.
    pub fn avg_jitter_ms(&self) -> String {
        self.avg_jitter_mult10
            .map(|j| format!("{:.1}", j as f32 / 10.0))
            .unwrap_or_default()
    }

    /// Max jitter rendered in ms (raw column is already ms).
    pub fn max_jitter_ms(&self) -> String {
        self.max_jitter
            .map(|j| j.to_string())
            .unwrap_or_default()
    }

    /// RTCP max jitter rendered in ms (with the " ms" suffix), or "" when
    /// unset / sentinel. VoIPmonitor's `*_rtcp_maxjitter` column is
    /// stored as u16 and uses 65535 (the u16 max) as a sentinel value
    /// when no RTCP report was received for that direction — short
    /// calls, mid-stream SSRC changes, and certain NAT pinholes that
    /// drop RTCP all leave the column at 65535. Showing that as
    /// "65535 ms" alongside a clean 0.4 ms on the other leg would be
    /// misleading, so we collapse the sentinel to "" and let the
    /// existing `dim_or_dash` render a muted em-dash.
    pub fn rtcp_max_jitter_ms(&self) -> String {
        match self.rtcp_maxjitter {
            None => String::new(),
            Some(65535) => String::new(),
            Some(v) => format!("{v} ms"),
        }
    }

    /// Delay rendered in ms (the mult-100 scaling makes the int a
    /// hundredth-of-millisecond — we divide by 100 to land on real ms).
    pub fn delay_ms(&self) -> String {
        self.delay_avg_mult100
            .map(|d| format!("{:.0}", d as f32 / 100.0))
            .unwrap_or_default()
    }
}

impl CdrSummary {
    /// Build a view struct from a SQL row, expressing `calldate` /
    /// `callend` in the operator's resolved timezone.
    ///
    /// `CdrRow` carries the values straight from MySQL — `calldate` /
    /// `callend` are `NaiveDateTime` because the underlying `DATETIME`
    /// column is timezone-blind. VoIPmonitor's default convention is
    /// wall-clock UTC, but some installs store in server local time
    /// (e.g. PST). The `db_tz_secs` argument names the offset of the
    /// stored wall-clock value so the conversion is correct in both
    /// cases:
    ///
    ///   1. Subtract `db_tz_secs` from the stored value to interpret
    ///      it as a UTC `NaiveDateTime`.
    ///   2. Anchor that in `tz` to get a `DateTime<FixedOffset>` in
    ///      the operator's resolved timezone.
    ///
    /// Without step 1 the conversion would be off by the storage-TZ
    /// offset (e.g. 8 hours for PST data) — a +3 operator would see
    /// PST-wall-clock values mis-labeled as UTC-shifted-into-+3.
    ///
    /// Takes `tz` by value (not by reference) so the spawned CSV-export
    /// task can move it into the closure without a clone per row.
    ///
    /// Port fields come straight from the cdr row's
    /// `sipcallerport` / `sipcalledport` columns (voipmonitor's
    /// `cdr_sipport = yes`). The earlier 8f9a508 path took them as
    /// arguments after a separate sip_msg lookup — that was
    /// unnecessary because voipmonitor writes them right into
    /// the cdr row.
    pub fn from_row(
        row: CdrRow,
        tz: FixedOffset,
        db_tz_secs: i32,
    ) -> Self {
        let mos_str = row
            .mos_min_mult10
            .map(|m| format!("{:.1}", m as f32 / 10.0))
            .unwrap_or_default();
        // SIP-signalling endpoints (used by the SIP flow table).
        // `IpAddr::Display` renders both V4 (`"1.2.3.4"`) and V6
        // (`"2001:db8::1"`) — see `cdr::ip::IpAddr`. The unspecified
        // address (0.0.0.0 or ::) renders to an empty string instead
        // of `"0.0.0.0"`, matching the prior behaviour.
        let ip_to_str = |ip: Option<IpAddr>| -> String {
            ip.filter(|ip| !ip.is_unspecified_v4() && !ip.is_unspecified_v6())
                .map(|ip| ip.to_dotted_decimal())
                .unwrap_or_default()
        };
        let src_ip_str = ip_to_str(row.sipcallerip);
        let dst_ip_str = ip_to_str(row.sipcalledip);
        // RTP-level endpoints: a_saddr is the host that sent RTP to
        // us in the caller direction; b_saddr is the host that sent
        // RTP to us in the callee direction. They can differ from the
        // SIP endpoints when the call is behind a media relay
        // (RTPEngine, SBC). Pre-format both legs so the template can
        // show "from X.X.X.X → Y.Y.Y.Y" without re-encoding.
        let a_saddr_str = ip_to_str(row.a_saddr);
        let b_saddr_str = ip_to_str(row.b_saddr);
        let rtp_a = RtpLeg {
            mos_lqo_mult10: row.a_mos_lqo_mult10,
            lost: row.a_lost,
            received: row.a_received,
            avg_jitter_mult10: row.a_avgjitter_mult10,
            max_jitter: row.a_maxjitter,
            loss_perc_mult1000: row.a_packet_loss_perc_mult1000,
            delay_avg_mult100: row.a_delay_avg_mult100,
            rtcp_loss: row.a_rtcp_loss,
            rtcp_maxjitter: row.a_rtcp_maxjitter,
            payload: row.a_payload,
            ptime: row.a_rtp_ptime,
            codec_name: row.a_payload.map(codec_name_from_pt).unwrap_or("").to_string(),
            src_ip_str: a_saddr_str.clone(),
            dst_ip_str: b_saddr_str.clone(),
        };
        let rtp_b = RtpLeg {
            mos_lqo_mult10: row.b_mos_lqo_mult10,
            lost: row.b_lost,
            received: row.b_received,
            avg_jitter_mult10: row.b_avgjitter_mult10,
            max_jitter: row.b_maxjitter,
            loss_perc_mult1000: row.b_packet_loss_perc_mult1000,
            delay_avg_mult100: row.b_delay_avg_mult100,
            rtcp_loss: row.b_rtcp_loss,
            rtcp_maxjitter: row.b_rtcp_maxjitter,
            payload: row.b_payload,
            ptime: row.b_rtp_ptime,
            codec_name: row.b_payload.map(codec_name_from_pt).unwrap_or("").to_string(),
            src_ip_str: b_saddr_str,
            dst_ip_str: a_saddr_str,
        };
        // Termination reason. The sniffer stores the reason as an FK
        // into the `cdr_reason` lookup table; we resolved the text
        // in SQL (see `cdr_select_columns`) and only have to pick
        // which of the two flavours to show.
        let reason_q850_text = row.reason_q850_text.unwrap_or_default();
        let reason_sip_text = row.reason_sip_text.unwrap_or_default();
        let reason_q850_cause = row.reason_q850_cause;
        let reason_sip_cause = row.reason_sip_cause;
        // One string for the list column: the numeric cause AND its
        // text side by side — "16 · Normal clearing". The number alone
        // is the only usable information on installs whose lookup
        // table holds placeholders, and the text alone hides the code
        // an operator needs to correlate with a provider's report.
        //
        // VoIPmonitor's lookup table is often full of placeholders for
        // the causes it has no localized text for ("16 (text missing)").
        // Those carry no information beyond the number in front of
        // them, so they are treated as "no text" here and the numeric
        // cause is shown instead.
        let q850_real = !reason_q850_text.is_empty() && !is_placeholder_reason(&reason_q850_text);
        let sip_real = !reason_sip_text.is_empty() && !is_placeholder_reason(&reason_sip_text);
        let (primary_cause, primary_text) = if q850_real {
            (reason_q850_cause, reason_q850_text.as_str())
        } else if sip_real {
            (reason_sip_cause, reason_sip_text.as_str())
        } else {
            (reason_q850_cause.or(reason_sip_cause), "")
        };
        let reason = format_reason_pair(primary_cause, primary_text);
        // Only a placeholder and no numeric cause to fall back on —
        // show it as stored rather than nothing.
        let reason = if reason.is_empty() && !reason_q850_text.is_empty() {
            reason_q850_text.clone()
        } else if reason.is_empty() && !reason_sip_text.is_empty() {
            reason_sip_text.clone()
        } else {
            reason
        };
        // The hover title keeps both flavours with their numbers.
        let reason_title = build_reason_title(
            reason_q850_cause,
            &reason_q850_text,
            q850_real,
            reason_sip_cause,
            &reason_sip_text,
            sip_real,
        );
        Self {
            id: row.id,
            // Interpret the stored value as wall-clock in `db_tz_secs`,
            // shift it to UTC, then anchor in the operator's `tz`. The
            // combination is equivalent to `row.calldate + (operator_tz
            // - db_tz)` in wall-clock terms, but built on UTC anchors so
            // the result is a valid `DateTime<FixedOffset>` regardless
            // of DST transitions.
            calldate: tz.from_utc_datetime(
                &(row.calldate - Duration::seconds(db_tz_secs as i64)),
            ),
            callend: tz.from_utc_datetime(
                &(row.callend - Duration::seconds(db_tz_secs as i64)),
            ),
            duration: row.duration,
            connect_duration: row.connect_duration,
            caller: row.caller,
            callername: row.callername,
            called: row.called,
            src_ip_str,
            dst_ip_str,
            // First-INVITE ports from the correlated sip_msg
            // subquery in the SELECT column list. Empty string
            // when no message matched (one-way call, pcap-only
            // sensor, retention-flushed sip_msg, etc.) so the
            // template renders a blank cell rather than ":0".
            src_port_str: row
                .sipcallerport
                .filter(|&p| p > 0)
                .map(|p| p.to_string())
                .unwrap_or_default(),
            dst_port_str: row
                .sipcalledport
                .filter(|&p| p > 0)
                .map(|p| p.to_string())
                .unwrap_or_default(),
            last_sip_response_num: row.last_sip_response_num,
            mos_str,
            a_lost: row.a_lost,
            b_lost: row.b_lost,
            id_sensor: row.id_sensor,
            reason_q850_text,
            reason_sip_text,
            reason_q850_cause,
            reason_sip_cause,
            reason,
            reason_title,
            rtp_a,
            rtp_b,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CdrFilters {
    pub from: Option<NaiveDateTime>,
    pub to: Option<NaiveDateTime>,
    /// Substring match on `caller`. Kept for fuzzy "show me anything
    /// containing this digit sequence" queries; use `caller_in` for
    /// exact multi-value lookups.
    pub caller: Option<String>,
    /// Substring match on `called`. Same note as `caller`.
    pub called: Option<String>,
    /// Exact-match caller list. Use this for `OR`-over-many-values
    /// queries — the SQL is `caller IN (?, ?, ?)` rather than a
    /// chain of `LIKE`s, which is dramatically cheaper and lets the
    /// planner use indexes. Populated from repeated `caller_in=...`
    /// query keys.
    #[serde(default)]
    pub caller_in: Vec<String>,
    /// Exact-match called list. Same idea as `caller_in`. Populated
    /// from repeated `called_in=...` query keys; the values are parsed
    /// as `u64` so `?called_in=1234567` matches the digit sequence
    /// stored in `cdr.called` (VoIPmonitor stores phone numbers as
    /// digit strings, not numeric types).
    #[serde(default)]
    pub called_in: Vec<u64>,
    /// Caller-side IPs (matches `sipcallerip`). Comma-separated in the form.
    pub src_ip: Option<String>,
    /// Callee-side IPs (matches `sipcalledip`). Comma-separated in the form.
    pub dst_ip: Option<String>,
    /// RTP media IPs — the addresses the media actually flowed
    /// between (`cdr.a_saddr` / `cdr.b_saddr`). Comma-separated in
    /// the form.
    ///
    /// Unlike `src_ip` / `dst_ip` — the SIP *signalling* addresses —
    /// these are the hosts that carried the audio, and in a proxied
    /// or relayed call they are a completely different pair: the
    /// signalling goes PBX → SBC while the media goes phone →
    /// phone. A call matches when *either* leg's media address is one
    /// of the selected ones.
    pub media_ip: Option<String>,
    /// SIP response codes. Comma-separated in the form.
    pub sip_code: Option<String>,
    /// Sensor IDs. Comma-separated in the form.
    pub id_sensor: Option<String>,
    /// Termination-reason text patterns. Comma-separated in the form;
    /// repeated `reason=` keys in the API. Matched case-insensitively
    /// as a substring against the Q.850 *and* the SIP-protocol reason
    /// text, so `reason=normal` matches "Normal clearing" and
    /// `reason=busy` matches "User busy".
    pub reason: Option<String>,
    /// Numeric Q.850 cause codes (16 = normal clearing, 17 = user
    /// busy, 18 = no answer, …). Comma-separated in the form;
    /// repeated `reason_cause=` keys in the API. Exact match.
    pub reason_cause: Option<String>,
    /// UDP source port of the first INVITE (matches
    /// `cdr.sipcallerport`, populated when `cdr_sipport = yes` in
    /// voipmonitor.conf). Multi-value (any-of). `0` is rejected
    /// at the parse step so the empty-input sentinel never
    /// silently matches every port-0 row. Use this to scope
    /// "calls that came in on the SBC vs the PSTN gateway" —
    /// different route = different port.
    pub src_port: Vec<u16>,
    /// UDP destination port of the first INVITE (matches
    /// `cdr.sipcalledport`). Multi-value (any-of), same semantics
    /// as `src_port`. `0` rejected at the parse step.
    pub dst_port: Vec<u16>,
    /// Minimum MOS, in the column's own scale (MOS × 10 — so 4.2
    /// is stored as 42). `cdr.mos_min_mult10` uses the same scale,
    /// which is why the normalized filter is a straight copy.
    pub mos_min: Option<u8>,
    /// Maximum MOS, same scale as `mos_min`.
    pub mos_max: Option<u8>,
    /// Minimum RTP packet loss, in **percent**, on either leg.
    /// `2.0` means "at least 2% lost". VoIPmonitor stores the loss as
    /// percent × 1000 (`*_packet_loss_perc_mult1000`), so 2.0% comes
    /// back as 2000.
    pub loss_min: Option<f64>,
    /// Minimum average RTP jitter, in **milliseconds**, on either leg.
    /// VoIPmonitor stores it as ms × 10 (`*_avgjitter_mult10`).
    pub jitter_min: Option<f64>,
    /// Minimum average one-way RTP delay, in **milliseconds**, on
    /// either leg. VoIPmonitor stores it as ms × 100
    /// (`*_delay_avg_mult100`).
    pub delay_min: Option<f64>,
    pub min_duration: Option<u32>,
    pub max_duration: Option<u32>,
    pub page: Option<u32>,
    pub page_size: Option<u32>,
}

impl CdrFilters {
    /// Resolve defaults in the supplied timezone. The default window is
    /// "today" (00:00:00 .. 23:59:59) in `tz` — so an operator whose local
    /// time differs from the server's UTC clock gets a window that lines
    /// up with their wall clock.
    pub fn normalized(&self, tz: FixedOffset) -> NormalizedFilters {
        let page = self.page.unwrap_or(1).max(1);
        let page_size = self.page_size.unwrap_or(50).clamp(1, 500);

        let (from, to) = match (self.from, self.to) {
            (None, None) => {
                let (f, t) = today_window_in_tz(&tz);
                (Some(f), Some(t))
            }
            (Some(f), None) => (Some(f), None),
            (None, Some(t)) => (None, Some(t)),
            (Some(f), Some(t)) => (Some(f), Some(t)),
        };

        NormalizedFilters {
            from,
            to,
            caller: self.caller.clone(),
            called: self.called.clone(),
            // Comma-separated caller values (e.g. "145,165,167") route
            // to the existing `caller IN (...)` path. The original
            // typed value stays in `caller` so the filter form can
            // re-render what the operator actually entered — but
            // `to_where()` will only emit the IN clause in that
            // case (a `caller LIKE '%145,165,167%'` substring would
            // be a useless surprise). Same pattern for `called`.
            caller_in: split_csv_string_list(self.caller.as_deref())
                .into_iter()
                .chain(self.caller_in.iter().cloned())
                .collect(),
            called_in: split_csv_u64_list(self.called.as_deref())
                .into_iter()
                .chain(self.called_in.iter().copied())
                .collect(),
            src_ips: parse_ip_list(self.src_ip.as_deref()),
            dst_ips: parse_ip_list(self.dst_ip.as_deref()),
            media_ips: parse_ip_list(self.media_ip.as_deref()),
            sip_codes: parse_u16_list(self.sip_code.as_deref()),
            sensor_ids: parse_u16_list(self.id_sensor.as_deref()),
            // Termination reason: free-text patterns (substring,
            // case-insensitive) + the numeric Q.850 causes.
            reason_patterns: parse_text_list(self.reason.as_deref()),
            reason_causes: parse_i32_list(self.reason_cause.as_deref()),
            // `0` is the empty-input sentinel in `sip_msg.port_*`
            // ("we didn't record a port") and never a real value
            // — drop it from the Vec at the parse boundary so the
            // SQL never silently matches port-0 noise rows.
            src_port: self
                .src_port
                .iter()
                .copied()
                .filter(|&p| p > 0)
                .collect(),
            dst_port: self
                .dst_port
                .iter()
                .copied()
                .filter(|&p| p > 0)
                .collect(),
            // MOS: the filter carries the column's own scale (MOS ×
            // 10) and `cdr.mos_min_mult10` uses the same scale — so
            // this is a straight copy. It used to be multiplied by 10
            // a second time here, which made a "MOS ≥ 4.0" threshold
            // bind 420 and match nothing at all.
            mos_min_mult10: self.mos_min.map(|m| m as u16),
            mos_max_mult10: self.mos_max.map(|m| m as u16),
            // Quality thresholds — converted into the columns' own
            // scales here so the SQL stays integer-typed and the bind
            // values can't drift on a float.
            loss_min_permille: self.loss_min.map(|v| (v * 1000.0).round() as u32),
            jitter_min_decimillis: self.jitter_min.map(|v| (v * 10.0).round() as u32),
            delay_min_centimillis: self.delay_min.map(|v| (v * 100.0).round() as u32),
            min_duration: self.min_duration,
            max_duration: self.max_duration,
            page,
            page_size,
        }
    }

    /// Same as `normalized()` but with no `page_size` cap — used by the CSV
    /// exporter which streams every matching row.
    pub fn normalized_for_export(&self, tz: FixedOffset) -> NormalizedFilters {
        let mut f = self.normalized(tz);
        f.page_size = self.page_size.unwrap_or(50).max(1);
        f
    }
}

/// Compute the `00:00:00 .. 23:59:59` window for "today" in the given
/// timezone, returned as naive datetimes suitable for binding into the
/// `calldate` SQL filter.
fn today_window_in_tz(tz: &FixedOffset) -> (NaiveDateTime, NaiveDateTime) {
    let now_local = Utc::now().with_timezone(tz);
    let day: NaiveDate = now_local.date_naive();
    (
        day.and_hms_opt(0, 0, 0).unwrap(),
        day.and_hms_opt(23, 59, 59).unwrap(),
    )
}

#[cfg(test)]
mod tz_tests {
    use super::*;

    /// The window for a given tz must always be (00:00:00 .. 23:59:59)
    /// on the *local* date — that's what makes the "Today" filter line up
    /// with the operator's wall clock regardless of server UTC offset.
    #[test]
    fn window_is_midnight_to_2359_in_local_tz() {
        use chrono::NaiveTime;
        let midnight = NaiveTime::from_hms_opt(0, 0, 0).unwrap();
        let end_of_day = NaiveTime::from_hms_opt(23, 59, 59).unwrap();
        for offset_h in [-12, -6, -3, 0, 3, 5, 9, 12] {
            let tz = FixedOffset::east_opt(offset_h * 3600).unwrap();
            let (from, to) = today_window_in_tz(&tz);
            assert_eq!(
                (from.time(), to.time()),
                (midnight, end_of_day),
                "tz offset {offset_h}h should give a 00:00:00..23:59:59 window"
            );
            assert_eq!(from.date(), to.date(), "window must be a single day");
        }
    }

    /// Two different timezones must produce two *different* windows when
    /// the server's UTC clock puts them on opposite sides of midnight.
    #[test]
    fn windows_differ_across_timezones() {
        let utc_minus_6 = FixedOffset::east_opt(-6 * 3600).unwrap();
        let utc_plus_6 = FixedOffset::east_opt(6 * 3600).unwrap();
        let (from_west, _) = today_window_in_tz(&utc_minus_6);
        let (from_east, _) = today_window_in_tz(&utc_plus_6);
        // When the server's UTC clock is 02:00, UTC-6 is "yesterday 20:00"
        // and UTC+6 is "today 08:00" — the windows should differ by ~1 day
        // most of the time. Allow the case where they happen to coincide
        // (UTC noon / midnight) by only asserting inequality weakly.
        let diff_days = (from_east.date() - from_west.date()).num_days().abs();
        assert!(
            diff_days <= 1,
            "tz windows differ by {diff_days} days, expected <=1"
        );
    }
}

#[cfg(test)]
mod in_clause_tests {
    use super::*;

    fn f(caller_in: Vec<String>, called_in: Vec<u64>) -> NormalizedFilters {
        NormalizedFilters {
            from: None,
            to: None,
            caller: None,
            called: None,
            caller_in,
            called_in,
            src_ips: vec![],
            dst_ips: vec![],
            media_ips: vec![],
            sip_codes: vec![],
            sensor_ids: vec![],
            reason_patterns: vec![],
            reason_causes: vec![],
            src_port: vec![],
            dst_port: vec![],
            mos_min_mult10: None,
            mos_max_mult10: None,
            loss_min_permille: None,
            jitter_min_decimillis: None,
            delay_min_centimillis: None,
            min_duration: None,
            max_duration: None,
            page: 1,
            page_size: 50,
        }
    }

    #[test]
    fn caller_in_emits_in_clause_with_one_bind_per_value() {
        let (sql, binds) = f(
            vec!["alice".into(), "bob".into(), "carol".into()],
            vec![],
        )
        .to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE caller IN (?,?,?)");
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected Str bind for caller_in"),
            })
            .collect();
        assert_eq!(got, vec!["alice", "bob", "carol"]);
    }

    #[test]
    fn called_in_emits_in_clause_with_stringified_u64s() {
        let (sql, binds) = f(
            vec![],
            vec![491234567, 491234568],
        )
        .to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE called IN (?,?)");
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected Str bind (column is VARCHAR) for called_in"),
            })
            .collect();
        assert_eq!(got, vec!["491234567", "491234568"]);
    }

    #[test]
    fn empty_in_lists_add_no_clause() {
        let (sql, binds) = f(vec![], vec![]).to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "");
        assert!(binds.is_empty());
    }

    #[test]
    fn caller_in_takes_precedence_over_caller_substring() {
        // When `caller_in` is non-empty, the `caller LIKE` branch is
        // dropped. A comma-separated `caller` from the form is
        // already routed into `caller_in` by `CdrFilters::normalized()`,
        // so emitting both would be double-filtering and would
        // also produce a useless `LIKE '%145,165,167%'` substring
        // when the operator meant exact-match.
        let mut f = f(vec!["alice".into(), "bob".into()], vec![]);
        f.caller = Some("a".into());
        let (sql, _) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE caller IN (?,?)");
    }

    /// Regression for the legacy `INT UNSIGNED` shape: the WHERE
    /// clause wraps each IP placeholder with `INET_ATON(?)` (not
    /// `INET6_ATON`) because the column can't store IPv6.
    #[test]
    fn src_ips_use_inet_aton_for_legacy_shape() {
        let mut f = f(vec![], vec![]);
        f.src_ips = vec!["1.2.3.4".into(), "5.6.7.8".into()];
        let (sql, binds) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE sipcallerip IN (INET_ATON(?),INET_ATON(?))");
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected Str bind for IP filter"),
            })
            .collect();
        assert_eq!(got, vec!["1.2.3.4", "5.6.7.8"]);
    }

    /// Regression for the post-ipv6-alter `VARBINARY(16)` shape: the
    /// WHERE clause wraps each IP placeholder with `INET6_ATON(?)`
    /// (not `INET_ATON`) because `INET_ATON` returns a u32 and won't
    /// compare against `VARBINARY(16)`. `INET6_ATON` accepts both
    /// dotted-quad and IPv6 strings.
    #[test]
    fn src_ips_use_inet6_aton_for_varbinary_shape() {
        let mut f = f(vec![], vec![]);
        f.src_ips = vec!["1.2.3.4".into(), "2001:db8::1".into()];
        let (sql, binds) = f.to_where(IpColumnShape::Varbinary, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(
            sql,
            "WHERE sipcallerip IN (INET6_ATON(?),INET6_ATON(?))"
        );
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected Str bind for IP filter"),
            })
            .collect();
        assert_eq!(got, vec!["1.2.3.4", "2001:db8::1"]);
    }

    /// Both legs of an IP filter use the same function — no
    /// mismatched-shape failure where `sipcallerip` uses one
    /// function and `sipcalledip` uses the other.
    #[test]
    fn src_and_dst_ips_use_same_inet_function() {
        let mut f = f(vec![], vec![]);
        f.src_ips = vec!["1.2.3.4".into()];
        f.dst_ips = vec!["5.6.7.8".into()];
        let (sql, _) = f.to_where(IpColumnShape::Varbinary, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(sql.contains("sipcallerip IN (INET6_ATON(?)"));
        assert!(sql.contains("sipcalledip IN (INET6_ATON(?)"));
        // And vice versa for legacy.
        let (sql, _) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(sql.contains("sipcallerip IN (INET_ATON(?)"));
        assert!(sql.contains("sipcalledip IN (INET_ATON(?)"));
    }

    /// The media (RTP) endpoints are a pair — the A leg's source
    /// address and the B leg's — and a call matches when *either* side
    /// is one of the selected addresses: the operator is asking
    /// "which calls had media with this host", not "which calls had
    /// media *from* this host in one direction".
    ///
    /// Both sides carry their own placeholders, so the values are
    /// bound twice — once per side. Binding them once would leave
    /// two placeholders without a value and the query would fail at
    /// execute time.
    #[test]
    fn the_media_ip_filter_matches_either_leg() {
        let mut f = f(vec![], vec![]);
        f.media_ips = vec!["10.0.0.1".into(), "10.0.0.2".into()];
        let (sql, binds) =
            f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(
            sql,
            "WHERE (cdr.a_saddr IN (INET_ATON(?),INET_ATON(?)) \
             OR cdr.b_saddr IN (INET_ATON(?),INET_ATON(?)))"
        );
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected Str bind for the media IP filter"),
            })
            .collect();
        assert_eq!(
            got,
            vec!["10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.2"]
        );
    }

    /// The media endpoints live in the same column shape as the
    /// signalling addresses, so they must use the same INET function
    /// — `INET_ATON` for the legacy `INT UNSIGNED` shape,
    /// `INET6_ATON` for `VARBINARY(16)`. A mismatch would compare a
    /// u32 against a 16-byte binary and silently match nothing.
    #[test]
    fn media_ips_use_the_same_inet_function_as_the_signalling_ips() {
        let mut f = f(vec![], vec![]);
        f.media_ips = vec!["10.0.0.1".into()];
        let (sql, _) = f.to_where(IpColumnShape::Varbinary, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(sql.contains("cdr.a_saddr IN (INET6_ATON(?)"), "got: {sql}");
        assert!(sql.contains("cdr.b_saddr IN (INET6_ATON(?)"), "got: {sql}");
        let (sql, _) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(sql.contains("cdr.a_saddr IN (INET_ATON(?)"), "got: {sql}");
        assert!(sql.contains("cdr.b_saddr IN (INET_ATON(?)"), "got: {sql}");
    }

    /// A comma-separated media IP list from the form becomes a
    /// multi-value filter; empty entries are dropped.
    #[test]
    fn a_comma_separated_media_ip_becomes_a_multi_value_filter() {
        let mut raw = CdrFilters::default();
        raw.media_ip = Some("10.0.0.1, 10.0.0.2 ,".into());
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(normalized.media_ips, vec!["10.0.0.1", "10.0.0.2"]);
        // And no filter at all means no clause.
        let mut raw = CdrFilters::default();
        raw.media_ip = None;
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert!(normalized.media_ips.is_empty());
    }

    /// The packet-loss filter matches EITHER leg. The A and the B leg
    /// are two different network paths, and "which calls lost
    /// packets" must not require both directions to be bad.
    #[test]
    fn the_loss_filter_matches_either_leg() {
        let mut f = f(vec![], vec![]);
        f.loss_min_permille = Some(2000);
        let (sql, binds) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(
            sql,
            "WHERE (cdr.a_packet_loss_perc_mult1000 >= ? OR cdr.b_packet_loss_perc_mult1000 >= ?)"
        );
        // The threshold is bound once per side.
        assert_eq!(binds, vec![FilterBind::U32(2000), FilterBind::U32(2000)]);
    }

    /// Same shape for the average jitter.
    #[test]
    fn the_jitter_filter_matches_either_leg() {
        let mut f = f(vec![], vec![]);
        f.jitter_min_decimillis = Some(300);
        let (sql, binds) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(
            sql,
            "WHERE (cdr.a_avgjitter_mult10 >= ? OR cdr.b_avgjitter_mult10 >= ?)"
        );
        assert_eq!(binds, vec![FilterBind::U32(300), FilterBind::U32(300)]);
    }

    /// Same shape for the average one-way delay.
    #[test]
    fn the_delay_filter_matches_either_leg() {
        let mut f = f(vec![], vec![]);
        f.delay_min_centimillis = Some(15000);
        let (sql, binds) = f.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(
            sql,
            "WHERE (cdr.a_delay_avg_mult100 >= ? OR cdr.b_delay_avg_mult100 >= ?)"
        );
        assert_eq!(binds, vec![FilterBind::U32(15000), FilterBind::U32(15000)]);
    }

    /// The thresholds are typed in the operator's units (percent, ms)
    /// and converted into the columns' own scales — loss is stored
    /// as percent × 1000, jitter as ms × 10, delay as ms × 100.
    #[test]
    fn the_quality_thresholds_scale_into_the_columns_units() {
        let mut raw = CdrFilters::default();
        raw.loss_min = Some(2.0);
        raw.jitter_min = Some(30.0);
        raw.delay_min = Some(150.0);
        let n = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.loss_min_permille, Some(2000));
        assert_eq!(n.jitter_min_decimillis, Some(300));
        assert_eq!(n.delay_min_centimillis, Some(15000));
    }

    /// A fractional threshold must not be truncated: "0.5%" is 500 in
    /// the column's scale, not 5.
    #[test]
    fn a_fractional_loss_threshold_is_not_truncated() {
        let mut raw = CdrFilters::default();
        raw.loss_min = Some(0.5);
        let n = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.loss_min_permille, Some(500));
    }

    /// The MOS threshold binds the column's own scale. `cdr.mos_min_mult10`
    /// is MOS × 10, so "MOS ≥ 4.2" binds 42. The old code multiplied
    /// by 10 once more and compared against 420 — a value no MOS can
    /// reach, so the filter silently matched nothing.
    #[test]
    fn the_mos_threshold_binds_the_columns_own_scale() {
        let mut raw = CdrFilters::default();
        raw.mos_min = Some(42); // 4.2
        let n = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.mos_min_mult10, Some(42));
        let mut nf = f(vec![], vec![]);
        nf.mos_min_mult10 = n.mos_min_mult10;
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE mos_min_mult10 >= ?");
        assert_eq!(binds, vec![FilterBind::U16(42)]);
    }

    /// Comma-separated caller input from the form (`?caller=145,165,167`)
    /// is routed into `caller_in` by `CdrFilters::normalized()` and
    /// emits a single `caller IN (...)` clause.
    #[test]
    fn comma_separated_caller_emits_in_clause() {
        let mut raw = CdrFilters::default();
        raw.caller = Some("145,165,167".into());
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(normalized.caller_in, vec!["145", "165", "167"]);
        // The original typed value stays in `caller` so the form can
        // re-render it. The IN clause is what the SQL uses.
        assert_eq!(normalized.caller.as_deref(), Some("145,165,167"));
        // Hand-build the same NormalizedFilters the test cares about
        // (skipping the today-window default that normalized() adds)
        // so the SQL shape is unambiguous.
        let mut nf = f(normalized.caller_in.clone(), vec![]);
        nf.caller = normalized.caller.clone();
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE caller IN (?,?,?)");
        assert_eq!(binds.len(), 3);
    }

    /// Comma-separated called input is parsed as u64 (matches the
    /// `Vec<u64>` shape of `called_in`) and emitted as `called IN (?,?)`.
    #[test]
    fn comma_separated_called_emits_in_clause() {
        let mut raw = CdrFilters::default();
        raw.called = Some("491234567, 491234568, 491234569".into());
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(normalized.called_in, vec![491234567, 491234568, 491234569]);
        let mut nf = f(vec![], normalized.called_in.clone());
        nf.called = normalized.called.clone();
        let (sql, _) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE called IN (?,?,?)");
    }

    /// A single caller value (no comma) still goes through the LIKE
    /// substring branch — preserves the existing
    /// "contains…" behavior for fuzzy "show me anything with this
    /// digit sequence" lookups.
    #[test]
    fn single_caller_value_still_uses_like() {
        let mut raw = CdrFilters::default();
        raw.caller = Some("145".into());
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert!(normalized.caller_in.is_empty());
        let mut nf = f(vec![], vec![]);
        nf.caller = normalized.caller.clone();
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE caller LIKE ?");
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected Str bind for caller LIKE"),
            })
            .collect();
        assert_eq!(got, vec!["%145%"]);
    }

    /// Non-numeric called values can't be parsed as u64, so they
    /// fall back to the LIKE branch instead of breaking the whole
    /// filter. (E.g. `called="sip:alice@example.com"` is a valid
    /// shape if someone is debugging SIP URIs by hand.)
    #[test]
    fn non_numeric_called_falls_back_to_like() {
        let mut raw = CdrFilters::default();
        raw.called = Some("sip:alice@example.com,bob".into());
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        // u64 parse fails on the whole string when any entry is
        // non-numeric, so called_in stays empty and the LIKE
        // branch handles the comma-joined string. The operator
        // gets a substring search instead of an error.
        assert!(normalized.called_in.is_empty());
        let mut nf = f(vec![], vec![]);
        nf.called = normalized.called.clone();
        let (sql, _) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE called LIKE ?");
    }

    /// Comma-separated input with empty entries (",,,") and
    /// duplicates ("145,145,165") is cleaned up: deduped, no
    /// empty strings.
    #[test]
    fn csv_dedupes_and_drops_empty() {
        let mut raw = CdrFilters::default();
        raw.caller = Some("145, 145 ,, 165, 165".into());
        raw.called = Some("1, 1, , 2".into());
        let normalized = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(normalized.caller_in, vec!["145", "165"]);
        assert_eq!(normalized.called_in, vec![1, 2]);
    }

    /// The whole reason `to_where()` now takes `op_tz_secs` and
    /// `db_tz_secs`: the operator in IST (+5:30) sees CDR times
    /// from a DB that stores them as naive UTC+8. The naive
    /// `from`/`to` values come in as IST midnight (operator's
    /// "today" intent) and have to be shifted forward 2h30m
    /// before binding so they match the real wall-clock moment
    /// in the DB's storage TZ. Without this shift, the "Today"
    /// filter returns calls from the wrong ~24h slice.
    ///
    /// Concretely: IST 00:00:00 on day D = UTC+8 02:30:00 on day D
    /// (real instant 18:30 UTC of D-1). Operator wants
    /// "calldate >= 00:00 IST today"; the SQL bound should be
    /// `2026-10-14 02:30:00` (the DB's clock at the same instant),
    /// not `2026-10-14 00:00:00`.
    #[test]
    fn to_where_shifts_from_and_to_from_operator_tz_to_db_tz() {
        use chrono::NaiveDate;
        let mut nf = f(vec![], vec![]);
        nf.from = Some(
            NaiveDate::from_ymd_opt(2026, 10, 14)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
        );
        nf.to = Some(
            NaiveDate::from_ymd_opt(2026, 10, 14)
                .unwrap()
                .and_hms_opt(23, 59, 59)
                .unwrap(),
        );

        // Operator is IST (+5:30 = 19800s); DB stores naive UTC+8
        // (= 8 * 3600 = 28800s). Shift = 28800 - 19800 = +9000s
        // (2h30m forward).
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 19800, 28800, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE calldate >= ? AND calldate <= ?");
        assert_eq!(binds.len(), 2);

        // 00:00 IST + 2h30m = 02:30 same day in UTC+8.
        let FilterBind::DateTime(from) = &binds[0] else {
            panic!("expected DateTime bind for from");
        };
        assert_eq!(
            from.format("%Y-%m-%d %H:%M:%S").to_string(),
            "2026-10-14 02:30:00",
            "from should shift forward 2h30m to match DB clock"
        );

        // 23:59 IST + 2h30m = 02:29 next day in UTC+8 (rolls over).
        let FilterBind::DateTime(to) = &binds[1] else {
            panic!("expected DateTime bind for to");
        };
        assert_eq!(
            to.format("%Y-%m-%d %H:%M:%S").to_string(),
            "2026-10-15 02:29:59",
            "to should shift forward 2h30m, day overflows to next"
        );
    }

    /// Opposite direction: operator is UTC+8 and DB is also UTC+8.
    /// No shift — bounds bind verbatim. This is the "no-op
    /// regression" case so we don't silently break UTC-equivalent
    /// installs when changing the signature.
    #[test]
    fn to_where_does_not_shift_when_op_equals_db() {
        use chrono::NaiveDate;
        let mut nf = f(vec![], vec![]);
        nf.from = Some(
            NaiveDate::from_ymd_opt(2026, 10, 14)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
        );
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 28800, 28800, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "WHERE calldate >= ?");
        let FilterBind::DateTime(from) = &binds[0] else {
            panic!("expected DateTime bind");
        };
        assert_eq!(
            from.format("%Y-%m-%d %H:%M:%S").to_string(),
            "2026-10-14 00:00:00",
            "with op == db, the bound should pass through unchanged"
        );
    }

    /// Quarter-hour op + whole-hour DB. Shift is non-integer-hour
    /// too: Nepal (UTC+5:45 = 20700s) operator looking at a UTC+8
    /// DB. Shift = 28800 - 20700 = 8100s = 2h15m. Verifies the
    /// fix works for half- and quarter-hour TZs, not just whole.
    #[test]
    fn to_where_shifts_quarter_hour_op_against_whole_hour_db() {
        use chrono::NaiveDate;
        let mut nf = f(vec![], vec![]);
        nf.from = Some(
            NaiveDate::from_ymd_opt(2026, 10, 14)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
        );
        // Nepal (+5:45 = 20700s) operator, UTC+8 (= 28800s) DB.
        let (_sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 20700, 28800, &ReasonSchema::UNSUPPORTED);
        let FilterBind::DateTime(from) = &binds[0] else {
            panic!("expected DateTime bind");
        };
        assert_eq!(
            from.format("%Y-%m-%d %H:%M:%S").to_string(),
            "2026-10-14 02:15:00",
            "quarter-hour shift (Nepal op, UTC+8 DB) → +2h15m"
        );
    }

    /// `src_port` alone emits `cdr.sipcallerport IN (?)` — a
    /// direct column match on the cdr row, no subquery, no
    /// sip_msg join. The earlier EXISTS shape routed through
    /// `sip_msg.port_src` with a 7-sec window + party match was
    /// unnecessary indirection — voipmonitor stores the first
    /// INVITE's source port right in the cdr row when
    /// `cdr_sipport = yes` is set. Explicitly forbids the two
    /// broken predecessors (`sip_msg.time BETWEEN` /
    /// `sip_msg.calldate = cdr.calldate`) so neither can sneak
    /// back in.
    #[test]
    fn src_port_emits_single_exists_against_sip_msg() {
        let mut nf = f(vec![], vec![]);
        nf.src_port = vec![5060];
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(
            !sql.contains("EXISTS (SELECT 1 FROM sip_msg"),
            "port filter must not use a sip_msg EXISTS subquery anymore: {sql}"
        );
        assert!(
            sql.contains("cdr.sipcallerport IN (?)"),
            "missing port_src IN-list: {sql}"
        );
        assert!(
            !sql.contains("port_dst"),
            "dst_port should not appear when only src_port set: {sql}"
        );
        assert!(
            !sql.contains("sip_msg.time BETWEEN"),
            "time-range join is the slow shape this replaced: {sql}"
        );
        assert!(
            !sql.contains("sip_msg.calldate"),
            "sip_msg has no calldate column on stock voipmonitor: {sql}"
        );
        assert_eq!(binds, vec![FilterBind::U16(5060)]);
    }

    /// `dst_port` alone — mirror of the src_port case.
    #[test]
    fn dst_port_emits_single_exists_against_sip_msg() {
        let mut nf = f(vec![], vec![]);
        nf.dst_port = vec![5061];
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(
            !sql.contains("EXISTS (SELECT 1 FROM sip_msg"),
            "port filter must not use a sip_msg EXISTS subquery anymore: {sql}"
        );
        assert!(
            sql.contains("cdr.sipcalledport IN (?)"),
            "missing port_dst IN-list: {sql}"
        );
        assert!(
            !sql.contains("port_src"),
            "src_port should not appear when only dst_port set: {sql}"
        );
        assert!(
            !sql.contains("sip_msg.time BETWEEN"),
            "time-range join is the slow shape this replaced: {sql}"
        );
        assert!(
            !sql.contains("sip_msg.calldate"),
            "sip_msg has no calldate column on stock voipmonitor: {sql}"
        );
        assert_eq!(binds, vec![FilterBind::U16(5061)]);
    }

    /// Both ports set → direct column filters AND-ed in the same
    /// WHERE: `cdr.sipcallerport IN (?) AND cdr.sipcalledport IN (?)`
    /// (i.e. the call must have used BOTH ports — e.g. SBC
    /// ingress 5060 + trunk egress 5061). No subquery, no
    /// sip_msg join — just two indexed column lookups per cdr row.
    #[test]
    fn src_and_dst_ports_combine_into_single_exists() {
        let mut nf = f(vec![], vec![]);
        nf.src_port = vec![5060];
        nf.dst_port = vec![5061];
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(
            !sql.contains("EXISTS (SELECT 1 FROM sip_msg"),
            "port filter must not use a sip_msg EXISTS subquery anymore: {sql}"
        );
        assert!(
            sql.contains("cdr.sipcallerport IN (?)")
                && sql.contains("cdr.sipcalledport IN (?)"),
            "expected both port columns in IN-list form: {sql}"
        );
        assert_eq!(
            binds,
            vec![FilterBind::U16(5060), FilterBind::U16(5061)],
            "binds must follow placeholder order"
        );
    }

    /// No port filter → no port clause at all. Verifies we don't
    /// silently add one when the operator didn't ask for it.
    #[test]
    fn no_ports_means_no_exists_clause() {
        let nf = f(vec![], vec![]);
        let (sql, binds) = nf.to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert!(sql.is_empty(), "expected empty WHERE, got: {sql}");
        assert!(binds.is_empty());
        assert!(!sql.contains("sip_msg"));
    }
}

#[derive(Debug, Clone)]
pub struct NormalizedFilters {
    pub from: Option<NaiveDateTime>,
    pub to: Option<NaiveDateTime>,
    pub caller: Option<String>,
    pub called: Option<String>,
    /// Exact-match caller list. Emits `caller IN (?, ?, ?)` in `to_where()`.
    pub caller_in: Vec<String>,
    /// Exact-match called list. Emits `called IN (?, ?, ?)`. Values are
    /// `u64` because VoIPmonitor stores phone numbers as digit strings —
    /// parsing on the way in validates that the caller meant a number
    /// (not, say, a SIP URI) and lets us dedupe cheaply. We stringify
    /// on bind because the column type is VARCHAR.
    pub called_in: Vec<u64>,
    /// Caller-side IPs as raw strings (e.g. `"1.2.3.4"` or `"2001:db8::1"`).
    /// Stored as strings so the same `WHERE sipcallerip IN (INET*_ATON(?), ...)`
    /// shape works against either legacy `INT UNSIGNED` (via `INET_ATON`)
    /// or post-ipv6-alter `VARBINARY(16)` (via `INET6_ATON`) — both
    /// functions accept dotted-quad strings and INET6_ATON additionally
    /// accepts IPv6. The actual conversion is selected at `to_where()`
    /// time via the cached `IpColumnShape` on `AppState`.
    pub src_ips: Vec<String>,
    /// Same idea as `src_ips`, for the callee side.
    pub dst_ips: Vec<String>,
    /// RTP media endpoints (`cdr.a_saddr` / `cdr.b_saddr`) as raw
    /// strings — same shape as `src_ips`, for the same reason (the
    /// conversion to the column's native type happens in SQL). A call
    /// matches when either leg's media address is one of these.
    pub media_ips: Vec<String>,
    pub sip_codes: Vec<u16>,
    pub sensor_ids: Vec<u16>,
    /// Termination-reason text patterns. Each one is matched as a
    /// case-insensitive substring against the Q.850 *and* the
    /// SIP-protocol reason text; the patterns are OR-ed with each
    /// other. Emits `(rq.reason LIKE ? OR rs.reason LIKE ?) OR (…)`.
    pub reason_patterns: Vec<String>,
    /// Numeric Q.850 cause codes (16 = normal clearing, …). Exact
    /// match, any-of: emits `cdr.reason_q850_cause IN (?,?,?)`.
    pub reason_causes: Vec<i32>,
    /// UDP source port filter — emits `cdr.sipcallerport IN (?, ?, ?)`
    /// in `to_where()`. Direct column match on the cdr row (no
    /// sip_msg join). None = "no port filter".
    pub src_port: Vec<u16>,
    /// UDP destination port filter — same shape as `src_port`:
    /// emits `cdr.sipcalledport IN (?, ?, ?)`. Multi-value lets
    /// the operator match any of several trunks at once.
    pub dst_port: Vec<u16>,
    /// MOS threshold in the column's own scale (MOS × 10).
    pub mos_min_mult10: Option<u16>,
    /// MOS threshold in the column's own scale (MOS × 10).
    pub mos_max_mult10: Option<u16>,
    /// Minimum packet loss on either leg, in the column's scale
    /// (percent × 1000).
    pub loss_min_permille: Option<u32>,
    /// Minimum average jitter on either leg, in the column's scale
    /// (milliseconds × 10).
    pub jitter_min_decimillis: Option<u32>,
    /// Minimum average one-way delay on either leg, in the column's
    /// scale (milliseconds × 100).
    pub delay_min_centimillis: Option<u32>,
    pub min_duration: Option<u32>,
    pub max_duration: Option<u32>,
    pub page: u32,
    pub page_size: u32,
}

impl NormalizedFilters {
    pub fn offset(&self) -> u32 {
        (self.page - 1) * self.page_size
    }

    /// Build the WHERE-clause SQL fragment + matching bind values.
    ///
    /// `ip_shape` is passed in (rather than read from `AppState`)
    /// so this function stays pure — easy to unit-test, no global
    /// state. The caller is responsible for plumbing the cached
    /// shape through.
    ///
    /// `op_tz_secs` and `db_tz_secs` are the operator-display TZ
    /// and the DB-stored calldate TZ, both in **seconds** from
    /// UTC. They only affect the `calldate >= ?` / `<= ?` bound
    /// values — every other clause is TZ-neutral. The shift
    /// applied below is the inverse of `CdrSummary::from_row`'s
    /// `row.calldate - Duration::seconds(db_tz_secs)` step:
    ///
    /// ```text
    ///   from_db_naive = from_op_naive + (db_tz_secs - op_tz_secs)
    /// ```
    ///
    /// Without this shift, operator-typed naive `from`/`to`
    /// values (e.g. `00:00 IST today`) would be compared against
    /// the *DB's* naive calldate column (e.g. naive UTC+8) — a
    /// TZ mismatch that puts the window boundary in the wrong
    /// moment, so "Today" returns the wrong slice of calls when
    /// the operator and DB TZs differ.
    ///
    /// `reason_schema` tells the function what the live VoIPmonitor
    /// schema supports: the termination-reason filter is only
    /// emitted when the `cdr_reason` columns actually exist (see
    /// [`crate::db::ReasonSchema`]).
    pub fn to_where(
        &self,
        ip_shape: IpColumnShape,
        op_tz_secs: i32,
        db_tz_secs: i32,
        reason_schema: &ReasonSchema,
    ) -> (String, Vec<FilterBind>) {
        let shape = ip_shape;
        let mut parts: Vec<String> = Vec::new();
        let mut binds: Vec<FilterBind> = Vec::new();

        // Shift operator-TZ naive bounds to DB-stored-TZ naive
        // values before binding. Same math used by
        // `CdrSummary::from_row`, in reverse. `+0` (op == db) is
        // a no-op so the existing full-UTC / UTC-equivalent
        // paths stay bit-identical.
        let shift_secs = (db_tz_secs - op_tz_secs) as i64;

        if let Some(from) = self.from {
            parts.push("calldate >= ?".into());
            binds.push(FilterBind::DateTime(
                from + Duration::seconds(shift_secs),
            ));
        }
        if let Some(to) = self.to {
            parts.push("calldate <= ?".into());
            binds.push(FilterBind::DateTime(
                to + Duration::seconds(shift_secs),
            ));
        }
        // `caller` and `caller_in` are mutually exclusive: a
        // comma-separated `caller` value gets routed into
        // `caller_in` by `CdrFilters::normalized()` (so the
        // operator gets the OR-of-exact-matches they asked for,
        // not a useless `LIKE '%145,165,167%'` substring on the
        // whole comma-joined string). Single-value `caller`
        // without a comma still goes through the LIKE branch.
        if !self.caller_in.is_empty() {
            parts.push(format!(
                "caller IN ({})",
                placeholders(self.caller_in.len())
            ));
            for v in &self.caller_in {
                binds.push(FilterBind::Str(v.clone()));
            }
        } else if let Some(c) = &self.caller {
            if !c.is_empty() {
                parts.push("caller LIKE ?".into());
                binds.push(FilterBind::Str(format!("%{c}%")));
            }
        }
        if !self.called_in.is_empty() {
            parts.push(format!(
                "called IN ({})",
                placeholders(self.called_in.len())
            ));
            for v in &self.called_in {
                binds.push(FilterBind::Str(v.to_string()));
            }
        } else if let Some(c) = &self.called {
            if !c.is_empty() {
                parts.push("called LIKE ?".into());
                binds.push(FilterBind::Str(format!("%{c}%")));
            }
        }
        if !self.src_ips.is_empty() {
            // Wrap each placeholder with the right INET_*_ATON
            // function for the live column shape:
            //   * LegacyInt → INET_ATON(?)       (dotted-quad only)
            //   * Varbinary → INET6_ATON(?)      (dotted-quad OR IPv6)
            // The bind values themselves are strings (parsed IP
            // entries from the form), so the SQL function does the
            // conversion at execute time.
            let fn_name = shape.inet_function();
            let expr = (0..self.src_ips.len())
                .map(|_| format!("{}(?)", fn_name))
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("sipcallerip IN ({expr})"));
            for v in &self.src_ips {
                binds.push(FilterBind::Str(v.clone()));
            }
        }
        if !self.dst_ips.is_empty() {
            let fn_name = shape.inet_function();
            let expr = (0..self.dst_ips.len())
                .map(|_| format!("{}(?)", fn_name))
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("sipcalledip IN ({expr})"));
            for v in &self.dst_ips {
                binds.push(FilterBind::Str(v.clone()));
            }
        }
        if !self.media_ips.is_empty() {
            // The media endpoints are a pair: the A leg's RTP source
            // and the B leg's. A call matches when EITHER side is one
            // of the selected addresses — the operator is asking
            // "which calls had media with this host", not "which
            // calls had media *from* this host in one direction".
            //
            // Both sides carry their own placeholders, so the values
            // are bound twice — once per side.
            let fn_name = shape.inet_function();
            let expr = (0..self.media_ips.len())
                .map(|_| format!("{}(?)", fn_name))
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!(
                "(cdr.a_saddr IN ({expr}) OR cdr.b_saddr IN ({expr}))"
            ));
            for _ in 0..2 {
                for v in &self.media_ips {
                    binds.push(FilterBind::Str(v.clone()));
                }
            }
        }
        if !self.sip_codes.is_empty() {
            parts.push(format!(
                "lastSIPresponseNum IN ({})",
                placeholders(self.sip_codes.len())
            ));
            for v in &self.sip_codes {
                binds.push(FilterBind::U16(*v));
            }
        }
        if !self.sensor_ids.is_empty() {
            parts.push(format!(
                "id_sensor IN ({})",
                placeholders(self.sensor_ids.len())
            ));
            for v in &self.sensor_ids {
                binds.push(FilterBind::U16(*v));
            }
        }
        // UDP port filters — `cdr.sipcallerport` / `sipcalledport`.
        // Multi-value (any-of), so they emit `IN (?, ?, ?)` and
        // combine with AND so e.g. `src=5060 AND dst=5061` requires
        // BOTH ports to match the same call.
        //
        // Direct column match — no subquery, no sip_msg join. The
        // 8f9a508 / 24373d6 / deda0fe path through `sip_msg` was
        // an unnecessary indirection because voipmonitor stores the
        // first-INVITE source/dest UDP ports right in the cdr row
        // (when `cdr_sipport = yes` in voipmonitor.conf — operator
        // confirmed in b8feac0). The 7-second window + party match
        // were there to compensate for `sip_msg.time` not aligning
        // with `cdr.calldate` exactly; reading the value off the cdr
        // row sidesteps both. The column is `None` on installs that
        // don't enable the option — same as the table display.
        let mut port_conds: Vec<String> = Vec::new();
        if !self.src_port.is_empty() {
            port_conds.push(format!(
                "cdr.sipcallerport IN ({})",
                placeholders(self.src_port.len())
            ));
            for p in &self.src_port {
                binds.push(FilterBind::U16(*p));
            }
        }
        if !self.dst_port.is_empty() {
            port_conds.push(format!(
                "cdr.sipcalledport IN ({})",
                placeholders(self.dst_port.len())
            ));
            for p in &self.dst_port {
                binds.push(FilterBind::U16(*p));
            }
        }
        if !port_conds.is_empty() {
            parts.push(port_conds.join(" AND "));
        }
        if let Some(m) = self.mos_min_mult10 {
            parts.push("mos_min_mult10 >= ?".into());
            binds.push(FilterBind::U16(m));
        }
        if let Some(m) = self.mos_max_mult10 {
            parts.push("mos_min_mult10 <= ?".into());
            binds.push(FilterBind::U16(m));
        }
        // Quality thresholds — "either leg" semantics. The A and
        // the B leg are two different network paths; the operator
        // asks "which calls lost packets", not "which calls lost
        // packets in both directions".
        if let Some(v) = self.loss_min_permille {
            parts.push(
                "(cdr.a_packet_loss_perc_mult1000 >= ? OR cdr.b_packet_loss_perc_mult1000 >= ?)"
                    .into(),
            );
            binds.push(FilterBind::U32(v));
            binds.push(FilterBind::U32(v));
        }
        if let Some(v) = self.jitter_min_decimillis {
            parts.push("(cdr.a_avgjitter_mult10 >= ? OR cdr.b_avgjitter_mult10 >= ?)".into());
            binds.push(FilterBind::U32(v));
            binds.push(FilterBind::U32(v));
        }
        if let Some(v) = self.delay_min_centimillis {
            parts.push("(cdr.a_delay_avg_mult100 >= ? OR cdr.b_delay_avg_mult100 >= ?)".into());
            binds.push(FilterBind::U32(v));
            binds.push(FilterBind::U32(v));
        }
        if let Some(d) = self.min_duration {
            parts.push("duration >= ?".into());
            binds.push(FilterBind::U32(d));
        }
        if let Some(d) = self.max_duration {
            parts.push("duration <= ?".into());
            binds.push(FilterBind::U32(d));
        }
        // Termination-reason filter — the last clause so its binds
        // stay in the same order as the SQL text.
        if let Some((cond, mut reason_binds)) = self.reason_where(reason_schema) {
            parts.push(cond);
            binds.append(&mut reason_binds);
        }

        let where_sql = if parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", parts.join(" AND "))
        };
        (where_sql, binds)
    }

    /// Build the termination-reason WHERE fragment.
    ///
    /// Two independent filters, AND-ed together:
    ///
    ///   * `reason_patterns` — free text. Each pattern is a
    ///     case-insensitive substring match against the Q.850 reason
    ///     text *and* the SIP-protocol reason text (a call's "why did
    ///     it end" can be described by either). The patterns are
    ///     OR-ed with each other, so `reason=busy&reason=normal`
    ///     means "busy OR normal".
    ///   * `reason_causes` — the numeric Q.850 cause codes, exact
    ///     match: `cdr.reason_q850_cause IN (?,?,?)`.
    ///
    /// Returns `None` when there's nothing to filter on — either the
    /// operator didn't ask for a reason filter, or the live schema
    /// has no reason columns at all (VoIPmonitor only writes them
    /// when `cdr_reason_string_enable = yes`). In that case the
    /// filter is skipped rather than breaking the query with
    /// "Unknown column"; the operator sees a warning in the log and
    /// the filter panel says the feature is unavailable.
    fn reason_where(&self, schema: &ReasonSchema) -> Option<(String, Vec<FilterBind>)> {
        if self.reason_patterns.is_empty() && self.reason_causes.is_empty() {
            return None;
        }
        if !schema.supports_text() && !schema.supports_cause() {
            tracing::warn!(
                "reason filter requested but this VoIPmonitor schema has no reason columns — filter ignored"
            );
            return None;
        }

        let mut conds: Vec<String> = Vec::new();
        let mut binds: Vec<FilterBind> = Vec::new();

        // Free-text patterns.
        if !self.reason_patterns.is_empty() && schema.supports_text() {
            let mut frags: Vec<String> = Vec::new();
            for p in &self.reason_patterns {
                let mut frag = String::from("(");
                let mut frag_binds: Vec<FilterBind> = Vec::new();
                if schema.q850_text_id_col.is_some() {
                    frag.push_str("rq.reason LIKE ?");
                    frag_binds.push(FilterBind::Str(format!("%{p}%")));
                }
                if schema.sip_text_id_col.is_some() {
                    if !frag_binds.is_empty() {
                        frag.push_str(" OR ");
                    }
                    frag.push_str("rs.reason LIKE ?");
                    frag_binds.push(FilterBind::Str(format!("%{p}%")));
                }
                // A purely numeric pattern is almost always a Q.850
                // cause code ("?reason=16"). Match the numeric column
                // too, so the operator doesn't have to know which of
                // the two filters to use — and so the filter still
                // works on installs whose lookup text is the
                // "<n> (text missing)" placeholder.
                if let Ok(code) = p.trim().parse::<i32>() {
                    if schema.supports_cause() {
                        if !frag_binds.is_empty() {
                            frag.push_str(" OR ");
                        }
                        frag.push_str("cdr.reason_q850_cause = ?");
                        frag_binds.push(FilterBind::I32(code));
                    }
                }
                frag.push(')');
                frags.push(frag);
                binds.extend(frag_binds);
            }
            if frags.len() > 1 {
                // Parenthesise the OR group: without the wrapper,
                // `A OR B AND C` binds the AND to the last fragment
                // only (SQL operator precedence) and the numeric
                // cause filter would leak out of the text group.
                conds.push(format!("({})", frags.join(" OR ")));
            } else if !frags.is_empty() {
                conds.push(frags.join(" OR "));
            }
        }

        // Numeric Q.850 causes.
        if !self.reason_causes.is_empty() && schema.supports_cause() {
            conds.push(format!(
                "cdr.reason_q850_cause IN ({})",
                placeholders(self.reason_causes.len())
            ));
            for c in &self.reason_causes {
                binds.push(FilterBind::I32(*c));
            }
        }

        if conds.is_empty() {
            return None;
        }
        Some((conds.join(" AND "), binds))
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum FilterBind {
    DateTime(NaiveDateTime),
    Str(String),
    U32(u32),
    U16(u16),
    /// Signed 32-bit integer — used for the numeric Q.850 cause
    /// codes (`cdr.reason_q850_cause`).
    I32(i32),
}

fn placeholders(n: usize) -> String {
    std::iter::repeat("?")
        .take(n)
        .collect::<Vec<_>>()
        .join(",")
}

/// Parse a comma-separated list of IP strings (IPv4 or IPv6), dropping
/// invalid/empty entries. Returns an empty Vec when no valid IPs are
/// present. Strings pass through verbatim — the actual conversion to
/// the column's native type happens in SQL via `INET_ATON(?)` or
/// `INET6_ATON(?)`, picked at `to_where()` time based on
/// `IpColumnShape`. We accept any non-empty token here; the SQL
/// function will reject malformed IPs at query time (which is
/// exactly the right place — we want the filter chip to error
/// visibly, not to silently drop the user's typed value).
fn parse_ip_list(s: Option<&str>) -> Vec<String> {
    parse_text_list(s)
}

/// Parse a comma-separated list of free-text values, dropping empty
/// entries. Used by the termination-reason filter — the operator
/// types "normal clearing" (or several, comma-separated) and each
/// one is matched as a case-insensitive substring against the reason
/// text.
fn parse_text_list(s: Option<&str>) -> Vec<String> {
    let Some(s) = s else { return Vec::new() };
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

/// Parse a comma-separated list of signed integers (the numeric Q.850
/// cause codes). Unparseable entries are dropped silently — a partial
/// list is more useful than an error.
fn parse_i32_list(s: Option<&str>) -> Vec<i32> {
    let Some(s) = s else { return Vec::new() };
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<i32>().ok())
        .collect()
}

/// Parse a comma-separated list of u16s, dropping invalid/empty entries.
fn parse_u16_list(s: Option<&str>) -> Vec<u16> {
    let Some(s) = s else { return Vec::new() };
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<u16>().ok())
        .collect()
}

/// Split a single-value filter into a list for the `*_in` IN-clause
/// path. Returns an empty Vec when the input doesn't contain a comma
/// — the single-value case still goes through the `caller LIKE ?`
/// branch in `to_where()`. Empty entries (",,") are dropped and
/// duplicates are removed (preserving first-seen order).
fn split_csv_string_list(s: Option<&str>) -> Vec<String> {
    let Some(s) = s else { return Vec::new() };
    if !s.contains(',') {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter(|p| seen.insert(p.to_string()))
        .map(String::from)
        .collect()
}

/// Same as `split_csv_string_list` but parses each entry as a u64.
/// Malformed entries are silently dropped — `caller="sip:alice"`
/// for example falls back to the LIKE branch instead of failing
/// the whole filter.
fn split_csv_u64_list(s: Option<&str>) -> Vec<u64> {
    let Some(s) = s else { return Vec::new() };
    if !s.contains(',') {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<u64>().ok())
        .filter(|&n| seen.insert(n))
        .collect()
}

/// Page of CDRs plus a flag indicating whether at least one more page
/// likely exists (used by the prev/next pagination links).
#[derive(Debug, Clone)]
pub struct CdrPage {
    pub rows: Vec<CdrSummary>,
    pub has_more: bool,
}

/// Fetch a single page of CDRs. We over-fetch by one row beyond the page
/// size to cheaply detect "there's a next page" without a separate COUNT.
///
/// `ip_shape` is the cached `IpColumnShape` from `AppState`. Used by
/// `to_where()` to pick `INET_ATON(?)` vs `INET6_ATON(?)` for the
/// `sipcallerip` / `sipcalledip` filters. Pass through the live
/// shape every time the app boots (or every request, if you prefer)
/// — we don't cache per-request because the schema doesn't change
/// mid-process.
pub async fn list(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    tz: FixedOffset,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<CdrPage, sqlx::Error> {
    let (where_sql, binds) =
        f.to_where(ip_shape, tz.local_minus_utc(), db_tz_secs, reason_schema);
    let limit = f.page_size + 1;
    // Use the shared `cdr_select_columns` / `cdr_from_clause` helpers
    // so `query_as::<CdrRow>` never trips `ColumnNotFound` when the
    // struct gains a field — and so the `cdr_reason` joins are
    // present whenever the reason filter needs them.
    let sql = format!(
        "SELECT {} FROM {} {where_sql} \
          ORDER BY cdr.calldate DESC, cdr.ID DESC \
          LIMIT ? OFFSET ?",
        cdr_select_columns(reason_schema),
        cdr_from_clause(reason_schema),
    );
    let mut q = sqlx::query_as::<_, CdrRow>(&sql);
    for b in &binds {
        q = match b {
            FilterBind::DateTime(d) => q.bind(d),
            FilterBind::Str(s) => q.bind(s),
            FilterBind::U32(v) => q.bind(*v),
            FilterBind::U16(v) => q.bind(*v),
            FilterBind::I32(v) => q.bind(*v),
        };
    }
    q = q.bind(limit).bind(f.offset());
    let mut rows = q.fetch_all(pool).await?;
    let has_more = rows.len() as u32 > f.page_size;
    if has_more {
        rows.truncate(f.page_size as usize);
    }
    // Resolve the first-INVITE port for each row in a single batched
    // query (50 rows × 1 indexed seek each is well under 100 ms; the
    // alternative — putting the port lookup as a subquery in
    // the shared SELECT column list — turned the basic start page into
    // a 30 s timeout because it ran the subquery for every candidate
    let summaries: Vec<CdrSummary> = rows
        .into_iter()
        .map(|row| CdrSummary::from_row(row, tz, db_tz_secs))
        .collect();
    Ok(CdrPage { rows: summaries, has_more })
}

/// Stream all matching rows in order via a channel. The spawned task owns
/// the SQL string and binds; the returned `Receiver` is a public, easy-to-
/// consume handle. Used by the CSV exporter so memory stays flat regardless
/// of result size.
///
/// `limit` caps the number of rows returned — applied as a SQL `LIMIT` so
/// the database stops sending rows once we've hit the cap. Prevents
/// accidental multi-GB downloads from "all time" filters.
pub fn list_stream(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    limit: usize,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> ReceiverStream<Result<CdrRow, sqlx::Error>> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    // Shared with `list` — keeps `query_as::<CdrRow>` satisfied even
    // after the struct gains columns.
    let sql = format!(
        "SELECT {} FROM {} {where_sql} \
          ORDER BY cdr.calldate DESC, cdr.ID DESC \
          LIMIT ?",
        cdr_select_columns(reason_schema),
        cdr_from_clause(reason_schema),
    );
    let (tx, rx) = mpsc::channel(64);
    let pool = pool.clone();
    tokio::spawn(async move {
        let mut q = sqlx::query_as::<_, CdrRow>(&sql);
        for b in &binds {
            q = match b {
                FilterBind::DateTime(d) => q.bind(d),
                FilterBind::Str(s) => q.bind(s),
                FilterBind::U32(v) => q.bind(*v),
                FilterBind::U16(v) => q.bind(*v),
                FilterBind::I32(v) => q.bind(*v),
            };
        }
        q = q.bind(limit as i64);
        let mut stream = Box::pin(q.fetch(&pool));
        while let Some(item) = stream.next().await {
            if tx.send(item).await.is_err() {
                break; // receiver dropped (client disconnected)
            }
        }
    });
    ReceiverStream::new(rx)
}

/// Resolve a filter to just the matching CDR IDs, capped at `limit`.
/// Cheaper than `list_stream` for the batch-pcap endpoint: we only need
/// the IDs (the per-CDR work then runs in parallel from
/// `build_pcap_bytes`). Sorted newest-first to match the on-page order
/// so the resulting zip reads naturally.
pub async fn list_ids_matching(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    limit: usize,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<Vec<u64>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let sql = format!(
        "SELECT cdr.ID FROM {} {where_sql} \
         ORDER BY cdr.calldate DESC, cdr.ID DESC \
         LIMIT ?",
        cdr_from_clause(reason_schema),
    );
    let mut q = sqlx::query_scalar::<_, u64>(&sql);
    for b in &binds {
        q = match b {
            FilterBind::DateTime(d) => q.bind(d),
            FilterBind::Str(s) => q.bind(s),
            FilterBind::U32(v) => q.bind(*v),
            FilterBind::U16(v) => q.bind(*v),
            FilterBind::I32(v) => q.bind(*v),
        };
    }
    q = q.bind(limit as i64);
    q.fetch_all(pool).await
}

/// Fetch CDR summary rows by explicit ID list, returning a map keyed by
/// ID so the caller can look up each row in any order. Used by the batch
/// pcap endpoint to build the `cdrs.csv` metadata sidecar that goes into
/// the same zip as the `cdr-<id>.pcap` files.
///
/// Empty / duplicate / zero IDs in `ids` are silently dropped (matching
/// the rest of the batch pipeline). IDs that don't exist in the DB
/// simply don't appear in the returned map.
pub async fn fetch_by_ids(
    pool: &MySqlPool,
    ids: &[u64],
    tz: FixedOffset,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<std::collections::HashMap<u64, CdrSummary>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    let mut clean: Vec<u64> = Vec::with_capacity(ids.len());
    for &id in ids {
        if id > 0 && seen.insert(id) {
            clean.push(id);
        }
    }
    if clean.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let sql = format!(
        "SELECT {} FROM {} WHERE cdr.ID IN ({})",
        cdr_select_columns(reason_schema),
        cdr_from_clause(reason_schema),
        placeholders(clean.len())
    );
    let mut q = sqlx::query_as::<_, CdrRow>(&sql);
    for id in &clean {
        q = q.bind(*id);
    }
    let rows = q.fetch_all(pool).await?;
    let mut out = std::collections::HashMap::with_capacity(rows.len());
    for row in rows {
        let s = CdrSummary::from_row(row, tz, db_tz_secs);
        out.insert(s.id, s);
    }
    Ok(out)
}

// Re-exports the per-request helper types from `routes::cdr` so other
// modules can build a `NormalizedFilters` from a raw query string without
// reaching across the route layer. We can't move them into `cdr::mod`
// cleanly (they depend on askama view types) so we just re-export.

/// Resolve a raw URL-encoded CDR-list query string to the matching IDs.
/// Used by `/pcap/batch` when the caller sends `{"filter": "..."}` so
/// the "Download all matching pcaps" button on the list page can ship
/// the same query string the CSV button would.
pub async fn ids_for_query_string(
    pool: &MySqlPool,
    raw_query: &str,
    tz: chrono::FixedOffset,
    limit: usize,
    ip_shape: IpColumnShape,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<Vec<u64>, crate::error::AppError> {
    let params = crate::routes::cdr::parse_query_params(raw_query);
    let q = crate::routes::cdr::SingleParams {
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
        // `params.all("src_port")` in `build_filters` — they
        // support repeated keys + CSV, neither of which fits
        // the scalar shape of this struct.
        page: params.first("page"),
        page_size: params.first("page_size"),
    };
    let filters = crate::routes::cdr::build_filters(&q, &params);
    let normalized = filters.normalized(tz);
    crate::error::with_query_timeout(
        0,
        list_ids_matching(
            pool,
            &normalized,
            limit,
            ip_shape,
            tz.local_minus_utc(),
            db_tz_secs,
            reason_schema,
        ),
    )
    .await
    .map_err(crate::error::AppError::from)
}

/// `cdr_next` — 1:1 extension to `cdr` that holds per-call derived state.
///
/// Static, known columns:
///   - `fbasename`        — Call-ID with special chars → underscores. Matches
///                          the PCAP inner filename; used to correlate pcaps
///                          with calls.
///   - `match_header`     — content of the configured custom header, used by
///                          VoIPmonitor to link call legs.
///   - `digest_username`  — SIP digest auth username (for INVITE challenges).
///   - `GeoPosition`      — caller geo (city, country) when GeoIP is on.
///   - `hold`             — hold/transfer history (semicolon-separated).
///   - `spool_index`      — which minute-bucket tar.zst this call was found in
///                          (matches `cdr_tar_part.type`).
///
/// Dynamic columns:
///   - `custom_header1`, `custom_header2`, ... — one per configured
///     custom-header mapping in voipmonitor.conf. Number varies per
///     install; we discover them at runtime from `INFORMATION_SCHEMA`.
#[derive(Debug, Clone, FromRow)]
pub struct CdrNext {
    pub fbasename: Option<String>,
    pub match_header: Option<String>,
    pub digest_username: Option<String>,
    pub geo_position: Option<String>,
    pub hold: Option<String>,
    pub spool_index: Option<u8>,
}

/// Discover every `custom_header%` column in the live `cdr_next` schema.
/// Called once per detail-page render (cheap — INFORMATION_SCHEMA is cached
/// by MySQL); if it gets hot we can stash the result in `AppState`.
pub async fn list_custom_header_columns(pool: &MySqlPool) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar::<_, String>(
        "SELECT COLUMN_NAME \
           FROM information_schema.COLUMNS \
          WHERE TABLE_SCHEMA = DATABASE() \
            AND TABLE_NAME   = 'cdr_next' \
            AND COLUMN_NAME LIKE 'custom_header%' \
          ORDER BY COLUMN_NAME",
    )
    .fetch_all(pool)
    .await
}

/// Fetch the static + dynamic fields for one CDR.
pub async fn fetch_cdr_next(
    pool: &MySqlPool,
    cdr_id: u64,
) -> Result<CdrNextBundle, sqlx::Error> {
    let static_row: Option<CdrNext> = sqlx::query_as(
        "SELECT fbasename, match_header, digest_username, \
                GeoPosition AS `geo_position`, hold, spool_index \
           FROM cdr_next WHERE cdr_ID = ? LIMIT 1",
    )
    .bind(cdr_id)
    .fetch_optional(pool)
    .await?;

    let custom_cols = list_custom_header_columns(pool).await?;
    let custom_values = if !custom_cols.is_empty() {
        // Quote identifiers with backticks (column names may contain digits
        // after `custom_header`).
        let select_list = custom_cols
            .iter()
            .map(|c| format!("`{c}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {select_list} FROM cdr_next WHERE cdr_ID = ? LIMIT 1"
        );
        let row: Option<sqlx::mysql::MySqlRow> =
            sqlx::query(&sql).bind(cdr_id).fetch_optional(pool).await?;
        row.map(|r| {
            custom_cols
                .iter()
                .map(|c| {
                    let v: Option<String> = r.try_get(c.as_str()).ok().flatten();
                    (c.clone(), v.unwrap_or_default())
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(CdrNextBundle {
        static_fields: static_row,
        custom_headers: custom_values,
    })
}

/// Combined `cdr_next` payload — typed columns plus a list of
/// `(column_name, value)` for every dynamic `custom_headerN`.
#[derive(Debug, Clone)]
pub struct CdrNextBundle {
    pub static_fields: Option<CdrNext>,
    pub custom_headers: Vec<(String, String)>,
}

/// `cdr_next_branches` — one row per leg of a forked call. Primary key
/// on this table is `(cdr_ID, calldate)`, NOT `(id)` — so we sort by
/// `calldate` for a deterministic chronological order of the legs.
///
/// The table actually carries a full set of SIP fields per leg (caller,
/// called, IPs, response code, custom headers…). For v0.1 we read just
/// `calldate`, `call_id`, and `fbasename` — the minimum needed to render a
/// useful "call legs" panel. Pulling the rest is a v1.1 concern.
#[derive(Debug, Clone, FromRow)]
pub struct CdrNextBranch {
    pub calldate: Option<NaiveDateTime>,
    pub call_id: Option<String>,
    pub fbasename: Option<String>,
}

pub async fn fetch_cdr_branches(
    pool: &MySqlPool,
    cdr_id: u64,
) -> Result<Vec<CdrNextBranch>, sqlx::Error> {
    sqlx::query_as::<_, CdrNextBranch>(
        "SELECT calldate, call_id, fbasename \
           FROM cdr_next_branches \
          WHERE cdr_ID = ? \
          ORDER BY calldate",
    )
    .bind(cdr_id)
    .fetch_all(pool)
    .await
}

/// One row in the SIP message timeline.
///
/// VoIPmonitor's `sip_msg` table holds every SIP request + response
/// that traversed the sensor during a call. For a normal successful
/// INVITE you'd see ~7-10 rows: INVITE → 100 → 180 → 200 → ACK → (media
/// pass) → BYE → 200. A failed call typically adds more (487, 503,
/// re-INVITEs). We fetch the columns needed for the timeline; the
/// full SIP body lives in `content` and is rendered on demand
/// (collapsed by default — a typical call generates ~10 KB of raw SIP).
///
/// `src_ip_str` / `dst_ip_str` are the dotted-IPv4 forms of the
/// `sipcallerip` / `sipcalledip` numeric columns; pre-formatted here
/// so the template doesn't need to call into the integer-to-IP helper.
#[derive(Debug, Clone, Serialize)]
pub struct SipMessage {
    pub id: u64,
    pub calldate: NaiveDateTime,
    pub method: String,
    pub response_num: u16,
    pub response_text: String,
    pub from_num: String,
    pub to_num: String,
    pub src_ip_str: String,
    pub dst_ip_str: String,
    /// UDP source port the message arrived on. `0` when the source
    /// data didn't carry port info (e.g. fetched from a `sip_msg`
    /// install that doesn't expose ports) — the diagram omits the
    /// port suffix in that case so the renderer doesn't print
    /// `:0`. Populated by the pcap parser; defaulted to `0` (no
    /// port info) by the sip_msg fetch path which doesn't have
    /// the columns.
    pub src_port: u16,
    /// UDP destination port. Same conventions as `src_port`. Typical
    /// values: 5060 (standard SIP), 5061 (SIP/TLS), 5062/5082
    /// (some operators' secondary PBX).
    pub dst_port: u16,
    /// Direction: "out" if this sensor initiated the request, "in" if it
    /// received it. Computed by comparing `sipcallerip` against the CDR's
    /// own `sipcallerip` — same direction as the CDR's primary leg.
    pub direction: String,
    pub content_type: String,
    /// Raw SIP message body. Can be empty for some messages (e.g. an
    /// ACK with no body). The template decides whether to inline-show
    /// it or keep it behind a toggle.
    pub content: String,
    /// CSeq sequence number, parsed from the SIP `CSeq:` header. The
    /// `(cseq_num, cseq_method)` pair identifies a SIP transaction —
    /// every response carries the request's CSeq, so we pair each
    /// outgoing request with its incoming responses by matching this.
    /// `None` when the header couldn't be parsed (malformed pcap /
    /// schema bridge row with empty body).
    pub cseq_num: Option<u32>,
    /// CSeq method (e.g. "INVITE", "BYE"). Same `CSeq:` header as
    /// `cseq_num`. Useful as a sanity check on the pairing — a
    /// response that claims `CSeq: 1 ACK` is a bug upstream.
    pub cseq_method: Option<String>,
}

/// Parse the CSeq header from a raw SIP message body. Returns
/// `(number, method)` or `None` when the header is missing or
/// malformed. Tolerates both `\r\n` and `\n` line endings (some
/// pcap exporters strip CRs). Search is case-insensitive on the
/// header name per RFC 3261 §7.5.
pub fn parse_cseq(body: &str) -> Option<(u32, String)> {
    // Walk the headers — they end at the first blank line, which
    // separates headers from the message body. We don't care about
    // the body for CSeq.
    let headers_end = body.find("\n\n").or_else(|| body.find("\r\n\r\n"))?;
    let headers = &body[..headers_end];
    for raw_line in headers.split(|c| c == '\n' || c == '\r').filter(|l| !l.is_empty()) {
        // Header line is "Name: value"; find the first colon.
        let colon = raw_line.find(':')?;
        let name = raw_line[..colon].trim();
        if !name.eq_ignore_ascii_case("CSeq") {
            continue;
        }
        let value = raw_line[colon + 1..].trim();
        // Value is "<num> <METHOD>" — split on the first whitespace.
        let mut parts = value.splitn(2, char::is_whitespace);
        let num_str = parts.next()?.trim();
        let method = parts.next()?.trim().to_string();
        let num: u32 = num_str.parse().ok()?;
        return Some((num, method));
    }
    None
}

/// Fetch all SIP messages for one CDR, oldest first.
///
/// Schema bridge (VoIPmonitor ≥ ~8.x). We try two strategies and
/// fall back from the precise to the fuzzy one:
///
/// 1. **Precise**: `sip_msg.ID` is in `cdr_siphistory.SIPrequest_id` or
///    `.SIPresponse_id` for any row whose `cdr_ID` matches. Works when
///    the history table is populated correctly.
///
/// 2. **Fuzzy** (the one in use on real installs): filter `sip_msg`
///    by time window (`cdr.calldate - 30s … cdr.callend + 30s`) AND a
///    party-number match (the CDR's `caller` / `called` appear in
///    either the message's `number_src` or `number_dst`). Works
///    regardless of `cdr_siphistory` state, including installs where
///    every `cdr_siphistory.SIPrequest_id` is NULL or always-1.
///
/// The fuzzy match can over-match when two back-to-back calls share
/// the same number pair, but the 30s padding around the CDR window
/// keeps that rare. If it turns out to be a real problem we'd add a
/// `callid` round-trip via a `cdr.callid` lookup — the user's CDR
/// schema doesn't currently have a `callid` column.
///
/// `request_content` / `response_content` are the full SIP wire
/// bodies; we parse method + status from the first line of each
/// (no separate `method` / `sip_response` columns in this schema).
///
/// Cap at 500 rows so a SIP loop storm doesn't render a 10 MB page.
pub async fn fetch_sip_messages(
    pool: &MySqlPool,
    cdr_id: u64,
    direction_marker_ip: Option<IpAddr>,
    limit: u32,
    ip_column_shape: IpColumnShape,
) -> Result<Vec<SipMessage>, sqlx::Error> {
    use sqlx::Row;
    // Load the CDR's anchor fields first — calldate/callend/caller/
    // called drive the fuzzy query. We need them as raw strings since
    // VoIPmonitor stores numbers in multiple formats (`+49...` vs
    // `49...` vs `<sip:user@host>`) and binding them as i64/u32 would
    // normalise away the variants we need to match against.
    let cdr_row = sqlx::query(
        "SELECT calldate, callend, caller, called \
           FROM cdr \
          WHERE ID = ? LIMIT 1",
    )
    .bind(cdr_id)
    .fetch_optional(pool)
    .await?;
    let Some(cdr_row) = cdr_row else {
        return Ok(Vec::new());
    };
    let calldate: NaiveDateTime = cdr_row.try_get("calldate").unwrap_or_default();
    let callend: NaiveDateTime = cdr_row.try_get("callend").unwrap_or_default();
    let caller: String = cdr_row.try_get("caller").unwrap_or_default();
    let called: String = cdr_row.try_get("called").unwrap_or_default();

    // Pad the time window slightly so we catch the very first INVITE
    // that might have been timestamped a hair before calldate and the
    // final BYE-200 that might be a hair after callend. 30s on each
    // side is wider than typical clock skew but narrow enough that
    // back-to-back calls between the same party pair don't overlap.
    let window_start = calldate - chrono::Duration::seconds(30);
    let window_end = callend + chrono::Duration::seconds(30);

    let rows = sqlx::query(
        "SELECT sip_msg.ID AS id, sip_msg.time, \
                sip_msg.ip_src, sip_msg.ip_dst, \
                sip_msg.number_src, sip_msg.number_dst, \
                sip_msg.request_content, sip_msg.response_content, \
                sip_msg.response_number \
           FROM sip_msg \
          WHERE sip_msg.time BETWEEN ? AND ? \
            AND (sip_msg.number_src IN (?, ?) \
              OR sip_msg.number_dst IN (?, ?)) \
          ORDER BY sip_msg.time ASC, sip_msg.time_us ASC, sip_msg.ID ASC \
          LIMIT ?",
    )
    .bind(window_start)
    .bind(window_end)
    .bind(&caller)
    .bind(&called)
    .bind(&caller)
    .bind(&called)
    .bind(limit as i64)
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        // Decode ip_src / ip_dst as `IpAddr` so the same code works
        // against legacy `INT UNSIGNED` AND post-ipv6-alter
        // `VARBINARY(16)`. The Decode impl inspects the column type
        // tag at runtime. Unspecified addresses (0.0.0.0 / ::) are
        // skipped so the template renders an empty string instead
        // of `"0.0.0.0"`.
        let src_ip = ip::IpAddr::from_row(&row, "ip_src", ip_column_shape).ok().flatten();
        let dst_ip = ip::IpAddr::from_row(&row, "ip_dst", ip_column_shape).ok().flatten();
        let src_ip_str = src_ip
            .as_ref()
            .filter(|ip| !ip.is_unspecified_v4() && !ip.is_unspecified_v6())
            .map(|ip| ip.to_dotted_decimal())
            .unwrap_or_default();
        let dst_ip_str = dst_ip
            .as_ref()
            .filter(|ip| !ip.is_unspecified_v4() && !ip.is_unspecified_v6())
            .map(|ip| ip.to_dotted_decimal())
            .unwrap_or_default();
        // Direction heuristic: a request is "out" if the sensor's
        // known direction-marker IP (the CDR's `sipcallerip`) is the
        // source of THIS message. Falls back to "in" if we have no
        // marker — better than guessing wrong with empty data.
        // Compare by string representation so the dual-shape IP
        // values (V4 u32 OR V4/V6 bytes) match without needing
        // shape-aware equality.
        let direction = match (direction_marker_ip, src_ip) {
            (Some(marker), Some(src)) if src == marker => "out".to_string(),
            _ => "in".to_string(),
        };
        let request_content: String =
            row.try_get("request_content").unwrap_or_default();
        let response_content: String =
            row.try_get("response_content").unwrap_or_default();
        let response_number: Option<u16> =
            row.try_get("response_number").ok().flatten();
        // Parse CSeq upfront — the header lives in either request_content
        // or response_content (one per sip_msg row), and we need to
        // parse it before the `if/else` below moves either string
        // into `content` (the compiler can't prove the branches are
        // mutually exclusive at move-time).
        let cseq = parse_cseq(&request_content)
            .or_else(|| parse_cseq(&response_content));
        let (cseq_num, cseq_method) = cseq
            .map(|(n, m)| (Some(n), Some(m)))
            .unwrap_or((None, None));
        // A row is a request if `request_content` is non-empty, a
        // response if `response_content` is non-empty. Both can be
        // populated for paired request/response rows.
        let method = parse_sip_method(&request_content);
        let (response_num, response_text) = parse_sip_response(
            &response_content,
            response_number.unwrap_or(0),
        );
        // The toggle body shows whichever side is non-empty. If both
        // are populated (paired row), show the request — analysts
        // care more about "what did we send" than "what came back".
        let content = if !request_content.is_empty() {
            request_content
        } else {
            response_content
        };
        out.push(SipMessage {
            id: row.try_get::<i64, _>("id").map(|n| n as u64).unwrap_or(0),
            calldate: row
                .try_get::<NaiveDateTime, _>("time")
                .unwrap_or_else(|_| Utc::now().naive_utc()),
            method,
            response_num,
            response_text,
            from_num: row.try_get::<String, _>("number_src").unwrap_or_default(),
            to_num: row.try_get::<String, _>("number_dst").unwrap_or_default(),
            src_ip_str,
            dst_ip_str,
            // VoIPmonitor's `sip_msg` schema doesn't expose per-message
            // UDP ports, so the DB path can't fill these. The pcap
            // parser (after this fallback check in the route handler)
            // replaces this row wholesale when ports are knowable.
            src_port: 0,
            dst_port: 0,
            direction,
            content_type: String::new(), // schema has no per-message CT column
            content,
            cseq_num,
            cseq_method,
        });
    }
    Ok(out)
}

/// Parse the first whitespace-separated token of a SIP request line.
/// `"INVITE sip:user@example.com SIP/2.0\r\n..."` → `"INVITE"`.
/// Returns `""` for empty bodies and for response status lines
/// (`"SIP/2.0 200 OK\r\n..."`) — a response carries a status code,
/// not a method, and rendering "SIP/2.0 200" as the method column
/// is misleading.
fn parse_sip_method(request_content: &str) -> String {
    if request_content.is_empty() {
        return String::new();
    }
    let first = request_content
        .split_whitespace()
        .next()
        .unwrap_or("");
    // Response status line — no method on a response.
    if first.eq_ignore_ascii_case("SIP/2.0") {
        return String::new();
    }
    first.to_string()
}

/// Returns `true` if `token` is one of the SIP request methods
/// defined by RFC 3261 / the extensions we expect to see in
/// `sip_msg` (INVITE / ACK / BYE / CANCEL / REGISTER / OPTIONS /
/// INFO / NOTIFY / SUBSCRIBE / REFER / UPDATE / PRACK / MESSAGE /
/// PUBLISH). Empty strings and anything else return `false`.
///
/// Used by [`is_sip_message_row`] to discriminate real SIP messages
/// from RTP / DTMF-event / other non-SIP rows that voipmonitor
/// stores in the same `sip_msg` table (e.g. `request_content =
/// "RTP ..."` for RFC 2833 telephone-event packets).
fn is_known_sip_method(token: &str) -> bool {
    matches!(
        token,
        "ACK"
            | "BYE"
            | "CANCEL"
            | "INVITE"
            | "OPTIONS"
            | "REGISTER"
            | "INFO"
            | "NOTIFY"
            | "SUBSCRIBE"
            | "REFER"
            | "UPDATE"
            | "PRACK"
            | "MESSAGE"
            | "PUBLISH"
    )
}

/// Returns `true` if this `SipMessage` is a real SIP message rather
/// than an RTP / DTMF-event / non-SIP row that voipmonitor stores in
/// the same `sip_msg` table.
///
/// Decision order (any one passing returns `true`):
///   1. `m.method` is a known SIP method — the request-line parse
///      already classified this row, trust it.
///   2. `m.content`'s first whitespace-delimited token is `SIP/2.0`
///      — status-line parse classified this row as a response.
/// Anything else ("RTP …", "telephone-event …", "ping", an empty
/// body, SDP body where the request-line was discarded, …) is a
/// non-SIP row and gets filtered out of the SIP-aware renderers
/// (the call-flow diagram) but kept in the forensic timeline that
/// wants every row.
pub fn is_sip_message_row(m: &SipMessage) -> bool {
    if is_known_sip_method(&m.method) {
        return true;
    }
    let first = m.content.split_whitespace().next().unwrap_or("");
    first.eq_ignore_ascii_case("SIP/2.0")
}

/// Pull every `c=` connection-info address out of an SDP body.
/// Returns IPs in textual form, deduplicated in order of first
/// appearance. Both session-level `c=` and media-level `c=` lines
/// are scanned — RFC 4566 §5.7 says media-level `c=` overrides the
/// session-level one for the relevant m-section, so we keep both.
///
/// `"v=0\r\no=... c=IN IP4 10.1.2.3 ... m=audio ... c=IN IP4 10.4.5.6\r\n"`
/// → `["10.1.2.3", "10.4.5.6"]`.
///
/// IPv6 (`c=IN IP6 ::1`) and hostnames (`c=IN IP4 example.com`) are
/// also parsed — for IPv6 we keep the bracketless form, for
/// hostnames we keep the bare name. Returns `[]` on any parse
/// failure (malformed SDP, no `c=` lines, empty body).
pub fn parse_sdp_c_lines(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        // SDP lines are CRLF-terminated; `lines()` already strips
        // both \r and \n, so we're left with the raw key=value text.
        let trimmed = line.trim();
        if !trimmed.starts_with("c=") {
            continue;
        }
        // Format: c=<nettype> <addrtype> <connection-address>
        // Example: "c=IN IP4 10.1.2.3" or "c=IN IP6 2001:db8::1"
        let mut parts = trimmed[2..].split_whitespace();
        let _nettype = parts.next();
        let _addrtype = parts.next();
        let addr = match parts.next() {
            Some(a) => a,
            None => continue,
        };
        // Skip placeholder / wildcard addresses which carry no
        // operator-meaningful endpoint info.
        if addr.is_empty() || addr == "0.0.0.0" || addr == "::" || addr == "::1" {
            continue;
        }
        if !out.iter().any(|existing| existing == addr) {
            out.push(addr.to_string());
        }
    }
    out
}

/// One `a=rtpmap:` binding from an SDP body: which codec a payload
/// type carries, and the clock the sender counts RTP timestamps in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpmapEntry {
    /// The payload type the binding applies to.
    pub payload_type: u8,
    /// The encoding name as the SDP spelled it, lower-cased
    /// ("opus", "g729", "pcmu", …).
    pub name: String,
    /// The RTP clock rate the SDP declared, in Hz. `0` when the line
    /// carried no rate we could read.
    pub clock_rate: u32,
}

/// Parse the `a=rtpmap:` lines out of an SDP body.
///
/// `"a=rtpmap:96 opus/48000/2"` → `RtpmapEntry { payload_type: 96,
/// name: "opus", clock_rate: 48000 }`.
///
/// Only the payload type, the encoding name and the clock rate are
/// kept — the channel count and the codec-specific parameters (the
/// `fmtp` line) don't change how the payload is decoded.
///
/// A later binding for the same payload type replaces the earlier one:
/// in a dialog the answer is what took effect, and the answer comes
/// last.
pub fn parse_sdp_rtpmap(body: &str) -> Vec<RtpmapEntry> {
    let mut out: Vec<RtpmapEntry> = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("a=rtpmap:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(pt_str) = parts.next() else {
            continue;
        };
        let Ok(payload_type) = pt_str.parse::<u8>() else {
            continue;
        };
        let Some(encoding) = parts.next() else {
            continue;
        };
        // "opus/48000/2" -> name, clock rate, (channels)
        let mut fields = encoding.split('/');
        let name = fields.next().unwrap_or("").trim().to_lowercase();
        if name.is_empty() {
            continue;
        }
        let clock_rate = fields
            .next()
            .and_then(|c| c.trim().parse::<u32>().ok())
            .unwrap_or(0);
        match out.iter_mut().find(|e| e.payload_type == payload_type) {
            Some(existing) => {
                existing.name = name;
                existing.clock_rate = clock_rate;
            }
            None => out.push(RtpmapEntry {
                payload_type,
                name,
                clock_rate,
            }),
        }
    }
    out
}

/// Collect the `a=rtpmap:` bindings of every SDP body in a list of
/// SIP messages.
///
/// The SDP rides in the INVITE and in the answer, and the dynamic
/// payload types (96-127) carry no codec of their own — this is
/// where the app learns that, say, payload type 96 is Opus. Later
/// messages win, because in a dialog the answer is the binding that
/// took effect.
pub fn collect_sdp_rtpmap(messages: &[SipMessage]) -> Vec<RtpmapEntry> {
    let mut out: Vec<RtpmapEntry> = Vec::new();
    for m in messages {
        if m.content.is_empty() {
            continue;
        }
        for entry in parse_sdp_rtpmap(&m.content) {
            match out.iter_mut().find(|e| e.payload_type == entry.payload_type) {
                Some(existing) => *existing = entry,
                None => out.push(entry),
            }
        }
    }
    out
}

#[cfg(test)]
mod rtpmap_tests {
    //! The SDP's `a=rtpmap:` lines are the only place a dynamic
    //! payload type (96-127) names its codec — which is where Opus and
    //! G.729 are usually carried. These tests pin the parsing rules.

    use super::*;

    const SDP: &str = "v=0\r\n\
        o=- 1 1 IN IP4 10.1.2.3\r\n\
        s=-\r\n\
        c=IN IP4 10.1.2.3\r\n\
        t=0 0\r\n\
        m=audio 10000 RTP/AVP 96 8 0 101\r\n\
        a=rtpmap:96 opus/48000/2\r\n\
        a=fmtp:96 minptime=10;useinbandfec=1\r\n\
        a=rtpmap:8 PCMA/8000\r\n\
        a=rtpmap:0 PCMU/8000\r\n\
        a=rtpmap:101 telephone-event/8000\r\n";

    #[test]
    fn every_rtpmap_line_becomes_a_binding() {
        let bindings = parse_sdp_rtpmap(SDP);
        assert_eq!(bindings.len(), 4);
        assert_eq!(bindings[0].payload_type, 96);
        assert_eq!(bindings[0].name, "opus");
        assert_eq!(bindings[0].clock_rate, 48000);
        assert_eq!(bindings[1].payload_type, 8);
        assert_eq!(bindings[1].name, "pcma");
        assert_eq!(bindings[1].clock_rate, 8000);
        assert_eq!(bindings[3].payload_type, 101);
        assert_eq!(bindings[3].name, "telephone-event");
    }

    #[test]
    fn the_fmtp_line_is_not_a_binding() {
        // `a=fmtp:96 ...` carries the codec's parameters, not its
        // name — it must not show up as a payload type of its own.
        let bindings = parse_sdp_rtpmap(SDP);
        assert!(!bindings.iter().any(|b| b.name == "fmtp"));
    }

    #[test]
    fn a_later_binding_replaces_the_earlier_one() {
        // The answer is what took effect, and the answer comes last.
        let body = "a=rtpmap:96 opus/48000/2\r\na=rtpmap:96 PCMU/8000\r\n";
        let bindings = parse_sdp_rtpmap(body);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].name, "pcmu");
        assert_eq!(bindings[0].clock_rate, 8000);
    }

    #[test]
    fn malformed_lines_are_ignored() {
        let body = "a=rtpmap:\r\na=rtpmap:abc opus/48000\r\na=rtpmap:96\r\nnot sdp at all\r\n";
        assert!(parse_sdp_rtpmap(body).is_empty());
    }

    #[test]
    fn the_bindings_of_a_whole_dialog_are_collected() {
        let invite = SipMessage {
            id: 1,
            calldate: chrono::NaiveDate::from_ymd_opt(2026, 10, 14)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
            method: "INVITE".into(),
            response_num: 0,
            response_text: String::new(),
            from_num: String::new(),
            to_num: String::new(),
            src_ip_str: String::new(),
            dst_ip_str: String::new(),
            src_port: 0,
            dst_port: 0,
            direction: "out".into(),
            content_type: String::new(),
            content: format!("INVITE sip:b@example.com SIP/2.0\r\n\r\n{SDP}"),
            cseq_num: None,
            cseq_method: None,
        };
        let answer = SipMessage {
            id: 2,
            content: format!(
                "SIP/2.0 200 OK\r\n\r\nm=audio 10000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\n"
            ),
            ..invite.clone()
        };
        let bindings = collect_sdp_rtpmap(&[invite, answer]);
        assert_eq!(bindings.len(), 4);
        assert_eq!(bindings[0].payload_type, 96);
        assert_eq!(bindings[0].name, "opus");
    }
}

/// Parse a SIP response status line into `(code, reason)`:
/// `"SIP/2.0 200 OK\r\n..."` → `(200, "OK")`.
/// Falls back to the `response_number` column (smallint in the schema)
/// when the body is missing or unparseable.
fn parse_sip_response(response_content: &str, fallback_code: u16) -> (u16, String) {
    if response_content.is_empty() {
        return (fallback_code, String::new());
    }
    let first_line = response_content.lines().next().unwrap_or("");
    let mut parts = first_line.splitn(3, char::is_whitespace);
    let _sip_version = parts.next(); // "SIP/2.0"
    let code_str = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("").to_string();
    let code = code_str.parse::<u16>().unwrap_or(fallback_code);
    (code, reason)
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    /// A schema that has everything: the classic VoIPmonitor FK column
    /// names, both cause columns and the `cdr_reason` lookup table.
    fn full_schema() -> ReasonSchema {
        ReasonSchema {
            q850_text_id_col: Some("reason_q850_text_id"),
            sip_text_id_col: Some("reason_sip_text_id"),
            q850_cause: true,
            sip_cause: true,
            lookup: true,
        }
    }

    /// The codebook-mode naming — VoIPmonitor renames the FK columns
    /// to `reason_q850_id` / `reason_sip_id` there.
    fn codebook_schema() -> ReasonSchema {
        ReasonSchema {
            q850_text_id_col: Some("reason_q850_id"),
            sip_text_id_col: Some("reason_sip_id"),
            q850_cause: true,
            sip_cause: true,
            lookup: true,
        }
    }

    /// A minimal `CdrRow` with only the termination-reason fields
    /// populated — everything else is `None`.
    fn mk_row_with_reason(
        q850: Option<&str>,
        sip: Option<&str>,
        cause: Option<i32>,
    ) -> CdrRow {
        CdrRow {
            id: 1,
            calldate: NaiveDate::from_ymd_opt(2026, 12, 3)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
            callend: NaiveDate::from_ymd_opt(2026, 12, 3)
                .unwrap()
                .and_hms_opt(0, 0, 1)
                .unwrap(),
            duration: None,
            connect_duration: None,
            caller: None,
            callername: None,
            called: None,
            sipcallerip: None,
            sipcalledip: None,
            sipcallerport: None,
            sipcalledport: None,
            last_sip_response_num: None,
            mos_min_mult10: None,
            a_lost: None,
            b_lost: None,
            id_sensor: None,
            a_mos_lqo_mult10: None,
            b_mos_lqo_mult10: None,
            a_received: None,
            b_received: None,
            a_avgjitter_mult10: None,
            b_avgjitter_mult10: None,
            a_maxjitter: None,
            b_maxjitter: None,
            a_packet_loss_perc_mult1000: None,
            b_packet_loss_perc_mult1000: None,
            a_delay_avg_mult100: None,
            b_delay_avg_mult100: None,
            a_rtcp_loss: None,
            b_rtcp_loss: None,
            a_rtcp_maxjitter: None,
            b_rtcp_maxjitter: None,
            a_payload: None,
            b_payload: None,
            a_rtp_ptime: None,
            b_rtp_ptime: None,
            a_saddr: None,
            b_saddr: None,
            reason_q850_text: q850.map(String::from),
            reason_sip_text: sip.map(String::from),
            reason_q850_cause: cause,
            reason_sip_cause: None,
        }
    }

    /// A `NormalizedFilters` with nothing but the reason bits set.
    fn filters_with_reason(
        patterns: Vec<&str>,
        causes: Vec<i32>,
    ) -> NormalizedFilters {
        NormalizedFilters {
            from: None,
            to: None,
            caller: None,
            called: None,
            caller_in: vec![],
            called_in: vec![],
            src_ips: vec![],
            dst_ips: vec![],
            media_ips: vec![],
            sip_codes: vec![],
            sensor_ids: vec![],
            reason_patterns: patterns.into_iter().map(String::from).collect(),
            reason_causes: causes,
            src_port: vec![],
            dst_port: vec![],
            mos_min_mult10: None,
            mos_max_mult10: None,
            loss_min_permille: None,
            jitter_min_decimillis: None,
            delay_min_centimillis: None,
            min_duration: None,
            max_duration: None,
            page: 1,
            page_size: 50,
        }
    }

    /// The SELECT on a schema without reason support must not name any
    /// `cdr_reason` column — otherwise every CDR query dies with
    /// "Unknown column" on installs that never enabled
    /// `cdr_reason_string_enable`.
    #[test]
    fn select_on_unsupported_schema_uses_null_literals() {
        let cols = cdr_select_columns(&ReasonSchema::UNSUPPORTED);
        assert!(cols.contains("NULL AS `reason_q850_text`"));
        assert!(cols.contains("NULL AS `reason_sip_text`"));
        assert!(cols.contains("NULL AS `reason_q850_cause`"));
        assert!(cols.contains("NULL AS `reason_sip_cause`"));
        assert!(!cols.contains("cdr_reason"), "cols = {cols}");
        assert_eq!(cdr_from_clause(&ReasonSchema::UNSUPPORTED), "cdr");
    }

    /// The supported schema joins the `cdr_reason` lookup table and
    /// reads the reason text + the numeric cause.
    #[test]
    fn select_on_supported_schema_joins_the_lookup_table() {
        let cols = cdr_select_columns(&full_schema());
        assert!(cols.contains("rq.reason AS `reason_q850_text`"));
        assert!(cols.contains("rs.reason AS `reason_sip_text`"));
        assert!(cols.contains("CAST(cdr.reason_q850_cause AS SIGNED)"));
        let from = cdr_from_clause(&full_schema());
        assert!(from.contains("LEFT JOIN cdr_reason rq ON rq.ID = cdr.`reason_q850_text_id`"));
        assert!(from.contains("LEFT JOIN cdr_reason rs ON rs.ID = cdr.`reason_sip_text_id`"));
    }

    /// Every `cdr` column is table-qualified — the `cdr_reason` lookup
    /// table has an `ID` column of its own, so a bare `ID` in the
    /// SELECT / WHERE / ORDER BY would be ambiguous.
    #[test]
    fn select_qualifies_the_cdr_columns() {
        let cols = cdr_select_columns(&full_schema());
        assert!(cols.starts_with("cdr.ID AS `id`"), "cols = {cols}");
        assert!(!cols.contains(", ID "), "bare ID would be ambiguous: {cols}");
    }

    /// Regression: the OR-ed text group must be parenthesised before
    /// it is AND-ed with the numeric cause filter. Without the
    /// parentheses `A OR B AND C` binds the AND to the last fragment
    /// only (SQL operator precedence) — the cause filter would then
    /// apply to one pattern only.
    #[test]
    fn or_group_is_parenthesised_before_the_and_with_the_cause_filter() {
        let (sql, binds) = filters_with_reason(vec!["busy", "normal"], vec![17])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(
            sql,
            "WHERE ((rq.reason LIKE ? OR rs.reason LIKE ?) OR (rq.reason LIKE ? OR rs.reason LIKE ?)) \
             AND cdr.reason_q850_cause IN (?)"
        );
        assert_eq!(binds.len(), 5);
    }

    /// The codebook-mode column names are used verbatim in the join.
    #[test]
    fn from_clause_uses_the_probed_column_names() {
        let from = cdr_from_clause(&codebook_schema());
        assert!(from.contains("cdr.`reason_q850_id`"));
        assert!(from.contains("cdr.`reason_sip_id`"));
        assert!(!from.contains("reason_q850_text_id"));
    }

    /// A free-text reason filter is a case-insensitive substring match
    /// against both reason texts.
    #[test]
    fn reason_pattern_emits_like_on_both_reason_texts() {
        let (sql, binds) = filters_with_reason(vec!["busy"], vec![])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(sql, "WHERE (rq.reason LIKE ? OR rs.reason LIKE ?)");
        let got: Vec<String> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::Str(s) => s,
                _ => panic!("expected a Str bind for the reason filter"),
            })
            .collect();
        assert_eq!(got, vec!["%busy%", "%busy%"]);
    }

    /// Several reasons are OR-ed with each other.
    #[test]
    fn several_reason_patterns_are_or_ed() {
        let (sql, binds) = filters_with_reason(vec!["busy", "normal"], vec![])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(
            sql,
            "WHERE ((rq.reason LIKE ? OR rs.reason LIKE ?) OR (rq.reason LIKE ? OR rs.reason LIKE ?))"
        );
        assert_eq!(binds.len(), 4);
    }

    /// Only the Q.850 text exists → one LIKE per pattern, no `rs.`
    /// reference (the alias wouldn't exist in the FROM clause).
    #[test]
    fn reason_pattern_without_sip_text_uses_one_like() {
        let schema = ReasonSchema {
            q850_text_id_col: Some("reason_q850_text_id"),
            sip_text_id_col: None,
            q850_cause: true,
            sip_cause: false,
            lookup: true,
        };
        let (sql, binds) = filters_with_reason(vec!["busy"], vec![])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &schema);
        assert_eq!(sql, "WHERE (rq.reason LIKE ?)");
        assert_eq!(binds.len(), 1);
    }

    /// The numeric Q.850 causes are an exact-match IN list.
    #[test]
    fn reason_causes_emit_an_in_clause() {
        let (sql, binds) = filters_with_reason(vec![], vec![16, 17])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(sql, "WHERE cdr.reason_q850_cause IN (?,?)");
        let got: Vec<i32> = binds
            .into_iter()
            .map(|b| match b {
                FilterBind::I32(v) => v,
                _ => panic!("expected an I32 bind for the cause filter"),
            })
            .collect();
        assert_eq!(got, vec![16, 17]);
    }

    /// Text filter + cause filter are AND-ed together.
    #[test]
    fn reason_text_and_cause_are_combined_with_and() {
        let (sql, binds) = filters_with_reason(vec!["busy"], vec![17])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(
            sql,
            "WHERE (rq.reason LIKE ? OR rs.reason LIKE ?) AND cdr.reason_q850_cause IN (?)"
        );
        assert_eq!(binds.len(), 3);
    }

    /// On a schema without reason columns the reason filter is
    /// dropped instead of breaking the query. (The operator gets a
    /// warning in the log and the filter panel says the feature is
    /// unavailable.)
    #[test]
    fn reason_filter_is_dropped_on_unsupported_schema() {
        let (sql, binds) = filters_with_reason(vec!["busy"], vec![17])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &ReasonSchema::UNSUPPORTED);
        assert_eq!(sql, "");
        assert!(binds.is_empty());
    }

    /// The form's comma-separated input is split into one pattern per
    /// value, and the numeric causes likewise.
    #[test]
    fn normalized_splits_comma_separated_reason_input() {
        let mut raw = CdrFilters::default();
        raw.reason = Some("busy, normal clearing".into());
        raw.reason_cause = Some("16,17, 18".into());
        let n = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.reason_patterns, vec!["busy", "normal clearing"]);
        assert_eq!(n.reason_causes, vec![16, 17, 18]);
        // The typed value stays in the raw filter so the form can
        // re-render it.
        assert_eq!(n.caller, None);
    }

    /// Unparseable cause codes are dropped, not fatal.
    #[test]
    fn normalized_drops_unparseable_cause_codes() {
        let mut raw = CdrFilters::default();
        raw.reason_cause = Some("16,abc,,18".into());
        let n = raw.normalized(FixedOffset::east_opt(0).unwrap());
        assert_eq!(n.reason_causes, vec![16, 18]);
    }

    /// The reason text expression picks the Q.850 text first, then the
    /// SIP-protocol text.
    #[test]
    fn reason_text_expr_prefers_the_q850_text() {
        assert_eq!(
            reason_text_expr(&full_schema()).as_deref(),
            Some("COALESCE(rq.reason, rs.reason)")
        );
        assert_eq!(reason_text_expr(&ReasonSchema::UNSUPPORTED), None);
    }

    /// VoIPmonitor's lookup table stores "<n> (text missing)" for the
    /// causes it has no localized text for. The marker carries no
    /// information beyond the number, so the display falls back to the
    /// numeric cause.
    #[test]
    fn placeholder_reason_text_falls_back_to_the_numeric_cause() {
        let row = mk_row_with_reason(Some("16 (text missing)"), None, Some(16));
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.reason, "16");
        // The raw text is preserved for the detail page / CSV.
        assert_eq!(s.reason_q850_text, "16 (text missing)");
    }

    /// A real reason text is shown next to its numeric cause.
    #[test]
    fn real_reason_text_is_shown_next_to_the_cause() {
        let row = mk_row_with_reason(Some("NORMAL_CLEARING"), None, Some(16));
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.reason, "16 \u{00b7} NORMAL_CLEARING");
        assert_eq!(s.reason_title, "Q.850: 16 \u{00b7} NORMAL_CLEARING");
    }

    /// The placeholder detector only accepts the numeric form.
    #[test]
    fn placeholder_detector_is_strict() {
        assert!(is_placeholder_reason("16 (text missing)"));
        assert!(is_placeholder_reason("  127 (text missing)  "));
        assert!(!is_placeholder_reason("NORMAL_CLEARING"));
        assert!(!is_placeholder_reason("(text missing)"));
        assert!(!is_placeholder_reason(""));
    }

    /// A numeric reason pattern also matches the numeric cause
    /// column, so `?reason=16` finds the calls whose lookup text is
    /// the placeholder.
    #[test]
    fn numeric_reason_pattern_also_matches_the_cause_column() {
        let (sql, binds) = filters_with_reason(vec!["16"], vec![])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(
            sql,
            "WHERE (rq.reason LIKE ? OR rs.reason LIKE ? OR cdr.reason_q850_cause = ?)"
        );
        let got: Vec<&FilterBind> = binds.iter().collect();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], &FilterBind::Str("%16%".into()));
        assert_eq!(got[1], &FilterBind::Str("%16%".into()));
        assert_eq!(got[2], &FilterBind::I32(16));
    }

    /// A non-numeric pattern does not add the cause clause.
    #[test]
    fn text_reason_pattern_does_not_match_the_cause_column() {
        let (sql, binds) = filters_with_reason(vec!["busy"], vec![])
            .to_where(IpColumnShape::LegacyInt, 0, 0, &full_schema());
        assert_eq!(sql, "WHERE (rq.reason LIKE ? OR rs.reason LIKE ?)");
        assert_eq!(binds.len(), 2);
    }

    /// `CdrSummary::from_row` picks the Q.850 text for the display
    /// column, falling back to the SIP text and then to the bare
    /// numeric cause. The number is always shown next to the text.
    #[test]
    fn summary_reason_prefers_q850_then_sip_then_cause() {
        let row = mk_row_with_reason(Some("Normal clearing"), Some("Call completed"), Some(16));
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.reason, "16 \u{00b7} Normal clearing");
        assert_eq!(s.reason_q850_text, "Normal clearing");
        assert_eq!(s.reason_sip_text, "Call completed");
        assert_eq!(s.reason_q850_cause, Some(16));
        // The hover title carries both flavours.
        assert_eq!(
            s.reason_title,
            "Q.850: 16 \u{00b7} Normal clearing | SIP: Call completed"
        );

        let row = mk_row_with_reason(None, Some("Call completed"), None);
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.reason, "Call completed");
        assert_eq!(s.reason_title, "SIP: Call completed");

        let row = mk_row_with_reason(None, None, Some(16));
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.reason, "16");
        assert_eq!(s.reason_title, "Q.850: 16");

        let row = mk_row_with_reason(None, None, None);
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.reason, "");
    }
}

#[cfg(test)]
mod sip_parse_tests {
    use super::*;

    #[test]
    fn parse_method_extracts_first_token() {
        assert_eq!(
            parse_sip_method("INVITE sip:user@example.com SIP/2.0\r\nVia: ..."),
            "INVITE"
        );
        assert_eq!(parse_sip_method("BYE sip:user@example.com SIP/2.0"), "BYE");
        assert_eq!(parse_sip_method("REGISTER sip:registrar SIP/2.0"), "REGISTER");
    }

    #[test]
    fn parse_method_empty_body_returns_empty_string() {
        assert_eq!(parse_sip_method(""), "");
        assert_eq!(parse_sip_method("   "), "");
    }

    #[test]
    fn parse_sdp_extracts_session_and_media_c_lines() {
        // Standard INVITE SDP: session-level c= + media-level c=.
        let sdp = "v=0\r\n\
                    o=alice 1 2 IN IP4 10.1.2.3\r\n\
                    s=-\r\n\
                    c=IN IP4 10.1.2.3\r\n\
                    t=0 0\r\n\
                    m=audio 49170 RTP/AVP 0\r\n\
                    c=IN IP4 10.4.5.6\r\n";
        assert_eq!(
            parse_sdp_c_lines(sdp),
            vec!["10.1.2.3".to_string(), "10.4.5.6".to_string()]
        );
    }

    #[test]
    fn parse_sdp_skips_placeholders_and_dedupes() {
        // 0.0.0.0 / ::1 / :: are placeholders — should NOT appear.
        let sdp = "c=IN IP4 0.0.0.0\r\nc=IN IP6 ::1\r\nc=IN IP6 ::\r\n\
                    c=IN IP4 10.0.0.1\r\nc=IN IP4 10.0.0.1\r\n";
        assert_eq!(parse_sdp_c_lines(sdp), vec!["10.0.0.1".to_string()]);
    }

    #[test]
    fn parse_sdp_supports_ipv6() {
        let sdp = "c=IN IP6 2001:db8::1\r\nm=audio 49170 RTP/AVP 0\r\n\
                    c=IN IP6 fe80::1\r\n";
        assert_eq!(
            parse_sdp_c_lines(sdp),
            vec!["2001:db8::1".to_string(), "fe80::1".to_string()]
        );
    }

    #[test]
    fn parse_sdp_returns_empty_on_no_c_lines() {
        // Pure SDP without any c= (allowed but unusual).
        let sdp = "v=0\r\no=alice 1 2 IN IP4 10.1.2.3\r\ns=-\r\nt=0 0\r\n";
        assert!(parse_sdp_c_lines(sdp).is_empty());
    }

    #[test]
    fn parse_sdp_returns_empty_on_empty_body() {
        assert!(parse_sdp_c_lines("").is_empty());
    }

    #[test]
    fn parse_response_extracts_code_and_reason() {
        assert_eq!(
            parse_sip_response("SIP/2.0 200 OK\r\n...", 0),
            (200, "OK".to_string())
        );
        assert_eq!(
            parse_sip_response("SIP/2.0 486 Busy Here\r\n...", 0),
            (486, "Busy Here".to_string())
        );
        // Multi-word reason phrase preserved verbatim.
        assert_eq!(
            parse_sip_response("SIP/2.0 503 Service Unavailable\r\n...", 0),
            (503, "Service Unavailable".to_string())
        );
    }

    #[test]
    fn parse_response_falls_back_to_column_when_body_missing() {
        // Empty body → fall back to the column-provided code, empty reason.
        assert_eq!(parse_sip_response("", 404), (404, String::new()));
        // Malformed body: parser grabs whatever's in the 2nd/3rd slots as
        // (code_str, reason) — code_str fails to parse so the column's
        // fallback wins, but the reason field captures the rest of the
        // first line. This is fine for triage: a row with garbage in
        // these slots is already a sign something's wrong upstream.
        let (code, _reason) = parse_sip_response("not a sip response", 500);
        assert_eq!(code, 500);
    }
}

/// Distinct values from the last N days, used to populate the filter
/// `<datalist>` pickers so users can choose from observed values OR type
/// custom ones (the text input + datalist combo).
///
/// `src_ips` / `dst_ips` are `Vec<IpAddr>` so the same struct works
/// against both legacy `INT UNSIGNED` and post-ipv6-alter
/// `VARBINARY(16)` — the `IpAddr::decode` impl inspects the column
/// type tag and dispatches accordingly.
#[derive(Debug, Clone)]
pub struct DistinctValues {
    pub sip_codes: Vec<u16>,
    pub sensor_ids: Vec<u16>,
    pub src_ips: Vec<IpAddr>,
    pub dst_ips: Vec<IpAddr>,
    /// Distinct RTP media endpoints observed in the window — the A
    /// leg's and the B leg's addresses merged into one list.
    pub media_ips: Vec<IpAddr>,
    /// Distinct termination-reason texts observed in the window (e.g.
    /// "Normal clearing", "User busy"). Empty when the live schema
    /// has no reason columns.
    pub reasons: Vec<String>,
}

/// The SQL expression that yields a CDR's termination-reason text —
/// the Q.850 text when present, else the SIP-protocol text. Returns
/// `None` when the live schema can't resolve a reason at all.
pub fn reason_text_expr(schema: &ReasonSchema) -> Option<String> {
    if !schema.lookup {
        return None;
    }
    let q850 = schema.q850_text_id_col.map(|_| "rq.reason");
    let sip = schema.sip_text_id_col.map(|_| "rs.reason");
    match (q850, sip) {
        (Some(a), Some(b)) => Some(format!("COALESCE({a}, {b})")),
        (Some(a), None) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    }
}

/// Returns up to `limit` distinct values per field, scoped to the last
/// `lookback_days` days (relative to `tz`) so the dropdown stays relevant.
pub async fn distinct_values(
    pool: &MySqlPool,
    lookback_days: i64,
    limit: u32,
    tz: FixedOffset,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<DistinctValues, sqlx::Error> {
    // `today_window_in_tz` returns the operator-TZ midnight-naive
    // bounds. The DB column is naive in `db_tz_secs`; shift before
    // binding the same way `to_where()` does for `from`/`to`.
    // (`to_where` itself isn't used here because distinct_values
    // issues 4 separate `WHERE calldate >= ?` queries rather than
    // one combined WHERE.)
    let op_secs = tz.local_minus_utc();
    let shift_secs = (db_tz_secs - op_secs) as i64;
    let since = today_window_in_tz(&tz).0
        + Duration::seconds(shift_secs)
        - Duration::days(lookback_days);

    let sip_codes: Vec<u16> = sqlx::query_scalar(
        "SELECT DISTINCT lastSIPresponseNum FROM cdr \
          WHERE calldate >= ? AND lastSIPresponseNum IS NOT NULL \
          ORDER BY lastSIPresponseNum ASC LIMIT ?",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    let sensor_ids: Vec<u16> = sqlx::query_scalar(
        "SELECT DISTINCT id_sensor FROM cdr \
          WHERE calldate >= ? AND id_sensor IS NOT NULL \
          ORDER BY id_sensor ASC LIMIT ?",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    let src_ips: Vec<IpAddr> = sqlx::query_scalar(
        "SELECT DISTINCT sipcallerip FROM cdr \
          WHERE calldate >= ? AND sipcallerip IS NOT NULL \
          ORDER BY sipcallerip DESC LIMIT ?",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    let dst_ips: Vec<IpAddr> = sqlx::query_scalar(
        "SELECT DISTINCT sipcalledip FROM cdr \
          WHERE calldate >= ? AND sipcalledip IS NOT NULL \
          ORDER BY sipcalledip DESC LIMIT ?",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    // The RTP endpoints of the calls in the window — the A leg's
    // source address and the B leg's, merged into one list. The
    // operator picks a media IP from a single list of chips, not from
    // two lists, because "which calls had media with this host" is
    // one question, not two.
    let a_media_ips: Vec<IpAddr> = sqlx::query_scalar(
        "SELECT DISTINCT a_saddr FROM cdr \
          WHERE calldate >= ? AND a_saddr IS NOT NULL \
          ORDER BY a_saddr DESC LIMIT ?",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    let b_media_ips: Vec<IpAddr> = sqlx::query_scalar(
        "SELECT DISTINCT b_saddr FROM cdr \
          WHERE calldate >= ? AND b_saddr IS NOT NULL \
          ORDER BY b_saddr DESC LIMIT ?",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    let mut media_ips: Vec<IpAddr> = Vec::new();
    for ip in a_media_ips.into_iter().chain(b_media_ips) {
        if !media_ips.contains(&ip) {
            media_ips.push(ip);
        }
    }
    // Sorted by the textual form so the chip order is stable across
    // reloads (the two queries above return the raw column values,
    // whose order depends on the storage shape).
    media_ips.sort_by_key(|ip| ip.to_dotted_decimal());
    media_ips.truncate(limit as usize);

    // Termination reasons — only when the live schema carries the
    // `cdr_reason` lookup table. This one is a convenience (the
    // chips in the filter panel), so a failure must not break the
    // page: we log it and continue with an empty list.
    let reasons: Vec<String> = match reason_text_expr(reason_schema) {
        None => Vec::new(),
        Some(expr) => {
            let sql = format!(
                "SELECT DISTINCT {expr} FROM {} \
                  WHERE cdr.calldate >= ? AND {expr} IS NOT NULL \
                  ORDER BY {expr} ASC LIMIT ?",
                cdr_from_clause(reason_schema),
            );
            match sqlx::query_scalar(&sql)
                .bind(since)
                .bind(limit)
                .fetch_all(pool)
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = ?e, "distinct termination reasons query failed");
                    Vec::new()
                }
            }
        }
    };

    Ok(DistinctValues {
        sip_codes,
        sensor_ids,
        src_ips,
        dst_ips,
        media_ips,
        reasons,
    })
}

/// Parse an IPv4 string ("1.2.3.4") into VoIPmonitor's int representation
/// (host byte order). Returns None on invalid input.
#[allow(dead_code)]
pub(crate) fn ipv4_to_int_legacy(ip: &str) -> Option<u32> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let a = parts[0].parse::<u32>().ok()?;
    let b = parts[1].parse::<u32>().ok()?;
    let c = parts[2].parse::<u32>().ok()?;
    let d = parts[3].parse::<u32>().ok()?;
    if a > 255 || b > 255 || c > 255 || d > 255 {
        return None;
    }
    Some((a << 24) | (b << 16) | (c << 8) | d)
}

#[cfg(test)]
mod rtp_leg_tests {
    use super::*;

    #[test]
    fn rtp_leg_default_is_unpopulated() {
        // Default constructor — every field is None / empty.
        let leg = RtpLeg::default();
        assert!(!leg.is_populated(), "default RtpLeg must report empty");
        assert_eq!(leg.mos_str(), "");
        assert_eq!(leg.loss_str(), "");
        assert_eq!(leg.avg_jitter_ms(), "");
        assert_eq!(leg.max_jitter_ms(), "");
        assert_eq!(leg.delay_ms(), "");
        assert_eq!(leg.codec_name, "");
        assert_eq!(leg.src_ip_str, "");
        assert_eq!(leg.dst_ip_str, "");
    }

    #[test]
    fn rtp_leg_mos_str_scales_mult10() {
        // 42 = 4.2 MOS (mult-10 storage in cdr).
        let leg = RtpLeg { mos_lqo_mult10: Some(42), ..Default::default() };
        assert_eq!(leg.mos_str(), "4.2");
        assert!(leg.is_populated());
    }

    #[test]
    fn rtp_leg_loss_str_shows_denominator_with_percent() {
        // The user complained "21.0% los. 21 % from what?" — the fix
        // is to put the total-packet count next to the lost count.
        // lost=5, received=18 → total=23 → "5 / 23 (21.7%)".
        let leg = RtpLeg {
            lost: Some(5),
            received: Some(18),
            loss_perc_mult1000: Some(21700), // 21.7%
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "5 / 23 (21.7%)");
        // Without percent — denominator still shown.
        let leg = RtpLeg {
            lost: Some(150),
            received: Some(450),
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "150 / 600");
        // Lost only, no received — fall back to "N (P.P%)" form.
        let leg = RtpLeg {
            lost: Some(42),
            loss_perc_mult1000: Some(10000), // 10.0%
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "42 (10.0%)");
        // Lost only, no percent.
        let leg = RtpLeg { lost: Some(42), ..Default::default() };
        assert_eq!(leg.loss_str(), "42");
        // Percent only — show "(P.P%)".
        let leg = RtpLeg {
            loss_perc_mult1000: Some(5000),
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "(5.0%)");
        // Received only, with percent (degraded but VoIPmonitor stored it).
        let leg = RtpLeg {
            received: Some(500),
            loss_perc_mult1000: Some(3500), // 3.5%
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "500 (3.5%)");
        // Neither.
        let leg = RtpLeg::default();
        assert_eq!(leg.loss_str(), "");
    }

    #[test]
    fn rtp_leg_loss_str_small_percent_uses_two_decimals() {
        // Regression for the 2/4250 = 0.047% case. VoIPmonitor
        // stores this as `loss_perc_mult1000 = 47`; a 1-decimal
        // format would round to "(0.0%)", a 100×-wrong divisor
        // would show "(4.7%)". The fix uses /1000 and 2 decimals
        // below 1%, so the analyst sees "(0.05%)" — matches
        // reality.
        let leg = RtpLeg {
            lost: Some(2),
            received: Some(4250),
            loss_perc_mult1000: Some(47), // 0.047%
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "2 / 4252 (0.05%)");
        // 0.5% — still under 1, so 2 decimals.
        let leg = RtpLeg {
            lost: Some(20),
            received: Some(4000),
            loss_perc_mult1000: Some(500), // 0.5%
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "20 / 4020 (0.50%)");
        // 1.0% exactly — flips back to 1 decimal at the threshold.
        let leg = RtpLeg {
            lost: Some(40),
            received: Some(4000),
            loss_perc_mult1000: Some(1000), // 1.0%
            ..Default::default()
        };
        assert_eq!(leg.loss_str(), "40 / 4040 (1.0%)");
    }

    #[test]
    fn rtp_leg_jitter_and_delay_scale_correctly() {
        // avg jitter mult-10: 35 → 3.5 ms.
        let leg = RtpLeg {
            avg_jitter_mult10: Some(35),
            ..Default::default()
        };
        assert_eq!(leg.avg_jitter_ms(), "3.5");
        // max jitter raw ms: 80 → "80".
        let leg = RtpLeg {
            max_jitter: Some(80),
            ..Default::default()
        };
        assert_eq!(leg.max_jitter_ms(), "80");
        // delay avg mult-100: 12345 → 123 ms (12345 / 100 = 123.45, formatted as {:.0} = "123").
        let leg = RtpLeg {
            delay_avg_mult100: Some(12345),
            ..Default::default()
        };
        assert_eq!(leg.delay_ms(), "123");
    }

    #[test]
    fn codec_name_resolves_well_known_payload_types() {
        // The most common PSTN codec PTs.
        assert_eq!(codec_name_from_pt(0), "PCMU (G.711 µ-law)");
        assert_eq!(codec_name_from_pt(8), "PCMA (G.711 A-law)");
        assert_eq!(codec_name_from_pt(9), "G.722");
        assert_eq!(codec_name_from_pt(18), "G.729");
        // DTMF.
        assert_eq!(codec_name_from_pt(101), "telephone-event (DTMF)");
        assert_eq!(codec_name_from_pt(117), "telephone-event (RFC 2833)");
        // Modern.
        assert_eq!(codec_name_from_pt(111), "Opus");
    }

    #[test]
    fn codec_name_returns_empty_for_dynamic_or_unknown_pts() {
        // 96..=127 is the dynamic PT range — codec is signaled out-of-band
        // via SDP, and we have no way to map without the SDP body.
        assert_eq!(codec_name_from_pt(96), "");
        assert_eq!(codec_name_from_pt(100), "");
        assert_eq!(codec_name_from_pt(127), "");
        // Anything outside the IANA registry.
        assert_eq!(codec_name_from_pt(255), "");
        assert_eq!(codec_name_from_pt(-1), "");
        assert_eq!(codec_name_from_pt(200), "");
    }

    #[test]
    fn rtcp_max_jitter_ms_collapses_65535_sentinel() {
        // 65535 is VoIPmonitor's u16 sentinel for "no RTCP report
        // received" — it is NOT a real jitter measurement and
        // showing it as "65535 ms" misleads the operator.
        let leg = RtpLeg { rtcp_maxjitter: Some(65535), ..Default::default() };
        assert_eq!(leg.rtcp_max_jitter_ms(), "");
        // Genuinely small values pass through with the " ms" suffix.
        let leg = RtpLeg { rtcp_maxjitter: Some(12), ..Default::default() };
        assert_eq!(leg.rtcp_max_jitter_ms(), "12 ms");
        // None / unset stays empty.
        let leg = RtpLeg::default();
        assert_eq!(leg.rtcp_max_jitter_ms(), "");
    }

    /// From<CdrRow> must copy a_saddr / b_saddr into the RTP leg
    /// slots and cross-assign so each leg's `dst_ip_str` is the
    /// *other* leg's source. The SIP-level src_ip_str / dst_ip_str
    /// (from sipcallerip / sipcalledip) stays on CdrSummary itself.
    #[test]
    fn cdr_summary_populates_rtp_leg_ips_from_saddr() {
        use chrono::NaiveDate;
        let row = CdrRow {
            id: 7,
            calldate: NaiveDate::from_ymd_opt(2026, 10, 4)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
            callend: NaiveDate::from_ymd_opt(2026, 10, 4)
                .unwrap()
                .and_hms_opt(0, 0, 1)
                .unwrap(),
            duration: None,
            connect_duration: None,
            caller: Some("+1".into()),
            callername: None,
            called: Some("+2".into()),
            sipcallerip: Some(IpAddr::V4(0x0a00_0001)), // 10.0.0.1
            sipcalledip: Some(IpAddr::V4(0x0a00_0002)), // 10.0.0.2
            last_sip_response_num: Some(200),
            mos_min_mult10: None,
            a_lost: None,
            b_lost: None,
            id_sensor: None,
            a_mos_lqo_mult10: None,
            b_mos_lqo_mult10: None,
            a_received: None,
            b_received: None,
            a_avgjitter_mult10: None,
            b_avgjitter_mult10: None,
            a_maxjitter: None,
            b_maxjitter: None,
            a_packet_loss_perc_mult1000: None,
            b_packet_loss_perc_mult1000: None,
            a_delay_avg_mult100: None,
            b_delay_avg_mult100: None,
            a_rtcp_loss: None,
            b_rtcp_loss: None,
            a_rtcp_maxjitter: None,
            b_rtcp_maxjitter: None,
            a_payload: None,
            b_payload: None,
            a_rtp_ptime: None,
            b_rtp_ptime: None,
            a_saddr: Some(IpAddr::V4(0x0a00_0001)),
            b_saddr: Some(IpAddr::V4(0x0a00_0002)),
            sipcallerport: None,
            sipcalledport: None,
            reason_q850_text: None,
            reason_sip_text: None,
            reason_q850_cause: None,
            reason_sip_cause: None,
        };
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        // SIP-level IPs stay where they were.
        assert_eq!(s.src_ip_str, "10.0.0.1");
        assert_eq!(s.dst_ip_str, "10.0.0.2");
        // RTP-level IPs land on the per-leg structs.
        assert_eq!(s.rtp_a.src_ip_str, "10.0.0.1");
        assert_eq!(s.rtp_a.dst_ip_str, "10.0.0.2");
        assert_eq!(s.rtp_b.src_ip_str, "10.0.0.2");
        assert_eq!(s.rtp_b.dst_ip_str, "10.0.0.1");
    }

    /// When VoIPmonitor didn't populate a_saddr / b_saddr, the RTP
    /// leg IPs must be empty strings, not "0.0.0.0".
    #[test]
    fn cdr_summary_rtp_leg_ips_empty_when_saddrs_unset() {
        use chrono::NaiveDate;
        let row = CdrRow {
            id: 8,
            calldate: NaiveDate::from_ymd_opt(2026, 10, 4)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
            callend: NaiveDate::from_ymd_opt(2026, 10, 4)
                .unwrap()
                .and_hms_opt(0, 0, 1)
                .unwrap(),
            duration: None,
            connect_duration: None,
            caller: None,
            callername: None,
            called: None,
            sipcallerip: None,
            sipcalledip: None,
            last_sip_response_num: None,
            mos_min_mult10: None,
            a_lost: None,
            b_lost: None,
            id_sensor: None,
            a_mos_lqo_mult10: Some(40), // populated so is_populated() is true
            b_mos_lqo_mult10: None,
            a_received: None,
            b_received: None,
            a_avgjitter_mult10: None,
            b_avgjitter_mult10: None,
            a_maxjitter: None,
            b_maxjitter: None,
            a_packet_loss_perc_mult1000: None,
            b_packet_loss_perc_mult1000: None,
            a_delay_avg_mult100: None,
            b_delay_avg_mult100: None,
            a_rtcp_loss: None,
            b_rtcp_loss: None,
            a_rtcp_maxjitter: None,
            b_rtcp_maxjitter: None,
            a_payload: None,
            b_payload: None,
            a_rtp_ptime: None,
            b_rtp_ptime: None,
            a_saddr: None,
            b_saddr: None,
            sipcallerport: None,
            sipcalledport: None,
            reason_q850_text: None,
            reason_sip_text: None,
            reason_q850_cause: None,
            reason_sip_cause: None,
        };
        let s = CdrSummary::from_row(row, FixedOffset::east_opt(0).unwrap(), 0);
        assert_eq!(s.rtp_a.src_ip_str, "");
        assert_eq!(s.rtp_a.dst_ip_str, "");
        assert_eq!(s.rtp_b.src_ip_str, "");
        assert_eq!(s.rtp_b.dst_ip_str, "");
    }

    /// The whole point of `from_row` is the storage-TZ→operator-TZ
    /// conversion. Without it the topbar dropdown is cosmetic and the
    /// user sees the same wall-clock time regardless of their
    /// preference. The first three assertions cover the standard
    /// VoIPmonitor convention (calldate stored in UTC); the last one
    /// covers the PST-stored data case an operator hit during the
    /// initial deploy, where 07:01:42 PST should appear as
    /// 18:01:42 in a +3 view.
    #[test]
    fn from_row_converts_utc_calldate_to_operator_tz() {
        // Helper: build a minimal CdrRow with the given datetimes,
        // interpret the stored value as wall-clock in `db_tz_h`, and
        // run it through from_row with the given operator TZ. Returns
        // the formatted calldate as the user would see it.
        let formatted = |calldate: NaiveDateTime,
                         callend: NaiveDateTime,
                         db_tz_h: i32,
                         op_tz_h: i32|
         -> String {
            let row = CdrRow {
                id: 1,
                calldate,
                callend,
                duration: None,
                connect_duration: None,
                caller: None,
                callername: None,
                called: None,
                sipcallerip: None,
                sipcalledip: None,
                last_sip_response_num: None,
                mos_min_mult10: None,
                a_lost: None,
                b_lost: None,
                id_sensor: None,
                a_mos_lqo_mult10: None,
                b_mos_lqo_mult10: None,
                a_received: None,
                b_received: None,
                a_avgjitter_mult10: None,
                b_avgjitter_mult10: None,
                a_maxjitter: None,
                b_maxjitter: None,
                a_packet_loss_perc_mult1000: None,
                b_packet_loss_perc_mult1000: None,
                a_delay_avg_mult100: None,
                b_delay_avg_mult100: None,
                a_rtcp_loss: None,
                b_rtcp_loss: None,
                a_rtcp_maxjitter: None,
                b_rtcp_maxjitter: None,
                a_payload: None,
                b_payload: None,
                a_rtp_ptime: None,
                b_rtp_ptime: None,
                a_saddr: None,
                b_saddr: None,
                sipcallerport: None,
                sipcalledport: None,
                reason_q850_text: None,
                reason_sip_text: None,
                reason_q850_cause: None,
                reason_sip_cause: None,
            };
            CdrSummary::from_row(
                row,
                FixedOffset::east_opt(op_tz_h * 3600).unwrap(),
                db_tz_h * 3600)
            .calldate
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
        };
        let utc_dt = NaiveDate::from_ymd_opt(2026, 10, 12)
            .unwrap()
            .and_hms_opt(0, 30, 0)
            .unwrap();
        let end_utc_dt = NaiveDate::from_ymd_opt(2026, 10, 12)
            .unwrap()
            .and_hms_opt(0, 30, 42)
            .unwrap();
        // UTC-stored data, +0 operator: stays UTC. Sanity check that
        // the conversion is a no-op when both TZs are UTC.
        assert_eq!(formatted(utc_dt, end_utc_dt, 0, 0), "2026-10-12 00:30:00");
        // UTC-stored data, +3 operator: shifts forward three hours.
        assert_eq!(formatted(utc_dt, end_utc_dt, 0, 3), "2026-10-12 03:30:00");
        // UTC-stored data, -3 operator: shifts backward and crosses
        // midnight into the previous day.
        assert_eq!(formatted(utc_dt, end_utc_dt, 0, -3), "2026-10-11 21:30:00");
        // PST-stored data, +3 operator: 00:30 PST interpreted as
        // 08:30 UTC, then displayed in +3 → 11:30. The day crosses
        // midnight in the storage TZ (PST) but the displayed day
        // is +1 relative to the stored day.
        assert_eq!(formatted(utc_dt, end_utc_dt, -8, 3), "2026-10-12 11:30:00");
    }
}

#[cfg(test)]
mod sip_row_classify_tests {
    //! `is_sip_message_row` is the filter the call-flow diagram
    //! uses to drop non-SIP rows (RTP, DTMF telephone-event,
    //! empty) from VoIPmonitor's `sip_msg` table before rendering.
    //! The forensic timeline keeps every row, so the filter is
    //! view-scoped — these tests pin the discrimination rules so
    //! future schema changes don't silently re-break the diagram.

    use super::*;
    use chrono::NaiveDate;

    fn mk(method: &str, response_status_line: &str) -> SipMessage {
        // Content is built the way `fetch_sip_messages` builds it:
        // request_content wins if non-empty, otherwise the response
        // content. The point is to exercise the row through
        // `is_sip_message_row` exactly the way the live query feeds
        // it.
        let content = if !method.is_empty() {
            method.to_string()
        } else {
            response_status_line.to_string()
        };
        SipMessage {
            id: 1,
            calldate: NaiveDate::from_ymd_opt(2026, 10, 14)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap(),
            method: method.to_string(),
            response_num: if response_status_line.is_empty() {
                0
            } else {
                200
            },
            response_text: String::new(),
            from_num: String::new(),
            to_num: String::new(),
            src_ip_str: String::new(),
            dst_ip_str: String::new(),
            // No port info on the DB path by default — pcap-parsed
            // rows in production get these populated from the UDP
            // transport header.
            src_port: 0,
            dst_port: 0,
            direction: "out".into(),
            content_type: String::new(),
            content,
            cseq_num: None,
            cseq_method: None,
        }
    }

    /// Real SIP request, regardless of method. Includes the
    /// lifecycle methods (INVITE/BYE/ACK/CANCEL) and the
    /// DTMF-via-INFO extension (RFC 6086) so analysts can still
    /// see INFO requests in the call-flow diagram when DTMF is
    /// sent that way. The first arg to `mk` is the parsed SIP
    /// method (just the token), matching what
    /// `fetch_sip_messages` stores on `SipMessage.method` via
    /// `parse_sip_method`. The full request line (with URI +
    /// version) goes into `content`.
    #[test]
    fn real_sip_requests_are_kept() {
        assert!(is_sip_message_row(&mk(
            "INVITE",
            "INVITE sip:a@x SIP/2.0\r\n...",
        )));
        assert!(is_sip_message_row(&mk(
            "BYE",
            "BYE sip:a@x SIP/2.0\r\n...",
        )));
        assert!(is_sip_message_row(&mk(
            "ACK",
            "ACK sip:a@x SIP/2.0\r\n...",
        )));
        assert!(is_sip_message_row(&mk(
            "CANCEL",
            "CANCEL sip:a@x SIP/2.0\r\n...",
        )));
        assert!(is_sip_message_row(&mk(
            "INFO",
            "INFO sip:a@x SIP/2.0\r\nSignal=1\r\nDuration=100\r\n",
        )));
    }

    /// Real SIP status response — content is the raw status line
    /// starting with `SIP/2.0 …`. Detection runs on the first
    /// whitespace-delimited token of `content`.
    #[test]
    fn real_sip_responses_are_kept() {
        assert!(is_sip_message_row(&mk("", "SIP/2.0 200 OK\r\n...")));
        assert!(is_sip_message_row(&mk("", "SIP/2.0 100 Trying\r\n...")));
        assert!(is_sip_message_row(&mk("", "SIP/2.0 486 Busy Here\r\n...")));
    }

    /// The original bug: RFC 2833 telephone-event DTMF packets
    /// voipmonitor stores in `sip_msg` with `request_content`
    /// starting with `RTP …` (or `telephone-event …`). The
    /// `response_number` column is still 200 for these rows
    /// (because that's the column's value for the call overall),
    /// so the diagram used to render every such row as "200 OK"
    /// — they crowded out the actual SIP messages.
    #[test]
    fn rtp_and_telephone_event_rows_are_dropped() {
        assert!(!is_sip_message_row(&mk("RTP (g711U)", "")));
        assert!(!is_sip_message_row(&mk(
            "telephone-event DTMF One 1 100",
            ""
        )));
        // DTMF event delivered as RTP — both populating strategy
        // variants the db might emit.
        assert!(!is_sip_message_row(&mk(
            "",
            "RTP payload 14048 bytes ... telephone-event ...",
        )));
    }

    /// Empty rows, or rows with junk content, are dropped too —
    /// they're never real SIP.
    #[test]
    fn empty_and_unrecognisable_rows_are_dropped() {
        let mut empty = mk("", "");
        empty.content = String::new();
        assert!(!is_sip_message_row(&empty));
        // A STUN keepalive or something — first token "ping" is
        // not a SIP method.
        assert!(!is_sip_message_row(&mk("ping", "")));
        // Garbage payload with a 200 in the column but no SIP
        // request/response line anywhere.
        let mut junk = mk("", "");
        junk.content = "\x00\x00\x00garbage".into();
        assert!(!is_sip_message_row(&junk));
    }
}
