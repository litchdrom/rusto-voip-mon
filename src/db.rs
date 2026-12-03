use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use sqlx::Row;

pub async fn create_pool(database_url: &str) -> Result<MySqlPool> {
    MySqlPoolOptions::new()
        .max_connections(16)
        .min_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Some(Duration::from_secs(600)))
        .connect(database_url)
        .await
        .context("failed to connect to MySQL")
}

/// Shape of the IP columns in the VoIPmonitor `cdr` / `sip_msg` tables.
///
/// VoIPmonitor ships a one-shot `scripts/ipv6_alter.sql` migration that
/// converts every IP column from `INT UNSIGNED` (legacy IPv4-only) to
/// `VARBINARY(16)` (raw 4-byte IPv4 / 16-byte IPv6). When the operator
/// runs that script, sqlx refuses to decode the new column as `u32`.
///
/// This app supports both shapes at runtime by detecting which shape
/// the live DB has at startup and branching the read/write SQL on the
/// result — see [`detect_ip_column_shape`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpColumnShape {
    /// Legacy `INT UNSIGNED` columns. Read as `u32` (network byte
    /// order), write with `INET_ATON()`. IPv4 only.
    LegacyInt,
    /// Post-ipv6-alter `VARBINARY(16)` columns. Read as `Vec<u8>`
    /// (4 bytes = IPv4, 16 bytes = IPv6), write with `INET6_ATON()`.
    /// INET6_ATON auto-detects dotted-quad strings.
    Varbinary,
}

impl IpColumnShape {
    /// SQL function for converting a textual IP into the column's
    /// native type. Used by the filter path (`WHERE sipcallerip IN
    /// (?, ?, ...)` becomes `WHERE sipcallerip IN (FN(STRING), ...)`).
    pub fn inet_function(&self) -> &'static str {
        match self {
            IpColumnShape::LegacyInt => "INET_ATON",
            IpColumnShape::Varbinary => "INET6_ATON",
        }
    }

    /// SQL function for converting a column value into its textual
    /// representation. Used by the read path (`SELECT sipcallerip`
    /// becomes `SELECT FN(sipcallerip)` so we get a string back).
    pub fn inet_to_string_function(&self) -> &'static str {
        match self {
            IpColumnShape::LegacyInt => "INET_NTOA",
            IpColumnShape::Varbinary => "INET6_NTOA",
        }
    }
}

/// Detect whether the live database has legacy `INT UNSIGNED` IP
/// columns or post-ipv6-alter `VARBINARY(16)` columns. Result is
/// process-wide stable (the schema doesn't change at runtime in
/// normal operation), so this is called once at startup and the
/// result is cached in `AppState`.
///
/// We probe the `cdr.sipcallerip` column specifically — if it's
/// `varbinary`, we know the operator ran `ipv6_alter.sql`. If it's
/// `int` (or `int unsigned`), they haven't. Other IP columns
/// (`sipcalledip`, `a_saddr`, `b_saddr`, `sip_msg.ip_src`,
/// `sip_msg.ip_dst`) are converted in the same migration, so
/// probing one is sufficient.
///
/// Returns `LegacyInt` on error so the app falls back to the
/// long-standing SQL rather than refusing to start — better to ship
/// CDRs in a known shape than to refuse to boot on a transient DB
/// blip.
pub async fn detect_ip_column_shape(pool: &MySqlPool) -> IpColumnShape {
    let row = sqlx::query(
        "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS \
          WHERE TABLE_SCHEMA = DATABASE() \
            AND TABLE_NAME = 'cdr' \
            AND COLUMN_NAME = 'sipcallerip' \
          LIMIT 1",
    )
    .fetch_optional(pool)
    .await;

    match row {
        Ok(Some(row)) => {
            let data_type: Option<String> = row.try_get("DATA_TYPE").ok().flatten();
            match data_type.as_deref() {
                Some("varbinary") => IpColumnShape::Varbinary,
                _ => IpColumnShape::LegacyInt,
            }
        }
        _ => IpColumnShape::LegacyInt,
    }
}

/// Which termination-reason columns exist in the live VoIPmonitor
/// schema.
///
/// VoIPmonitor stores the *reason a call ended* in two parallel sets:
///
///   * `cdr.reason_q850_cause`      — the numeric Q.850 (ISDN) cause
///     (16 = normal clearing, 17 = user busy, 18 = no answer, …).
///   * `cdr.reason_q850_text_id`    — FK into `cdr_reason.ID`; the
///     lookup row carries the human-readable Q.850 text ("Normal
///     clearing").
///   * `cdr.reason_sip_cause`       — the numeric SIP-protocol cause.
///   * `cdr.reason_sip_text_id`     — FK into `cdr_reason.ID`; the
///     lookup row carries the SIP-protocol text ("Call completed
///     normally").
///
/// The sniffer only writes these when the operator has both the
/// `cdr_reason` lookup table installed **and** `cdr_reason_string_enable
/// = yes` in `voipmonitor.conf` — so on many installs the columns
/// simply do not exist. A `SELECT` that names a missing column fails
/// with "Unknown column", which would break every CDR query, so we
/// probe `INFORMATION_SCHEMA` once at boot and branch the SQL on the
/// result (same pattern as [`detect_ip_column_shape`]).
///
/// The FK column name differs between VoIPmonitor's classic mode
/// (`reason_q850_text_id`) and its codebook mode (`reason_q850_id`) —
/// we probe both and remember which one the live schema uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReasonSchema {
    /// The `cdr` column holding the FK into `cdr_reason.ID` for the
    /// Q.850 reason text — `reason_q850_text_id` or `reason_q850_id`.
    pub q850_text_id_col: Option<&'static str>,
    /// The `cdr` column holding the FK into `cdr_reason.ID` for the
    /// SIP-protocol reason text — `reason_sip_text_id` or
    /// `reason_sip_id`.
    pub sip_text_id_col: Option<&'static str>,
    /// `cdr.reason_q850_cause` exists (numeric Q.850 cause).
    pub q850_cause: bool,
    /// `cdr.reason_sip_cause` exists (numeric SIP-protocol cause).
    pub sip_cause: bool,
    /// The `cdr_reason` lookup table exists *and* has a `reason` text
    /// column. Without it we cannot resolve the FKs to text.
    pub lookup: bool,
}

impl ReasonSchema {
    /// The "no reason support at all" shape — used as the fallback
    /// when the probe fails and in unit tests that don't exercise the
    /// reason columns.
    pub const UNSUPPORTED: ReasonSchema = ReasonSchema {
        q850_text_id_col: None,
        sip_text_id_col: None,
        q850_cause: false,
        sip_cause: false,
        lookup: false,
    };

    /// True when at least one reason *text* can be resolved (the FK
    /// column exists **and** the lookup table is present).
    pub fn supports_text(&self) -> bool {
        self.lookup && (self.q850_text_id_col.is_some() || self.sip_text_id_col.is_some())
    }

    /// True when the numeric Q.850 cause can be read.
    pub fn supports_cause(&self) -> bool {
        self.q850_cause
    }

    /// True when the schema carries any reason information at all.
    pub fn supports_any(&self) -> bool {
        self.supports_text() || self.q850_cause || self.sip_cause
    }
}

/// Probe the live schema for the termination-reason columns and the
/// `cdr_reason` lookup table.
///
/// Runs once at boot; the result is cached on `AppState`. A failure
/// (DB blip, permissions, INFORMATION_SCHEMA unavailable) degrades to
/// [`ReasonSchema::UNSUPPORTED`] — the app then behaves exactly like
/// it did before the reason feature existed: the reason column shows
/// empty and the reason filter is ignored (with a warning in the log).
pub async fn detect_reason_schema(pool: &MySqlPool) -> ReasonSchema {
    let rows = sqlx::query(
        "SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS \
          WHERE TABLE_SCHEMA = DATABASE() \
            AND ( (TABLE_NAME = 'cdr' AND COLUMN_NAME IN ( \
                     'reason_q850_text_id', 'reason_q850_id', \
                     'reason_sip_text_id',  'reason_sip_id',  \
                     'reason_q850_cause',  'reason_sip_cause')) \
               OR (TABLE_NAME = 'cdr_reason' AND COLUMN_NAME = 'reason') )",
    )
    .fetch_all(pool)
    .await;

    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                error = ?e,
                "reason schema probe failed — reason column and reason filter disabled"
            );
            return ReasonSchema::UNSUPPORTED;
        }
    };

    let mut q850_text_id_col: Option<&'static str> = None;
    let mut sip_text_id_col: Option<&'static str> = None;
    let mut q850_cause = false;
    let mut sip_cause = false;
    let mut lookup = false;

    for row in &rows {
        let table: String = row.try_get("TABLE_NAME").unwrap_or_default();
        let column: String = row.try_get("COLUMN_NAME").unwrap_or_default();
        match (table.as_str(), column.as_str()) {
            ("cdr", "reason_q850_text_id") => q850_text_id_col = Some("reason_q850_text_id"),
            ("cdr", "reason_q850_id") => q850_text_id_col = Some("reason_q850_id"),
            ("cdr", "reason_sip_text_id") => sip_text_id_col = Some("reason_sip_text_id"),
            ("cdr", "reason_sip_id") => sip_text_id_col = Some("reason_sip_id"),
            ("cdr", "reason_q850_cause") => q850_cause = true,
            ("cdr", "reason_sip_cause") => sip_cause = true,
            ("cdr_reason", "reason") => lookup = true,
            _ => {}
        }
    }

    let schema = ReasonSchema {
        q850_text_id_col,
        sip_text_id_col,
        q850_cause,
        sip_cause,
        lookup,
    };
    tracing::info!(
        ?schema,
        text = schema.supports_text(),
        cause = schema.supports_cause(),
        "reason schema detected"
    );
    schema
}

#[cfg(test)]
mod reason_schema_tests {
    use super::*;

    /// The "no support at all" shape — the app behaves exactly as it
    /// did before the reason feature existed.
    #[test]
    fn unsupported_schema_reports_no_support() {
        let s = ReasonSchema::UNSUPPORTED;
        assert!(!s.supports_text());
        assert!(!s.supports_cause());
        assert!(!s.supports_any());
    }

    /// The FK columns alone are not enough — without the `cdr_reason`
    /// lookup table we can't turn them into text.
    #[test]
    fn fk_columns_without_the_lookup_table_support_nothing() {
        let s = ReasonSchema {
            q850_text_id_col: Some("reason_q850_text_id"),
            sip_text_id_col: Some("reason_sip_text_id"),
            q850_cause: false,
            sip_cause: false,
            lookup: false,
        };
        assert!(!s.supports_text());
        assert!(!s.supports_cause());
    }

    /// The lookup table without the FK columns is equally useless.
    #[test]
    fn lookup_table_without_fk_columns_supports_nothing() {
        let s = ReasonSchema {
            q850_text_id_col: None,
            sip_text_id_col: None,
            q850_cause: false,
            sip_cause: false,
            lookup: true,
        };
        assert!(!s.supports_text());
    }

    /// The fully-populated shape supports both the text and the cause.
    #[test]
    fn full_schema_supports_text_and_cause() {
        let s = ReasonSchema {
            q850_text_id_col: Some("reason_q850_text_id"),
            sip_text_id_col: Some("reason_sip_text_id"),
            q850_cause: true,
            sip_cause: true,
            lookup: true,
        };
        assert!(s.supports_text());
        assert!(s.supports_cause());
        assert!(s.supports_any());
    }

    /// A schema that only has the numeric cause (no lookup table)
    /// still supports the cause filter.
    #[test]
    fn cause_only_schema_supports_the_cause_filter() {
        let s = ReasonSchema {
            q850_text_id_col: None,
            sip_text_id_col: None,
            q850_cause: true,
            sip_cause: false,
            lookup: false,
        };
        assert!(!s.supports_text());
        assert!(s.supports_cause());
        assert!(s.supports_any());
    }
}
