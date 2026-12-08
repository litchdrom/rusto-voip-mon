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
    // `SHOW COLUMNS` asks the server for the metadata of the exact
    // table the app queries (the default schema of this connection).
    // The earlier INFORMATION_SCHEMA + DATABASE() form could disagree
    // with the table the CDR queries actually hit — a wrong schema
    // name, a `lower_case_table_names` mismatch, a proxy that
    // rewrites the default database — and then the probe silently
    // reported "legacy INT" for a VARBINARY table.
    let rows = match sqlx::query("SHOW COLUMNS FROM `cdr`").fetch_all(pool).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                error = ?e,
                "ip column shape probe failed — assuming legacy INT UNSIGNED columns"
            );
            return IpColumnShape::LegacyInt;
        }
    };

    for row in &rows {
        let field: String = row.try_get("Field").unwrap_or_default();
        if field.eq_ignore_ascii_case("sipcallerip") {
            let ty: String = row.try_get("Type").unwrap_or_default();
            // `SHOW COLUMNS` reports the full type: "varbinary(16)",
            // "int unsigned", "int(10) unsigned", …
            let shape = if ty.to_ascii_lowercase().contains("varbinary") {
                IpColumnShape::Varbinary
            } else {
                IpColumnShape::LegacyInt
            };
            tracing::info!(?shape, column_type = %ty, "ip column shape detected");
            return shape;
        }
    }
    tracing::warn!("`cdr` table has no `sipcallerip` column — assuming legacy INT UNSIGNED");
    IpColumnShape::LegacyInt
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
    // Ask the live tables for their columns. `SHOW COLUMNS` reads the
    // metadata of exactly the table the app queries — the default
    // schema of this connection — so the probe cannot disagree with
    // what the CDR queries actually hit (the old
    // INFORMATION_SCHEMA + DATABASE() form could, and did: it
    // reported "no reason columns" on installs that plainly have
    // them, which silently blanked the whole reason column).
    let cdr_cols = show_column_names(pool, "cdr").await;
    let lookup_cols = show_column_names(pool, "cdr_reason").await;

    let cdr_cols = match cdr_cols {
        Some(c) => c,
        None => {
            tracing::warn!(
                "could not read the `cdr` table metadata — reason column and reason filter disabled"
            );
            return ReasonSchema::UNSUPPORTED;
        }
    };

    let has = |cols: &[String], name: &str| cols.iter().any(|c| c.eq_ignore_ascii_case(name));

    // Classic mode names the FK columns `reason_*_text_id`; the
    // codebook mode renames them `reason_*_id`. Take whichever the
    // live table has.
    let q850_text_id_col: Option<&'static str> = if has(&cdr_cols, "reason_q850_text_id") {
        Some("reason_q850_text_id")
    } else if has(&cdr_cols, "reason_q850_id") {
        Some("reason_q850_id")
    } else {
        None
    };
    let sip_text_id_col: Option<&'static str> = if has(&cdr_cols, "reason_sip_text_id") {
        Some("reason_sip_text_id")
    } else if has(&cdr_cols, "reason_sip_id") {
        Some("reason_sip_id")
    } else {
        None
    };
    let q850_cause = has(&cdr_cols, "reason_q850_cause");
    let sip_cause = has(&cdr_cols, "reason_sip_cause");
    // The lookup table is only usable when we can actually read its
    // text column — `SHOW COLUMNS` fails when the DB user has no
    // privilege on it, which is exactly the case we want to detect.
    let lookup = lookup_cols
        .as_ref()
        .map(|c| has(c, "reason"))
        .unwrap_or(false);

    let mut schema = ReasonSchema {
        q850_text_id_col,
        sip_text_id_col,
        q850_cause,
        sip_cause,
        lookup,
    };

    // Validate the detected shape against the live table: run one row
    // through the exact SQL the CDR queries will use. An unknown
    // column or a denied SELECT on `cdr_reason` surfaces here — at
    // boot — instead of turning every CDR query into a 500 later.
    schema = validate_reason_schema(pool, schema).await;

    tracing::info!(
        ?schema,
        cdr_columns = cdr_cols.len(),
        cdr_reason_columns = lookup_cols.as_ref().map(|c| c.len()).unwrap_or(0),
        text = schema.supports_text(),
        cause = schema.supports_cause(),
        "reason schema detected"
    );
    if !schema.supports_any() {
        tracing::warn!(
            "no termination-reason columns found in the live `cdr` table — \
             the reason column stays empty and the reason filter is ignored. \
             VoIPmonitor only writes them when `cdr_reason_string_enable = yes`."
        );
    }
    schema
}

/// Which of the editable columns exist in the live `sensors` table.
///
/// The `sensors` table belongs to VoIPmonitor, and its shape depends
/// on which version created it. The GUI's *Settings → Sensors* page
/// writes a "Disabled" checkbox into a `disable` column — but an
/// install whose table was created by an older sniffer may not have
/// that column at all. A `SELECT` that names a missing column fails
/// with "Unknown column 'disable' in 'field list'" and turns the whole
/// sensor admin page into a 500.
///
/// We probe the live table once at boot and only ever name the
/// columns that are really there. A column the app cannot find is
/// simply not offered in the UI and not written — no DB surgery
/// needed.
///
/// The column *name* is kept, not just a flag: a couple of VoIPmonitor
/// builds call the flag `disabled` instead of `disable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorSchema {
    pub name_col: Option<&'static str>,
    pub host_col: Option<&'static str>,
    pub port_col: Option<&'static str>,
    pub disable_col: Option<&'static str>,
    pub local_spool_col: Option<&'static str>,
}

impl SensorSchema {
    /// Nothing but `id_sensor` — the shape of a table that carries
    /// none of the columns the app edits.
    pub const EMPTY: SensorSchema = SensorSchema {
        name_col: None,
        host_col: None,
        port_col: None,
        disable_col: None,
        local_spool_col: None,
    };

    /// The full shape — every editable column present.
    pub const FULL: SensorSchema = SensorSchema {
        name_col: Some("name"),
        host_col: Some("host"),
        port_col: Some("port"),
        disable_col: Some("disable"),
        local_spool_col: Some("local_spool"),
    };

    /// True when the "Disabled" flag exists at all.
    pub fn has_disable(&self) -> bool {
        self.disable_col.is_some()
    }
}

/// Probe the live `sensors` table for the columns the app edits.
///
/// Runs once at boot; the result is cached on `AppState`. A failure
/// (no table, no privileges) degrades to [`SensorSchema::EMPTY`] —
/// the list page then shows the sensor ids without the editable
/// columns instead of failing.
pub async fn detect_sensor_schema(pool: &MySqlPool) -> SensorSchema {
    let Some(cols) = show_column_names(pool, "sensors").await else {
        tracing::warn!(
            "could not read the `sensors` table metadata — the sensor admin page \
             will show the sensor ids only"
        );
        return SensorSchema::EMPTY;
    };

    let has = |name: &str| cols.iter().any(|c| c.eq_ignore_ascii_case(name));

    let schema = SensorSchema {
        name_col: has("name").then_some("name"),
        host_col: has("host").then_some("host"),
        port_col: has("port").then_some("port"),
        // Two spellings in the wild: the GUI's "Disabled" checkbox
        // lands in `disable`; some builds use `disabled`.
        disable_col: if has("disable") {
            Some("disable")
        } else if has("disabled") {
            Some("disabled")
        } else {
            None
        },
        local_spool_col: has("local_spool").then_some("local_spool"),
    };

    tracing::info!(
        ?schema,
        columns = cols.len(),
        "sensor schema detected"
    );
    if !schema.has_disable() {
        tracing::warn!(
            "the live `sensors` table has no `disable` column — the sensor admin \
             page will not offer the 'disabled' flag. That flag does not stop the \
             probe from capturing anyway (it only hides the sensor in the GUI)."
        );
    }
    schema
}

/// Read the column names of one table via `SHOW COLUMNS FROM`.
///
/// `None` when the table does not exist or the DB user may not see
/// it (the metadata query is refused).
async fn show_column_names(pool: &MySqlPool, table: &str) -> Option<Vec<String>> {
    // Backtick-escape the table name — it comes from our own code,
    // but the escape keeps the helper safe for any future caller.
    let sql = format!("SHOW COLUMNS FROM `{}`", table.replace('`', "``"));
    match sqlx::query(&sql).fetch_all(pool).await {
        Ok(rows) => {
            let mut names = Vec::with_capacity(rows.len());
            for row in &rows {
                if let Ok(field) = row.try_get::<String, _>("Field") {
                    names.push(field);
                }
            }
            Some(names)
        }
        Err(e) => {
            tracing::warn!(table, error = ?e, "SHOW COLUMNS failed");
            None
        }
    }
}

/// Run one row through the detected reason shape to make sure it
/// really works against the live database.
///
/// Two independent checks, because they can fail independently:
///
///   * the numeric cause column on `cdr` — "Unknown column" if the
///     probe was wrong about the table;
///   * the join against `cdr_reason` — fails when the table is
///     missing, when the DB user has no SELECT grant on it, or when
///     the FK column name is not what we think it is.
///
/// Each failure degrades only the part it affects: a broken lookup
/// join still leaves the numeric cause usable.
async fn validate_reason_schema(pool: &MySqlPool, schema: ReasonSchema) -> ReasonSchema {
    let mut schema = schema;

    if schema.q850_cause {
        let sql = "SELECT cdr.reason_q850_cause FROM cdr LIMIT 1";
        if let Err(e) = sqlx::query(sql).fetch_all(pool).await {
            tracing::warn!(
                error = ?e,
                "`cdr.reason_q850_cause` is not readable — the numeric reason cause is disabled"
            );
            schema.q850_cause = false;
        }
    }
    if schema.sip_cause {
        let sql = "SELECT cdr.reason_sip_cause FROM cdr LIMIT 1";
        if let Err(e) = sqlx::query(sql).fetch_all(pool).await {
            tracing::warn!(
                error = ?e,
                "`cdr.reason_sip_cause` is not readable — the numeric SIP cause is disabled"
            );
            schema.sip_cause = false;
        }
    }

    // The text lookup needs both the FK column and the lookup table.
    if let Some(col) = schema.q850_text_id_col {
        if schema.lookup {
            let sql = format!(
                "SELECT rq.reason FROM cdr \
                   LEFT JOIN cdr_reason rq ON rq.ID = cdr.`{col}` LIMIT 1"
            );
            if let Err(e) = sqlx::query(&sql).fetch_all(pool).await {
                tracing::warn!(
                    error = ?e,
                    "the `cdr_reason` lookup is not usable — the reason text is disabled \
                     (the numeric cause still works)"
                );
                schema.q850_text_id_col = None;
                schema.sip_text_id_col = None;
                schema.lookup = false;
            }
        } else {
            // No lookup table → no text, but the FK column is still
            // there; drop it so the SELECT doesn't reference a table
            // we can't read.
            schema.q850_text_id_col = None;
            schema.sip_text_id_col = None;
        }
    }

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
