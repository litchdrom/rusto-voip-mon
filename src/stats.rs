//! Aggregations for the dashboard.
//!
//! Every query in here reuses the CDR list's own WHERE clause
//! ([`crate::cdr::NormalizedFilters::to_where`]), so the dashboard and
//! the list can never disagree about which CDRs are in scope: a chart
//! is the same filter engine with a different SELECT list.
//!
//! That is also what the trigger rules use — a rule is a filter plus a
//! threshold, not a hand-written query.

use chrono::{Duration, NaiveDateTime};
use sqlx::MySqlPool;
use sqlx::Row;

use crate::cdr::{cdr_from_clause, FilterBind, NormalizedFilters};
use crate::db::{IpColumnShape, ReasonSchema};

/// One hour's worth of calls, for one sensor.
#[derive(Debug, Clone)]
pub struct SensorPoint {
    /// The hour, in the operator's timezone.
    pub at: NaiveDateTime,
    /// The sensor the calls came through. 0 = no sensor.
    pub id_sensor: u16,
    /// Every call in the bucket.
    pub calls: i64,
    /// The calls that ended on a SIP response of 4xx or worse.
    pub failed: i64,
}

/// One row of the top-callers / top-callees chart.
#[derive(Debug, Clone)]
pub struct Rank {
    pub label: String,
    pub calls: i64,
    pub talk_secs: i64,
}

/// One row of the SIP-response-code chart.
#[derive(Debug, Clone)]
pub struct CodeCount {
    /// `cdr.lastSIPresponseNum` is a SMALLINT UNSIGNED — it must be
    /// decoded as `u16`, not `i32` (sqlx refuses to widen the type for
    /// us).
    pub code: u16,
    pub calls: i64,
}

/// One row of the calls-per-sensor chart.
#[derive(Debug, Clone)]
pub struct SensorCount {
    /// `cdr.id_sensor` is a SMALLINT UNSIGNED on the FK side — the
    /// `sensors` table itself uses INT UNSIGNED, so the join casts
    /// through `u32`.
    pub id_sensor: u16,
    pub calls: i64,
}

/// One bucket of a quality chart.
#[derive(Debug, Clone)]
pub struct Bucket {
    pub label: String,
    pub calls: i64,
}

/// Which side of the call a ranking is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberSide {
    Caller,
    Callee,
}

impl NumberSide {
    /// The phone-number column of this side.
    pub fn column(self) -> &'static str {
        match self {
            NumberSide::Caller => "caller",
            NumberSide::Callee => "called",
        }
    }

    /// The SIP *signalling* address column of the same side.
    ///
    /// This is not the media address: in a relayed deployment the
    /// signalling goes PBX -> SBC while the audio goes phone ->
    /// phone, so the signalling address is often our own box.
    pub fn ip_column(self) -> &'static str {
        match self {
            NumberSide::Caller => "sipcallerip",
            NumberSide::Callee => "sipcalledip",
        }
    }
}

/// Append extra conditions to a WHERE clause that may be empty.
fn with_extra(where_sql: &str, extra: &str) -> String {
    if where_sql.is_empty() {
        format!("WHERE {extra}")
    } else {
        format!("{where_sql} AND {extra}")
    }
}

/// Shift a stored (database-timezone) timestamp into the operator's
/// wall clock — the same shift the CDR list applies to `calldate`.
fn to_operator_time(stored: NaiveDateTime, op_tz_secs: i32, db_tz_secs: i32) -> NaiveDateTime {
    stored + Duration::seconds((op_tz_secs - db_tz_secs) as i64)
}

/// Calls per hour, split by sensor.
///
/// One query for the whole chart: the rows are grouped by (hour,
/// sensor) and the caller decides how to stack them — one band per
/// sensor, or the failed calls against the answered ones.
///
/// The buckets are whole hours of the **stored** clock (the database
/// timezone), then re-labelled in the operator's timezone. Bucketing in
/// the database's own naive time keeps the query free of session-TZ
/// surprises — `UNIX_TIMESTAMP()` would read the DATETIME in the MySQL
/// session timezone, which is not the operator's.
pub async fn calls_over_time_by_sensor(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<Vec<SensorPoint>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let sql = format!(
        "SELECT DATE_FORMAT(cdr.calldate, '%Y-%m-%d %H:00:00') AS bucket, \
                cdr.id_sensor AS id_sensor, \
                COUNT(*) AS calls, \
                CAST(SUM(CASE WHEN cdr.lastSIPresponseNum >= 400 THEN 1 ELSE 0 END) AS SIGNED) AS failed \
         FROM {} {where_sql} GROUP BY bucket, id_sensor ORDER BY bucket, id_sensor",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let bucket: String = row.try_get("bucket")?;
        let id_sensor: Option<u16> = row.try_get("id_sensor")?;
        let calls: i64 = row.try_get("calls")?;
        let failed: i64 = row.try_get("failed")?;
        let stored = NaiveDateTime::parse_from_str(&bucket, "%Y-%m-%d %H:%M:%S")
            .unwrap_or_default();
        out.push(SensorPoint {
            at: to_operator_time(stored, op_tz_secs, db_tz_secs),
            id_sensor: id_sensor.unwrap_or(0),
            calls,
            failed,
        });
    }
    Ok(out)
}

/// The busiest numbers on one side of the call — by call count, with
/// the talk time as the note.
pub async fn top_numbers(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    side: NumberSide,
    limit: u32,
) -> Result<Vec<Rank>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let column = side.column();
    let where_sql = with_extra(
        &where_sql,
        &format!("cdr.{column} IS NOT NULL AND cdr.{column} <> ''"),
    );
    let sql = format!(
        "SELECT cdr.{column} AS number, COUNT(*) AS calls, \
                CAST(COALESCE(SUM(cdr.duration), 0) AS SIGNED) AS talk \
         FROM {} {where_sql} GROUP BY number ORDER BY calls DESC, talk DESC LIMIT ?",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds).bind(limit);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let label: String = row.try_get("number")?;
        let calls: i64 = row.try_get("calls")?;
        let talk_secs: i64 = row.try_get("talk")?;
        out.push(Rank {
            label,
            calls,
            talk_secs,
        });
    }
    Ok(out)
}

/// The distribution of the final SIP response code.
pub async fn sip_code_distribution(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    limit: u32,
) -> Result<Vec<CodeCount>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let where_sql = with_extra(&where_sql, "cdr.lastSIPresponseNum IS NOT NULL");
    let sql = format!(
        "SELECT cdr.lastSIPresponseNum AS code, COUNT(*) AS calls \
         FROM {} {where_sql} GROUP BY code ORDER BY calls DESC LIMIT ?",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds).bind(limit);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let code: u16 = row.try_get("code")?;
        let calls: i64 = row.try_get("calls")?;
        out.push(CodeCount { code, calls });
    }
    Ok(out)
}

/// The calls per sensor — the sniffing devices the calls came from.
///
/// This is the chart an operator reads when one probe (or one trunk
/// behind it) starts misbehaving: the traffic that vanished or the
/// errors that appeared are both visible here.
pub async fn calls_per_sensor(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    limit: u32,
) -> Result<Vec<SensorCount>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let where_sql = with_extra(&where_sql, "cdr.id_sensor IS NOT NULL");
    let sql = format!(
        "SELECT cdr.id_sensor AS id_sensor, COUNT(*) AS calls \
         FROM {} {where_sql} GROUP BY id_sensor ORDER BY calls DESC LIMIT ?",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds).bind(limit);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id_sensor: u16 = row.try_get("id_sensor")?;
        let calls: i64 = row.try_get("calls")?;
        out.push(SensorCount { id_sensor, calls });
    }
    Ok(out)
}

/// One cell of the codes heatmap: one sensor, one time bucket, one
/// final SIP response code.
#[derive(Debug, Clone)]
pub struct CodeCell {
    /// The start of the bucket, in the operator's timezone.
    pub at: NaiveDateTime,
    /// The sensor the calls came through. 0 = no sensor.
    pub id_sensor: u16,
    /// The final SIP response code. 0 = none recorded.
    pub code: u16,
    /// How many calls ended on that code.
    pub calls: i64,
}

/// The final SIP response code per sensor and time bucket.
///
/// The buckets are `bucket_minutes` long and aligned to the hour, so a
/// 30-minute bucket starts at :00 and :30 and a 10-minute one at :00,
/// :10, :20, :30, :40 and :50. The buckets are cut in the **stored**
/// clock and re-labelled in the operator's timezone, like the hourly
/// chart <<EM>> bucketing in the database's own naive time keeps the
/// query free of session-TZ surprises.
pub async fn codes_by_sensor(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    bucket_minutes: u32,
) -> Result<Vec<CodeCell>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let sql = format!(
        "SELECT DATE_FORMAT(DATE_SUB(cdr.calldate, INTERVAL (MINUTE(cdr.calldate) MOD {bucket_minutes}) MINUTE), '%Y-%m-%d %H:%i:00') AS bucket, \
                cdr.id_sensor AS id_sensor, \
                cdr.lastSIPresponseNum AS code, \
                COUNT(*) AS calls \
         FROM {} {where_sql} GROUP BY bucket, id_sensor, code ORDER BY bucket, id_sensor, code",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let bucket: String = row.try_get("bucket")?;
        let id_sensor: Option<u16> = row.try_get("id_sensor")?;
        let code: Option<u16> = row.try_get("code")?;
        let calls: i64 = row.try_get("calls")?;
        let stored = NaiveDateTime::parse_from_str(&bucket, "%Y-%m-%d %H:%M:00").unwrap_or_default();
        out.push(CodeCell {
            at: to_operator_time(stored, op_tz_secs, db_tz_secs),
            id_sensor: id_sensor.unwrap_or(0),
            code: code.unwrap_or(0),
            calls,
        });
    }
    Ok(out)
}

/// The MOS distribution, in fixed buckets.
///
/// The buckets come out of SQL unordered, so they are re-sorted into
/// the canonical order here — a histogram whose bars jump around
/// between reloads is unreadable.
pub async fn mos_distribution(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<Vec<Bucket>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let sql = format!(
        "SELECT CASE \
           WHEN cdr.mos_min_mult10 IS NULL THEN 'n/a' \
           WHEN cdr.mos_min_mult10 >= 45 THEN '4.5+' \
           WHEN cdr.mos_min_mult10 >= 40 THEN '4.0-4.4' \
           WHEN cdr.mos_min_mult10 >= 35 THEN '3.5-3.9' \
           WHEN cdr.mos_min_mult10 >= 30 THEN '3.0-3.4' \
           ELSE '<3.0' END AS bucket, \
         COUNT(*) AS calls \
         FROM {} {where_sql} GROUP BY bucket",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let rows = q.fetch_all(pool).await?;

    let mut counts: Vec<(i32, i64)> = Vec::new();
    for row in rows {
        let label: String = row.try_get("bucket")?;
        let calls: i64 = row.try_get("calls")?;
        let order = match label.as_str() {
            "<3.0" => 0,
            "3.0-3.4" => 1,
            "3.5-3.9" => 2,
            "4.0-4.4" => 3,
            "4.5+" => 4,
            _ => 5,
        };
        counts.push((order, calls));
    }
    counts.sort_by_key(|(o, _)| *o);
    Ok(counts
        .into_iter()
        .map(|(order, calls)| Bucket {
            label: match order {
                0 => "<3.0".to_string(),
                1 => "3.0-3.4".to_string(),
                2 => "3.5-3.9".to_string(),
                3 => "4.0-4.4".to_string(),
                4 => "4.5+".to_string(),
                _ => "n/a".to_string(),
            },
            calls,
        })
        .collect())
}

/// The packet-loss distribution — by the *worse* of the two legs.
///
/// A call is only as good as its worst direction, and the two legs
/// travel over different paths, so the chart shows the worse one.
pub async fn loss_distribution(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<Vec<Bucket>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    // The loss is stored as percent x 1000. The bucket boundaries are
    // therefore 0 / 1000 (1%) / 5000 (5%) / 20000 (20%).
    let sql = format!(
        "SELECT bucket, COUNT(*) AS calls FROM ( \
           SELECT CASE \
             WHEN GREATEST(COALESCE(cdr.a_packet_loss_perc_mult1000, 0), \
                            COALESCE(cdr.b_packet_loss_perc_mult1000, 0)) = 0 THEN '0%' \
             WHEN GREATEST(COALESCE(cdr.a_packet_loss_perc_mult1000, 0), \
                            COALESCE(cdr.b_packet_loss_perc_mult1000, 0)) < 1000 THEN '<1%' \
             WHEN GREATEST(COALESCE(cdr.a_packet_loss_perc_mult1000, 0), \
                            COALESCE(cdr.b_packet_loss_perc_mult1000, 0)) < 5000 THEN '1-5%' \
             WHEN GREATEST(COALESCE(cdr.a_packet_loss_perc_mult1000, 0), \
                            COALESCE(cdr.b_packet_loss_perc_mult1000, 0)) < 20000 THEN '5-20%' \
             ELSE '20%+' END AS bucket \
           FROM {} {where_sql} \
         ) t GROUP BY bucket",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let rows = q.fetch_all(pool).await?;

    let mut counts: Vec<(i32, i64)> = Vec::new();
    for row in rows {
        let label: String = row.try_get("bucket")?;
        let calls: i64 = row.try_get("calls")?;
        let order = match label.as_str() {
            "0%" => 0,
            "<1%" => 1,
            "1-5%" => 2,
            "5-20%" => 3,
            _ => 4,
        };
        counts.push((order, calls));
    }
    counts.sort_by_key(|(o, _)| *o);
    Ok(counts
        .into_iter()
        .map(|(order, calls)| Bucket {
            label: match order {
                0 => "0%".to_string(),
                1 => "<1%".to_string(),
                2 => "1-5%".to_string(),
                3 => "5-20%".to_string(),
                _ => "20%+".to_string(),
            },
            calls,
        })
        .collect())
}

/// Count the calls matching a filter — the trigger engine's only
/// query. It is the list's WHERE clause with `COUNT(*)` on top.
pub async fn count_matching(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
) -> Result<i64, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let sql = format!(
        "SELECT COUNT(*) FROM {} {where_sql}",
        cdr_from_clause(reason_schema)
    );
    let q = crate::bind_filters!(sqlx::query_scalar::<_, i64>(&sql), &binds);
    q.fetch_one(pool).await
}

/// Format a talk time in seconds as a compact "1h 05m" / "4m 12s".
pub fn fmt_talk(secs: i64) -> String {
    if secs <= 0 {
        return "0s".to_string();
    }
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}


/// The dimension the code composition is grouped by.
///
/// A signalling IP and a sensor answer different questions, so they are
/// separate dimensions: the address says *from where*, the probe says
/// *through what*. Phone numbers are deliberately not one of them — the
/// numbers live in the CDR list, where they can be filtered and read one
/// call at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberDimension {
    /// The SIP signalling IP on one side of the call
    /// (`cdr.sipcallerip` / `cdr.sipcalledip`).
    Ip,
    /// The sensor that sniffed the call (`cdr.id_sensor`).
    Sensor,
}

impl MemberDimension {
    /// What the dimension is called on the page.
    pub fn label(self) -> &'static str {
        match self {
            MemberDimension::Ip => "signalling IP",
            MemberDimension::Sensor => "sensor",
        }
    }

    /// The SELECT expression that renders the member as text.
    ///
    /// The IP column is stored either as an `INT UNSIGNED` or as a
    /// `VARBINARY(16)`, so the conversion back to a readable address
    /// happens in SQL — the column's own shape decides which function
    /// does it. The sensor id is cast to text, so every dimension reads
    /// back as a string.
    pub fn select_expr(self, side: NumberSide, ip_shape: IpColumnShape) -> String {
        match self {
            MemberDimension::Ip => format!(
                "{}(cdr.{})",
                ip_shape.inet_to_string_function(),
                side.ip_column()
            ),
            MemberDimension::Sensor => "COALESCE(CAST(cdr.id_sensor AS CHAR), '0')".to_string(),
        }
    }

    /// The WHERE fragment that keeps only the given members, plus the
    /// bind values.
    ///
    /// The IP variant converts the textual address back into the
    /// column's native type, so the comparison stays on the column
    /// itself and the index can still be used.
    pub fn member_filter(
        self,
        side: NumberSide,
        ip_shape: IpColumnShape,
        members: &[String],
    ) -> (String, Vec<FilterBind>) {
        if members.is_empty() {
            return (String::new(), Vec::new());
        }
        match self {
            MemberDimension::Ip => {
                let f = ip_shape.inet_function();
                let cols = members
                    .iter()
                    .map(|_| format!("{f}(?)"))
                    .collect::<Vec<_>>()
                    .join(",");
                (
                    format!("cdr.{} IN ({cols})", side.ip_column()),
                    members.iter().map(|m| FilterBind::Str(m.clone())).collect(),
                )
            }
            MemberDimension::Sensor => {
                let ids: Vec<u16> = members
                    .iter()
                    .filter_map(|m| m.parse::<u16>().ok())
                    .collect();
                if ids.is_empty() {
                    return (String::new(), Vec::new());
                }
                let cols = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
                (
                    format!("cdr.id_sensor IN ({cols})"),
                    ids.into_iter().map(FilterBind::U16).collect(),
                )
            }
        }
    }
}

/// One row of the member composition: one member, one time bucket, one
/// final SIP response code — and the reason behind it.
#[derive(Debug, Clone)]
pub struct MemberCodeCell {
    /// The start of the bucket, in the operator's timezone.
    pub at: NaiveDateTime,
    /// The member the calls belong to — a signalling IP or a sensor id.
    pub member: String,
    /// The final SIP response code. 0 = none recorded.
    pub code: u16,
    /// The termination reason behind the code.
    ///
    /// The reason travels with the code because the same code means
    /// different things with different reasons: 486 "Busy Here" is a
    /// peer that is busy, 503 "No route to destination" is a routing
    /// problem, and the codes alone would not tell them apart.
    pub reason: String,
    /// How many calls ended on that code and reason.
    pub calls: i64,
}

/// How many calls one member carried in a window.
#[derive(Debug, Clone)]
pub struct MemberTotal {
    /// The member — a signalling IP or a sensor id.
    pub member: String,
    /// The calls it carried.
    pub calls: i64,
}

/// One member, one final SIP response code, over a whole window.
#[derive(Debug, Clone)]
pub struct MemberCodeTotal {
    pub member: String,
    pub code: u16,
    pub calls: i64,
}

/// One code of one member, with the termination reason behind it.
#[derive(Debug, Clone)]
pub struct MemberCodeRow {
    /// The final SIP response code. 0 = none recorded.
    pub code: u16,
    /// The termination reason text, when the live schema has one.
    pub reason: String,
    /// How many calls ended that way.
    pub calls: i64,
}

/// The SQL expression that renders a termination reason as text.
///
/// The reason text lives in the `cdr_reason` lookup table, which only
/// exists on installs that enabled it — so the expression follows the
/// live schema, the same way the CDR list's own columns do.
pub fn reason_text_expression(schema: &ReasonSchema) -> String {
    match (schema.lookup, schema.q850_text_id_col, schema.sip_text_id_col) {
        (true, Some(_), Some(_)) => "COALESCE(rq.reason, rs.reason)".to_string(),
        (true, Some(_), None) => "rq.reason".to_string(),
        (true, None, Some(_)) => "rs.reason".to_string(),
        _ => "NULL".to_string(),
    }
}

/// The busiest members of a window.
///
/// This is the page's working set: the matrix, the table and the
/// drill-down talk about these members and no others. A window with
/// thousands of addresses on it cannot be drawn, and the members that
/// matter are the ones carrying the traffic.
pub async fn top_members(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    dim: MemberDimension,
    side: NumberSide,
    limit: u32,
) -> Result<Vec<MemberTotal>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let expr = dim.select_expr(side, ip_shape);
    // An unrecorded address is not a member — it would otherwise show
    // up as a row of its own on the page.
    let where_sql = with_extra(
        &where_sql,
        &format!("({expr}) IS NOT NULL AND ({expr}) <> '' AND ({expr}) <> '0.0.0.0'"),
    );
    let sql = format!(
        "SELECT {expr} AS member, COUNT(*) AS calls \
         FROM {from} {where_sql} GROUP BY member ORDER BY calls DESC, member LIMIT ?",
        expr = expr,
        from = cdr_from_clause(reason_schema),
        where_sql = where_sql,
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds).bind(limit);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let member: String = row.try_get("member")?;
        let calls: i64 = row.try_get("calls")?;
        out.push(MemberTotal { member, calls });
    }
    Ok(out)
}

/// The code composition of the given members, bucket by bucket.
///
/// The buckets are cut in the **stored** clock and re-labelled in the
/// operator's timezone, like the dashboard's heatmap: bucketing in the
/// database's own naive time keeps the query free of session-TZ
/// surprises.
pub async fn composition_by_member(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    dim: MemberDimension,
    side: NumberSide,
    members: &[String],
    bucket_minutes: u32,
) -> Result<Vec<MemberCodeCell>, sqlx::Error> {
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let expr = dim.select_expr(side, ip_shape);
    let (mfilter, mbinds) = dim.member_filter(side, ip_shape, members);
    let where_sql = with_extra(&where_sql, &format!("({mfilter})"));
    let reason_expr = reason_text_expression(reason_schema);
    let sql = format!(
        "SELECT DATE_FORMAT(DATE_SUB(cdr.calldate, INTERVAL (MINUTE(cdr.calldate) MOD {bucket_minutes}) MINUTE), '%Y-%m-%d %H:%i:00') AS bucket, \
                {expr} AS member, \
                cdr.lastSIPresponseNum AS code, \
                {reason_expr} AS reason, \
                COUNT(*) AS calls \
         FROM {from} {where_sql} GROUP BY bucket, member, code, reason ORDER BY member, bucket, code, reason",
        bucket_minutes = bucket_minutes,
        expr = expr,
        reason_expr = reason_expr,
        from = cdr_from_clause(reason_schema),
        where_sql = where_sql,
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let q = crate::bind_filters!(q, &mbinds);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let bucket: String = row.try_get("bucket")?;
        let member: String = row.try_get("member")?;
        let code: Option<u16> = row.try_get("code")?;
        let reason: Option<String> = row.try_get("reason")?;
        let calls: i64 = row.try_get("calls")?;
        let stored = NaiveDateTime::parse_from_str(&bucket, "%Y-%m-%d %H:%M:00").unwrap_or_default();
        out.push(MemberCodeCell {
            at: to_operator_time(stored, op_tz_secs, db_tz_secs),
            member,
            code: code.unwrap_or(0),
            reason: reason.unwrap_or_default(),
            calls,
        });
    }
    Ok(out)
}

/// The code composition of the given members over a whole window.
///
/// This is the baseline's shape — the same numbers the current
/// window's cells add up to, but without the per-bucket split.
pub async fn member_code_totals(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    dim: MemberDimension,
    side: NumberSide,
    members: &[String],
) -> Result<Vec<MemberCodeTotal>, sqlx::Error> {
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let expr = dim.select_expr(side, ip_shape);
    let (mfilter, mbinds) = dim.member_filter(side, ip_shape, members);
    let where_sql = with_extra(&where_sql, &format!("({mfilter})"));
    let sql = format!(
        "SELECT {expr} AS member, cdr.lastSIPresponseNum AS code, COUNT(*) AS calls \
         FROM {from} {where_sql} GROUP BY member, code ORDER BY member, code",
        expr = expr,
        from = cdr_from_clause(reason_schema),
        where_sql = where_sql,
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let q = crate::bind_filters!(q, &mbinds);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let member: String = row.try_get("member")?;
        let code: Option<u16> = row.try_get("code")?;
        let calls: i64 = row.try_get("calls")?;
        out.push(MemberCodeTotal {
            member,
            code: code.unwrap_or(0),
            calls,
        });
    }
    Ok(out)
}

/// The codes and termination reasons of one member.
///
/// This is the drill-down: the composition says *that* a member is
/// failing, this says *why* — which code, and what the other end said
/// when it hung up.
pub async fn member_code_breakdown(
    pool: &MySqlPool,
    f: &NormalizedFilters,
    ip_shape: IpColumnShape,
    op_tz_secs: i32,
    db_tz_secs: i32,
    reason_schema: &ReasonSchema,
    dim: MemberDimension,
    side: NumberSide,
    member: &str,
    limit: u32,
) -> Result<Vec<MemberCodeRow>, sqlx::Error> {
    let (where_sql, binds) = f.to_where(ip_shape, op_tz_secs, db_tz_secs, reason_schema);
    let (mfilter, mbinds) = dim.member_filter(side, ip_shape, &[member.to_string()]);
    let where_sql = with_extra(&where_sql, &format!("({mfilter})"));
    let reason_expr = reason_text_expression(reason_schema);
    let sql = format!(
        "SELECT cdr.lastSIPresponseNum AS code, {reason_expr} AS reason, COUNT(*) AS calls \
         FROM {from} {where_sql} GROUP BY code, reason ORDER BY calls DESC LIMIT ?",
        reason_expr = reason_expr,
        from = cdr_from_clause(reason_schema),
        where_sql = where_sql,
    );
    let q = crate::bind_filters!(sqlx::query(&sql), &binds);
    let q = crate::bind_filters!(q, &mbinds);
    let q = q.bind(limit);
    let rows = q.fetch_all(pool).await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let code: Option<u16> = row.try_get("code")?;
        let reason: Option<String> = row.try_get("reason")?;
        let calls: i64 = row.try_get("calls")?;
        out.push(MemberCodeRow {
            code: code.unwrap_or(0),
            reason: reason.unwrap_or_default(),
            calls,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_where_clause_gains_a_where() {
        assert_eq!(with_extra("", "a = 1"), "WHERE a = 1");
    }

    #[test]
    fn an_existing_where_clause_gains_an_and() {
        assert_eq!(with_extra("WHERE x = 2", "a = 1"), "WHERE x = 2 AND a = 1");
    }

    #[test]
    fn the_operator_timezone_shift_moves_the_bucket() {
        let stored = NaiveDateTime::parse_from_str("2026-09-25 14:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        // UTC operator, UTC storage — unchanged.
        assert_eq!(
            to_operator_time(stored, 0, 0),
            NaiveDateTime::parse_from_str("2026-09-25 14:00:00", "%Y-%m-%d %H:%M:%S").unwrap()
        );
        // +3 operator, UTC storage — three hours later.
        assert_eq!(
            to_operator_time(stored, 3 * 3600, 0),
            NaiveDateTime::parse_from_str("2026-09-25 17:00:00", "%Y-%m-%d %H:%M:%S").unwrap()
        );
        // +3 operator, +3 storage (local-time install) — unchanged.
        assert_eq!(
            to_operator_time(stored, 3 * 3600, 3 * 3600),
            NaiveDateTime::parse_from_str("2026-09-25 14:00:00", "%Y-%m-%d %H:%M:%S").unwrap()
        );
    }

    #[test]
    fn talk_time_is_formatted_compactly() {
        assert_eq!(fmt_talk(0), "0s");
        assert_eq!(fmt_talk(45), "45s");
        assert_eq!(fmt_talk(252), "4m 12s");
        assert_eq!(fmt_talk(3900), "1h 05m");
    }

    #[test]
    fn the_number_side_maps_to_a_column() {
        assert_eq!(NumberSide::Caller.column(), "caller");
        assert_eq!(NumberSide::Callee.column(), "called");
        assert_eq!(NumberSide::Caller.ip_column(), "sipcallerip");
        assert_eq!(NumberSide::Callee.ip_column(), "sipcalledip");
    }

    /// The two dimensions read different columns — an address is not
    /// a sensor, and the page must never pretend otherwise.
    #[test]
    fn the_dimension_reads_its_own_column() {
        // The IP dimension renders the address as text — with the
        // function the live column shape needs.
        assert_eq!(
            MemberDimension::Ip.select_expr(NumberSide::Caller, IpColumnShape::LegacyInt),
            "INET_NTOA(cdr.sipcallerip)"
        );
        assert_eq!(
            MemberDimension::Ip.select_expr(NumberSide::Callee, IpColumnShape::Varbinary),
            "INET6_NTOA(cdr.sipcalledip)"
        );
        // The sensor dimension reads the probe the call was sniffed by.
        assert_eq!(
            MemberDimension::Sensor.select_expr(NumberSide::Caller, IpColumnShape::LegacyInt),
            "COALESCE(CAST(cdr.id_sensor AS CHAR), '0')"
        );
    }

    /// The member filter binds the members as plain values — the IP
    /// variant converts them back into the column's own type, so the
    /// comparison still uses the index.
    #[test]
    fn the_member_filter_binds_the_members() {
        let members = vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()];
        let (sql, binds) =
            MemberDimension::Ip.member_filter(NumberSide::Callee, IpColumnShape::Varbinary, &members);
        assert_eq!(sql, "cdr.sipcalledip IN (INET6_ATON(?),INET6_ATON(?))");
        assert_eq!(binds.len(), 2);
        assert!(matches!(binds[0], FilterBind::Str(_)));

        // The sensor dimension binds the ids as numbers.
        let sensors = vec!["3".to_string(), "7".to_string()];
        let (sql, binds) =
            MemberDimension::Sensor.member_filter(NumberSide::Caller, IpColumnShape::LegacyInt, &sensors);
        assert_eq!(sql, "cdr.id_sensor IN (?,?)");
        assert_eq!(binds.len(), 2);
        assert!(matches!(binds[0], FilterBind::U16(3)));

        // No members, no clause — an empty IN () is a SQL error.
        let (sql, binds) =
            MemberDimension::Ip.member_filter(NumberSide::Caller, IpColumnShape::LegacyInt, &[]);
        assert!(sql.is_empty());
        assert!(binds.is_empty());
    }

    /// The reason text follows the live schema: an install without
    /// the `cdr_reason` lookup table must not name a column that is
    /// not there.
    #[test]
    fn the_reason_expression_follows_the_schema() {
        assert_eq!(reason_text_expression(&ReasonSchema::UNSUPPORTED), "NULL");
        let both = ReasonSchema {
            q850_text_id_col: Some("reason_q850_text_id"),
            sip_text_id_col: Some("reason_sip_text_id"),
            q850_cause: true,
            sip_cause: true,
            lookup: true,
        };
        assert_eq!(
            reason_text_expression(&both),
            "COALESCE(rq.reason, rs.reason)"
        );
    }
}
