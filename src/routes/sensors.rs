//! `/admin/sensors` — admin-only CRUD over the VoIPmonitor `sensors`
//! table.
//!
//! Routes:
//!   GET    /admin/sensors                    — list view
//!   GET    /admin/sensors/new                — empty create form
//!   POST   /admin/sensors/new                — submit create
//!   GET    /admin/sensors/:id_sensor/edit    — edit form (full row)
//!   POST   /admin/sensors/:id_sensor/edit    — submit edit
//!   POST   /admin/sensors/:id_sensor/delete  — delete (with confirm)
//!
//! All routes require `is_admin = true` — non-admins get a 403 from
//! [`require_admin`]. The login form's "is_admin" bit is the only
//! admin gate in this app: we don't currently expose granular
//! "manage_sensors" / "manage_users" permissions, so the global
//! admin flag is the right level.

use askama::Template;
use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use serde::Deserialize;
use sqlx::Row;

use crate::{
    auth::session::SessionUser,
    error::{AppError, AppResult},
    sensors::{self, Sensor, SensorBaseline, SensorEdit},
    state::AppState,
};

/// Which of the editable columns the live `sensors` table has.
///
/// The form template uses this to mark a field read-only when the
/// column does not exist in this install — a field the operator can
/// type into but the app cannot save is worse than a disabled one.
#[derive(Debug, Clone, Copy, Default)]
pub struct SensorColumns {
    pub name: bool,
    pub host: bool,
    pub port: bool,
    pub disable: bool,
    pub local_spool: bool,
}

impl SensorColumns {
    /// Every editable column present.
    pub const FULL: SensorColumns = SensorColumns {
        name: true,
        host: true,
        port: true,
        disable: true,
        local_spool: true,
    };

    pub fn from_schema(schema: &crate::db::SensorSchema) -> Self {
        SensorColumns {
            name: schema.name_col.is_some(),
            host: schema.host_col.is_some(),
            port: schema.port_col.is_some(),
            disable: schema.has_disable(),
            local_spool: schema.local_spool_col.is_some(),
        }
    }

    /// The columns the live table does not have, by name — shown in
    /// the form so the operator knows why a field is read-only.
    pub fn missing(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.name {
            out.push("name");
        }
        if !self.host {
            out.push("host");
        }
        if !self.port {
            out.push("port");
        }
        if !self.disable {
            out.push("disable");
        }
        if !self.local_spool {
            out.push("local_spool");
        }
        out
    }
}

// --- Templates ---------------------------------------------------------------

/// List view: every sensor, ordered by id_sensor, with a count of
/// how many CDR rows each sensor has produced (so the operator can
/// see at a glance which sensors are actually live).
#[derive(Template)]
#[template(path = "sensors_list.html")]
pub struct SensorsListTemplate {
    /// URL path prefix the app is served under ("" at the root,
    /// "/app" behind a path-prefixed reverse proxy). Every URL the
    /// template emits is prefixed with it.
    pub base_path: String,
    pub user: Option<SessionUser>,
    pub sensors: Vec<SensorListRow>,
    pub error: Option<String>,
    pub info: Option<String>,
}

/// One row in the list view — `Sensor` plus a per-sensor CDR count
/// from a sidecar query. Keeping the count off the `Sensor` struct
/// means the model layer doesn't need to know about the CDR table.
#[derive(Debug, Clone)]
pub struct SensorListRow {
    pub sensor: Sensor,
    pub cdr_count: i64,
}

/// Edit form: full sensor row (with extras for the "advanced"
/// section) + a list of distinct `id_sensor` integers seen in
/// recent CDRs but missing from the sensors table. The latter is
/// shown as a hint to make the "new" form less typing.
#[derive(Template)]
#[template(path = "sensors_form.html")]
pub struct SensorFormTemplate {
    /// URL path prefix the app is served under ("" at the root,
    /// "/app" behind a path-prefixed reverse proxy). Every URL the
    /// template emits is prefixed with it.
    pub base_path: String,
    pub user: Option<SessionUser>,
    pub mode: FormMode,
    pub id_sensor: u32,
    pub name: String,
    pub host: String,
    pub port: String,
    pub disable: bool,
    /// Which of the editable columns the live `sensors` table has.
    /// A field whose column is missing is rendered read-only.
    pub cols: SensorColumns,
    /// The names of the columns the live table does not have.
    pub missing_columns: Vec<&'static str>,
    pub local_spool: String,
    /// Full row's `extras` map — only populated on edit, empty on
    /// new. Rendered as the "Advanced" key/value table.
    pub extras: Vec<(String, String)>,
    /// The values the form was rendered with. Sent back as hidden
    /// fields so a save can tell which fields the operator actually
    /// changed and leave the rest alone.
    pub baseline: SensorBaseline,
    pub error: Option<String>,
    /// id_sensor values seen in cdr but missing from sensors. Sourced
    /// from a sidecar query at render time.
    pub missing_id_sensors: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormMode {
    New,
    Edit,
}

impl FormMode {
    fn action_path(&self, id_sensor: &u32) -> String {
        match self {
            FormMode::New => "/admin/sensors/new".into(),
            FormMode::Edit => format!("/admin/sensors/{id_sensor}/edit"),
        }
    }
    fn title(&self) -> &'static str {
        match self {
            FormMode::New => "New sensor",
            FormMode::Edit => "Edit sensor",
        }
    }
    fn submit_label(&self) -> &'static str {
        match self {
            FormMode::New => "Create",
            FormMode::Edit => "Save",
        }
    }
}

// --- Form payload ------------------------------------------------------------

/// Body of the new/edit POST. `id_sensor` is only meaningful on
/// `new` — on edit it's read from the URL path. We keep it in the
/// form too because the new form renders it next to the input, and
/// reposts it back to the same handler for a one-shot echo.
#[derive(Debug, Deserialize)]
pub struct SensorFormBody {
    #[serde(default)]
    pub id_sensor: Option<String>,
    // Every field is optional: a column the live table does not have
    // is rendered read-only, and a read-only input is not submitted at
    // all — the form must still parse.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub disable: Option<String>,
    #[serde(default)]
    pub local_spool: String,
    /// Baseline values — the state the form was rendered with. The
    /// edit form sends them back as hidden fields so a save only
    /// writes the columns the operator actually changed. Absent on the
    /// create form (there is nothing to clobber there).
    #[serde(default)]
    pub orig_name: Option<String>,
    #[serde(default)]
    pub orig_host: Option<String>,
    #[serde(default)]
    pub orig_port: Option<String>,
    #[serde(default)]
    pub orig_disable: Option<String>,
    #[serde(default)]
    pub orig_local_spool: Option<String>,
}

impl SensorFormBody {
    fn to_edit(&self) -> SensorEdit {
        SensorEdit {
            name: Some(self.name.clone()),
            host: Some(self.host.clone()),
            port_text: Some(self.port.clone()),
            disable: self.disable.is_some(),
            local_spool: Some(self.local_spool.clone()),
        }
    }

    /// The baseline the form was rendered with, if the request carried
    /// one. `None` means it didn't (a crafted POST, or a form page
    /// cached from before this feature existed) — the caller then
    /// falls back to the row as it is in the DB right now.
    fn baseline(&self) -> Option<SensorBaseline> {
        Some(SensorBaseline {
            name: self.orig_name.clone()?,
            host: self.orig_host.clone()?,
            port: self.orig_port.clone()?,
            // The checkbox only posts when it is ticked, so an absent
            // field means "was not ticked" — same as the editable
            // field itself.
            disable: self.orig_disable.is_some(),
            local_spool: self.orig_local_spool.clone()?,
        })
    }
}

// --- Routes ------------------------------------------------------------------

/// `GET /admin/sensors` — list view. Backfills missing sensors from
/// the CDR table before rendering so the operator sees every
/// `id_sensor` that's actually producing traffic, even if no row was
/// ever created for it. Backfill is idempotent and fast (one INSERT
/// IGNORE), so doing it on every render is fine.
pub async fn list(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Response> {
    require_admin(&user)?;
    let backfilled = sensors::backfill_from_cdr(&state.pool, &state.sensor_schema).await?;
    if backfilled > 0 {
        tracing::info!(count = backfilled, "backfilled missing sensors from cdr");
    }
    let sensors = sensors::list_all(&state.pool, &state.sensor_schema).await?;
    let cdr_counts = count_cdrs_by_sensor(&state.pool).await?;
    let rows: Vec<SensorListRow> = sensors
        .into_iter()
        .map(|s| {
            let cdr_count = *cdr_counts.get(&s.id_sensor).unwrap_or(&0);
            SensorListRow { sensor: s, cdr_count }
        })
        .collect();
    let tmpl = SensorsListTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        sensors: rows,
        error: None,
        info: None,
    };
    render(tmpl)
}

/// `GET /admin/sensors/new` — render an empty form.
pub async fn new_form(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Response> {
    require_admin(&user)?;
    let missing = missing_id_sensors(&state.pool).await?;
    let tmpl = SensorFormTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        mode: FormMode::New,
        id_sensor: 0,
        name: String::new(),
        host: String::new(),
        port: String::new(),
        disable: false,
        cols: SensorColumns::from_schema(&state.sensor_schema),
        missing_columns: SensorColumns::from_schema(&state.sensor_schema).missing(),
        local_spool: String::new(),
        extras: Vec::new(),
        baseline: SensorBaseline::default(),
        error: None,
        missing_id_sensors: missing,
    };
    render(tmpl)
}

/// `POST /admin/sensors/new` — create. Re-renders the form on
/// validation failure so the operator can correct in place.
pub async fn create(
    State(state): State<AppState>,
    user: SessionUser,
    Form(body): Form<SensorFormBody>,
) -> AppResult<Response> {
    require_admin(&user)?;
    let id_sensor = match parse_id_sensor(body.id_sensor.as_deref()) {
        Ok(n) => n,
        Err(msg) => {
            return Ok(render_form_with_error(
                &state,
                user,
                FormMode::New,
                0,
                &body,
                msg,
            )
            .await?);
        }
    };
    let edit = body.to_edit();
    let parsed = match sensors::parse_edit_form(&edit) {
        Ok(p) => p,
        Err(e) => {
            return Ok(render_form_with_error(
                &state,
                user,
                FormMode::New,
                id_sensor,
                &body,
                e.message(),
            )
            .await?);
        }
    };
    if let Err(e) = sensors::create(&state.pool, &state.sensor_schema, id_sensor, &parsed).await {
        let msg = match &e {
            AppError::Sqlx(sqlx::Error::Database(db)) if db.code().as_deref() == Some("23000") => {
                format!("id_sensor {id_sensor} already exists")
            }
            other => format!("database error: {other}"),
        };
        return Ok(render_form_with_error(&state, user, FormMode::New, id_sensor, &body, msg).await?);
    }
    tracing::info!(
        actor = %user.username,
        id_sensor,
        "created sensor"
    );
    Ok(Redirect::to(&state.config.base_path.join("/admin/sensors")).into_response())
}

/// `GET /admin/sensors/:id_sensor/edit` — render the edit form with
/// every column pre-filled. Returns 404 if the sensor doesn't exist.
pub async fn edit_form(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id_sensor): Path<u32>,
) -> AppResult<Response> {
    require_admin(&user)?;
    let sensor = sensors::get_by_id_sensor(&state.pool, &state.sensor_schema, id_sensor)
        .await?
        .ok_or(AppError::NotFound)?;
    let missing = missing_id_sensors(&state.pool).await?;
    let tmpl = SensorFormTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        mode: FormMode::Edit,
        id_sensor: sensor.id_sensor,
        name: sensor.name.clone().unwrap_or_default(),
        host: sensor.host.clone().unwrap_or_default(),
        port: sensor.port.map(|p| p.to_string()).unwrap_or_default(),
        disable: sensor.disable,
        cols: SensorColumns::from_schema(&state.sensor_schema),
        missing_columns: SensorColumns::from_schema(&state.sensor_schema).missing(),
        local_spool: sensor.local_spool.clone().unwrap_or_default(),
        // The values the form is rendered with. They travel back as
        // hidden fields so a save can tell what actually changed.
        baseline: SensorBaseline::from_sensor(&sensor),
        extras: sensor.extras.into_iter().collect(),
        error: None,
        missing_id_sensors: missing,
    };
    render(tmpl)
}

/// `POST /admin/sensors/:id_sensor/edit` — apply changes.
pub async fn update(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id_sensor): Path<u32>,
    Form(body): Form<SensorFormBody>,
) -> AppResult<Response> {
    require_admin(&user)?;
    let edit = body.to_edit();
    let parsed = match sensors::parse_edit_form(&edit) {
        Ok(p) => p,
        Err(e) => {
            return Ok(render_form_with_error(
                &state,
                user,
                FormMode::Edit,
                id_sensor,
                &body,
                e.message(),
            )
            .await?);
        }
    };

    // Work out which fields the operator actually changed, so a save
    // cannot overwrite a change made in VoIPmonitor's GUI after the
    // form was loaded.
    let baseline = match body.baseline() {
        Some(b) => b,
        None => {
            // No baseline in the request — fall back to the row as it
            // is right now.
            tracing::warn!(
                id_sensor,
                "sensor edit submitted without a baseline; diffing against the current row"
            );
            let current = sensors::get_by_id_sensor(&state.pool, &state.sensor_schema, id_sensor)
                .await?
                .ok_or(AppError::NotFound)?;
            SensorBaseline::from_sensor(&current)
        }
    };
    let changed = sensors::changed_fields(&parsed, &baseline);
    if changed.is_empty() {
        tracing::info!(actor = %user.username, id_sensor, "sensor save had no changes");
        return Ok(Redirect::to(&state.config.base_path.join("/admin/sensors")).into_response());
    }

    let affected = sensors::update(&state.pool, &state.sensor_schema, id_sensor, &parsed, &changed).await?;
    if affected == 0 {
        return Err(AppError::NotFound);
    }
    tracing::info!(
        actor = %user.username,
        id_sensor,
        changed = ?changed,
        "updated sensor"
    );
    Ok(Redirect::to(&state.config.base_path.join("/admin/sensors")).into_response())
}

/// `POST /admin/sensors/:id_sensor/delete` — hard delete. Returns
/// 404 if no row matched (e.g. someone deleted it in another tab).
pub async fn delete(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id_sensor): Path<u32>,
) -> AppResult<Response> {
    require_admin(&user)?;
    let affected = sensors::delete(&state.pool, id_sensor).await?;
    if affected == 0 {
        return Err(AppError::NotFound);
    }
    tracing::warn!(
        actor = %user.username,
        id_sensor,
        "deleted sensor"
    );
    Ok(Redirect::to(&state.config.base_path.join("/admin/sensors")).into_response())
}

// --- Helpers -----------------------------------------------------------------

/// Return `AppError::Forbidden` unless the caller is an admin. Cheap
/// — we don't do a DB lookup here because the session cookie already
/// carries the `is_admin` bit, set on login.
fn require_admin(user: &SessionUser) -> AppResult<()> {
    if user.is_admin {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Render an askama template with the standard content-type header.
/// Surfaces render errors as a 500 with a log line so a malformed
/// template doesn't silently 200 with empty body.
fn render<T: Template>(tmpl: T) -> AppResult<Response> {
    let body = tmpl.render().map_err(|e| {
        tracing::error!(error = ?e, "askama render failed");
        AppError::Internal(format!("template render: {e}"))
    })?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
        body,
    )
        .into_response())
}

/// Sidecar query: how many CDR rows has each sensor produced?
/// Returned as `id_sensor → count` so the list view can do an
/// in-memory lookup per row. Limited to the last 7 days of traffic
/// so a sensor that's been silent for a month doesn't dominate.
///
/// ## Why the cast from u16 → u32 here
///
/// `cdr.id_sensor` is `SMALLINT UNSIGNED` (VoIPmonitor assigns probe
/// IDs from a tight range), but `sensors.id_sensor` is `INT UNSIGNED`
/// (the parent table reserves a wider type for future-proofing). We
/// join the two on `id_sensor` so the in-memory map needs the wider
/// type to match `Sensor.id_sensor`. A u16 value > u16::MAX from the
/// cdr column can't happen in practice — VoIPmonitor caps at 65535
/// — but the `unwrap_or` keeps the join defensive anyway.
async fn count_cdrs_by_sensor(pool: &sqlx::MySqlPool) -> AppResult<std::collections::HashMap<u32, i64>> {
    let rows = sqlx::query(
        "SELECT id_sensor, COUNT(*) AS n FROM cdr \
          WHERE calldate >= (NOW() - INTERVAL 7 DAY) \
            AND id_sensor IS NOT NULL \
          GROUP BY id_sensor",
    )
    .fetch_all(pool)
    .await?;
    let mut out = std::collections::HashMap::with_capacity(rows.len());
    for r in rows {
        let id_small: u16 = r.try_get("id_sensor")?;
        let n: i64 = r.try_get("n")?;
        out.insert(u32::from(id_small), n);
    }
    Ok(out)
}

/// Distinct `id_sensor` values seen in the CDR table over the last
/// 7 days that aren't yet in the `sensors` table. Surfaced on the
/// new-sensor form as clickable hints.
async fn missing_id_sensors(pool: &sqlx::MySqlPool) -> AppResult<Vec<u16>> {
    let rows = sqlx::query(
        "SELECT DISTINCT cdr.id_sensor FROM cdr \
            LEFT JOIN sensors ON sensors.id_sensor = cdr.id_sensor \
          WHERE cdr.calldate >= (NOW() - INTERVAL 7 DAY) \
            AND cdr.id_sensor IS NOT NULL \
            AND sensors.id_sensor IS NULL \
          ORDER BY cdr.id_sensor ASC LIMIT 50",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: u16 = r.try_get("id_sensor")?;
        out.push(id);
    }
    Ok(out)
}

/// Parse the `id_sensor` field from the new-sensor form. Accepts a
/// leading/trailing whitespace tolerance for hand-typed inputs.
fn parse_id_sensor(raw: Option<&str>) -> Result<u32, String> {
    let s = raw.unwrap_or("").trim();
    if s.is_empty() {
        return Err("id_sensor is required".into());
    }
    s.parse::<u32>()
        .map_err(|e| format!("id_sensor: {e}"))
}

/// Re-render the form (new or edit) with the operator's input echoed
/// back plus an inline error. Same template as the GET forms, so the
/// submit button + advanced section + missing-sensor hints all stay
/// in sync.
async fn render_form_with_error(
    state: &AppState,
    user: SessionUser,
    mode: FormMode,
    id_sensor: u32,
    body: &SensorFormBody,
    error: String,
) -> AppResult<Response> {
    let missing = missing_id_sensors(&state.pool).await?;
    let (extras, db_baseline) = if mode == FormMode::Edit {
        let row = sensors::get_by_id_sensor(&state.pool, &state.sensor_schema, id_sensor).await?;
        (
            row.as_ref()
                .map(|s| s.extras.clone().into_iter().collect())
                .unwrap_or_default(),
            row.as_ref().map(SensorBaseline::from_sensor),
        )
    } else {
        (Vec::new(), None)
    };
    // Keep the baseline the operator's form was rendered with, so the
    // next submit still diffs against the right thing. If the request
    // didn't carry one, fall back to the row in the DB.
    let baseline = body.baseline().or(db_baseline).unwrap_or_default();
    let tmpl = SensorFormTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        user: Some(user),
        mode,
        id_sensor,
        name: body.name.clone(),
        host: body.host.clone(),
        port: body.port.clone(),
        disable: body.disable.is_some(),
        cols: SensorColumns::from_schema(&state.sensor_schema),
        missing_columns: SensorColumns::from_schema(&state.sensor_schema).missing(),
        local_spool: body.local_spool.clone(),
        extras,
        baseline,
        error: Some(error),
        missing_id_sensors: missing,
    };
    render(tmpl)
}

// Compile-time guards: keep the form-path URL builder + the askama
// derive honest. If `action_path` or `FormMode` ever drops a case
// the title() chain becomes exhaustive-aware at the call site.
#[allow(dead_code)]
fn _assert_form_mode_paths_compile() {
    let _ = FormMode::New.action_path(&0);
    let _ = FormMode::Edit.action_path(&7);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn baseline() -> SensorBaseline {
        SensorBaseline {
            name: "Webitel-PROD".into(),
            host: "10.0.0.1".into(),
            port: "5029".into(),
            disable: false,
            local_spool: "/var/spool".into(),
        }
    }

    fn form(mode: FormMode, baseline: SensorBaseline) -> SensorFormTemplate {
        form_with_cols(mode, baseline, SensorColumns::FULL)
    }

    fn form_with_cols(
        mode: FormMode,
        baseline: SensorBaseline,
        cols: SensorColumns,
    ) -> SensorFormTemplate {
        form_at(mode, baseline, cols, "")
    }

    /// The same form, but rendered as if the app were mounted under a
    /// path prefix.
    fn form_at(
        mode: FormMode,
        baseline: SensorBaseline,
        cols: SensorColumns,
        base_path: &str,
    ) -> SensorFormTemplate {
        SensorFormTemplate {
            base_path: base_path.to_string(),
            user: None,
            mode,
            id_sensor: 7,
            name: "Webitel-PROD".into(),
            host: "10.0.0.1".into(),
            port: "5029".into(),
            disable: false,
            missing_columns: cols.missing(),
            cols,
            local_spool: "/var/spool".into(),
            extras: Vec::new(),
            baseline,
            error: None,
            missing_id_sensors: Vec::new(),
        }
    }

    /// The `<input …>` tag for one named field.
    fn input_tag(html: &str, name: &str) -> String {
        let needle = format!("name=\"{name}\"");
        let start = html.find(&needle).unwrap_or_else(|| panic!("no {name} input"));
        let end = html[start..].find('>').map(|i| start + i).unwrap_or(html.len());
        html[start..end].to_string()
    }

    #[test]
    fn edit_form_carries_the_baseline_as_hidden_fields() {
        let html = form(FormMode::Edit, baseline())
            .render()
            .expect("template renders");
        assert!(html.contains(r#"name="orig_name" value="Webitel-PROD""#));
        assert!(html.contains(r#"name="orig_host" value="10.0.0.1""#));
        assert!(html.contains(r#"name="orig_port" value="5029""#));
        assert!(html.contains(r#"name="orig_local_spool" value="/var/spool""#));
        // The checkbox only posts when it is ticked, so an unticked
        // baseline has no hidden field to carry.
        assert!(!html.contains("orig_disable"));
    }

    #[test]
    fn a_ticked_baseline_carries_the_disable_flag() {
        let mut b = baseline();
        b.disable = true;
        let html = form(FormMode::Edit, b).render().expect("template renders");
        assert!(html.contains(r#"name="orig_disable" value="1""#));
    }

    #[test]
    fn the_new_form_carries_no_baseline() {
        let html = form(FormMode::New, SensorBaseline::default())
            .render()
            .expect("template renders");
        assert!(!html.contains("orig_name"));
        assert!(!html.contains("orig_host"));
    }

    #[test]
    fn the_disabled_flag_says_it_does_not_stop_capture() {
        let html = form(FormMode::Edit, baseline())
            .render()
            .expect("template renders");
        assert!(html.contains("does NOT stop the probe from capturing"));
    }

    #[test]
    fn a_column_the_table_lacks_is_rendered_read_only() {
        // An install whose `sensors` table has no `disable` and no
        // `local_spool` column.
        let cols = SensorColumns {
            name: true,
            host: true,
            port: true,
            disable: false,
            local_spool: false,
        };
        let html = form_with_cols(FormMode::Edit, baseline(), cols)
            .render()
            .expect("template renders");

        // The field is there, but not editable — a read-only input is
        // not submitted, so the app never tries to write a column that
        // does not exist.
        assert!(input_tag(&html, "local_spool").contains("disabled"));
        // The columns that do exist stay editable.
        assert!(!input_tag(&html, "name").contains("disabled"));
        assert!(!input_tag(&html, "host").contains("disabled"));
        assert!(!input_tag(&html, "port").contains("disabled"));
        // The flag has no column at all → no checkbox, and the form
        // says which columns are missing.
        assert!(!html.contains(r#"name="disable""#));
        assert!(html.contains("read-only here"));
        assert!(html.contains("local_spool"));
    }

    #[test]
    fn a_complete_schema_needs_no_note() {
        let html = form(FormMode::Edit, baseline())
            .render()
            .expect("template renders");
        assert!(!html.contains("read-only here"));
        assert!(html.contains(r#"name="disable""#));
    }

    #[test]
    fn the_missing_column_list_is_derived_from_the_schema() {
        let cols = SensorColumns {
            name: true,
            host: true,
            port: true,
            disable: false,
            local_spool: false,
        };
        assert_eq!(cols.missing(), vec!["disable", "local_spool"]);
        assert!(SensorColumns::FULL.missing().is_empty());
    }

    /// The form must post back to the prefixed URL. On the operator's
    /// proxy the app lives under a path prefix, and a bare
    /// `/admin/sensors/7/edit` 404s there.
    #[test]
    fn the_edit_form_posts_to_the_prefixed_url() {
        let html = form_at(FormMode::Edit, baseline(), SensorColumns::FULL, "/app")
            .render()
            .expect("template renders");
        assert!(
            html.contains(r#"action="/app/admin/sensors/7/edit""#),
            "the edit form lost its base path:\n{html}"
        );
    }

    #[test]
    fn the_new_form_posts_to_the_prefixed_url() {
        let html = form_at(
            FormMode::New,
            SensorBaseline::default(),
            SensorColumns::FULL,
            "/app",
        )
        .render()
        .expect("template renders");
        assert!(
            html.contains(r#"action="/app/admin/sensors/new""#),
            "the new form lost its base path:\n{html}"
        );
    }
}
