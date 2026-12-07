use askama::Template;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use axum::Form;
use serde::Deserialize;

use crate::{
    auth::session::{encode_cookie, SessionUser, COOKIE_NAME, TTL_SECS},
    error::AppResult,
    state::AppState,
};

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    /// URL path prefix the app is served under ("" at the root,
    /// "/app" behind a path-prefixed reverse proxy). Every URL the
    /// template emits is prefixed with it.
    pub base_path: String,
    pub error: Option<String>,
    pub next: Option<String>,
    pub user: Option<SessionUser>,
    /// True when a directory (Active Directory / LDAP) is configured.
    /// The page then says so, instead of pointing at the VoIPmonitor
    /// password only.
    pub ad_enabled: bool,
}

pub async fn login_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Response {
    // If a session cookie is present, send the user to the home page; the
    // home page will bounce them to /login if the session is invalid.
    if parse_session_cookie(&headers).is_some() {
        // `next` already carries the prefix (the auth middleware
        // builds it from the original URI); the fallback home page
        // does not, so it gets prefixed here.
        let target = match q.next.as_deref() {
            Some(n) => n.to_string(),
            None => state.config.base_path.join("/"),
        };
        return Redirect::to(&target).into_response();
    }
    let _ = state.config.cookie_secret_if_present();
    let tmpl = LoginTemplate {
        base_path: state.config.base_path.as_str().to_string(),
        error: None,
        next: q.next,
        user: None,
        ad_enabled: state.config.ad.is_some(),
    };
    let body = tmpl.render().unwrap_or_else(|e| {
        tracing::error!(error = ?e, "login template render failed");
        "login render error".into()
    });
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            // no-store: see cdr_list comment. The login page holds the
            // error banner and the next= hidden field, both of which
            // would be confusing to see served from cache after a
            // fix-deploy.
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(
                    "no-store, no-cache, must-revalidate, max-age=0",
                ),
            ),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
            (header::EXPIRES, HeaderValue::from_static("0")),
        ],
        body,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub next: Option<String>,
}

pub async fn login_submit(
    State(state): State<AppState>,
    Form(form): Form<LoginForm>,
) -> AppResult<Response> {
    // Single source of truth for "is this (username, password) valid?".
    // The token endpoint (`POST /auth/tokens`) uses the same helper so
    // a future change to password rules / blocking / directory
    // fallback applies to both paths at once.
    let session = match crate::auth::authenticate(
        &state.pool,
        state.config.ad.as_ref(),
        &form.username,
        &form.password,
    )
    .await?
    {
        crate::auth::AuthOutcome::Ok(user) => user,
        crate::auth::AuthOutcome::Denied => {
            return Ok(render_login_error(
                "Invalid username or password",
                form.next,
                StatusCode::UNAUTHORIZED,
                state.config.base_path.as_str(),
                state.config.ad.is_some(),
            ));
        }
        crate::auth::AuthOutcome::NotAuthorised => {
            return Ok(render_login_error(
                "Your account is not authorised for this application",
                form.next,
                StatusCode::UNAUTHORIZED,
                state.config.base_path.as_str(),
                state.config.ad.is_some(),
            ));
        }
    };

    let value = encode_cookie(&session, state.config.cookie_secret.as_bytes());
    let cookie_header = format_set_cookie(
        COOKIE_NAME,
        &value,
        state.config.cookie_path(),
        Some(crate::auth::session::TTL_SECS),
    );

    let next = sanitize_next(form.next.as_deref(), &state.config.base_path);
    let mut resp = Redirect::to(&next).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie_header)
            .map_err(|e| crate::error::AppError::Internal(format!("cookie header: {e}")))?,
    );
    Ok(resp)
}

/// `next` is taken straight from a query/form field, so we must defend
/// against open-redirect attacks. Only relative paths starting with `/`
/// (and not `//`) are allowed; anything else falls back to `/`.
fn sanitize_next(next: Option<&str>, base: &crate::paths::BasePath) -> String {
    match next {
        Some(s) if s.starts_with('/') && !s.starts_with("//") => s.to_string(),
        _ => base.join("/"),
    }
}

/// Drop any `tz_offset_secs=...` (legacy `tz_offset_hours=...`) from
/// the URL's query string. The CDR list page reads TZ precedence as
/// URL > session > env default — if the redirect target still has the
/// OLD tz param on it (e.g. because the operator landed on a URL with
/// the param for shareability), the freshly-set session cookie loses
/// to the URL param and the dropdown reverts. Stripping it here
/// makes the fix live in the binary so it doesn't depend on the
/// template's JS also having the same fix deployed.
fn strip_tz_param(url: &str) -> String {
    let Some((path, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let mut kept: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        if !pair.starts_with("tz_offset_secs=") && !pair.starts_with("tz_offset_hours=") {
            kept.push(pair);
        }
    }
    if kept.is_empty() {
        path.to_string()
    } else {
        format!("{}?{}", path, kept.join("&"))
    }
}

pub async fn logout(State(state): State<AppState>) -> Response {
    let cookie_header =
        format_set_cookie(COOKIE_NAME, "", state.config.cookie_path(), Some(0));
    let login = state.config.base_path.join("/login");
    let mut resp = Redirect::to(&login).into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie_header) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

/// Parse the operator-submitted TZ form value into a `Option<i32>`
/// suitable for the cookie. Pure function so the round-trip is
/// unit-testable without an axum runtime.
///
/// Returns:
///   * `Some(secs)` — operator picked a TZ in the dropdown and
///     the value parsed cleanly. `secs == 0` is **a real UTC
///     choice**, not a reset sentinel: an operator whose env
///     default is IST, picking "UTC" in the topbar now actually
///     gets UTC instead of snapping back to IST.
///   * `None` — the form field was missing, empty, or
///     unparseable; or the value was outside the
///     `-43200..=50400` range used by `render_tz_options_html`.
///     `None` clears the session-cookie override so the next
///     request falls back to the env default.
fn parse_tz_form_value(raw: Option<&str>) -> Option<i32> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&s| (-43200..=50400).contains(&s))
}

/// Update the session-stored timezone and redirect back. Accepts form
/// fields:
///   `tz_offset_secs`   — required, integer in [-43200, 50400]
///                        (i.e. -12h to +14h in seconds). `0` is a
///                        real UTC choice (NOT a reset). Empty /
///                        missing form value clears the override and
///                        falls back to the server's
///                        `APP_TZ_OFFSET_SECS`. Values like
///                        19800 (IST +5:30), 20700 (Nepal +5:45), or
///                        -12600 (Newfoundland -3:30) are all valid.
///   `next`             — relative URL to bounce back to.
pub async fn set_tz(
    State(state): State<crate::state::AppState>,
    user: SessionUser,
    Form(form): Form<SetTzForm>,
) -> AppResult<Response> {
    let parsed: Option<i32> = parse_tz_form_value(form.tz_offset_secs.as_deref());

    let prev_tz = user.tz_offset_secs;
    let new_session = user.with_tz(parsed);
    let value = encode_cookie(&new_session, state.config.cookie_secret.as_bytes());
    let cookie_header = format_set_cookie(
        COOKIE_NAME,
        &value,
        state.config.cookie_path(),
        Some(TTL_SECS),
    );

    // One-line audit trail. Without this, the only way to debug "did the
    // cookie actually get set?" is to tcpdump the response headers or
    // pull them out of the browser devtools. The `prev -> new` pair
    // makes it obvious whether the change took effect (or whether the
    // form submitted an empty value, which collapses to None and clears
    // the cookie). `raw_form_value` records the literal string the
    // browser sent so a unit confusion (hours vs seconds) is
    // immediately visible in the log.
    tracing::info!(
        user_id = new_session.user_id,
        prev_tz_secs = ?prev_tz,
        new_tz_secs = ?new_session.tz_offset_secs,
        raw_form_value = ?form.tz_offset_secs,
        next = %form.next.as_deref().unwrap_or(""),
        "tz change applied"
    );

    // Strip tz_offset_secs (and legacy tz_offset_hours) from the
    // redirect target so the freshly-set session cookie isn't
    // overridden by a stale URL param (see strip_tz_param for the why).
    let next = strip_tz_param(&sanitize_next(
        form.next.as_deref(),
        &state.config.base_path,
    ));
    let mut resp = Redirect::to(&next).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie_header)
            .map_err(|e| crate::error::AppError::Internal(format!("cookie header: {e}")))?,
    );
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct SetTzForm {
    /// Offset in **seconds** from UTC, not whole hours. Sourced from
    /// the `<select name="tz_offset_secs">` in the topbar form.
    /// `19800` = IST +5:30, `0` = UTC (a real, persisted choice —
    /// NOT a reset sentinel). Empty / missing form value is what
    /// clears the session override so the next request falls back
    /// to `APP_TZ_OFFSET_SECS`.
    pub tz_offset_secs: Option<String>,
    pub next: Option<String>,
}

/// Request body for `POST /cdr/select`. The JS on the CDR list page
/// sends the full current selection (every checked row, across all
/// pages the operator has visited) on each toggle; the server stores it
/// verbatim, capped at `SESSION_SELECTION_CAP`.
#[derive(Debug, Deserialize)]
pub struct SelectCdrsRequest {
    #[serde(default)]
    pub ids: Vec<u64>,
}

/// Update the operator's batch-download selection. Returns 204 with a
/// refreshed session cookie. The JS calls this on every checkbox toggle
/// (debounced) so the selection survives page navigation.
pub async fn select_cdrs(
    State(state): State<crate::state::AppState>,
    user: SessionUser,
    Json(req): Json<SelectCdrsRequest>,
) -> AppResult<Response> {
    let new_session = user.with_selection(req.ids);
    let value = encode_cookie(&new_session, state.config.cookie_secret.as_bytes());
    let cookie_header = format_set_cookie(
        COOKIE_NAME,
        &value,
        state.config.cookie_path(),
        Some(TTL_SECS),
    );
    let mut resp = (StatusCode::NO_CONTENT, "").into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_header) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

/// Build a Set-Cookie header value with HttpOnly + SameSite=Lax.
/// `max_age_secs = Some(0)` clears the cookie.
fn format_set_cookie(
    name: &str,
    value: &str,
    path: impl AsRef<str>,
    max_age_secs: Option<i64>,
) -> String {
    let mut s = format!(
        "{name}={value}; Path={}; HttpOnly; SameSite=Lax",
        path.as_ref()
    );
    if let Some(age) = max_age_secs {
        s.push_str(&format!("; Max-Age={age}"));
    }
    s
}

fn render_login_error(
    msg: &str,
    next: Option<String>,
    status: StatusCode,
    base_path: &str,
    ad_enabled: bool,
) -> Response {
    let tmpl = LoginTemplate {
        base_path: base_path.to_string(),
        error: Some(msg.into()),
        next,
        user: None,
        ad_enabled,
    };
    let body = tmpl.render().unwrap_or_else(|e| {
        tracing::error!(error = ?e, "login template render failed");
        "login render error".into()
    });
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

fn parse_session_cookie(headers: &HeaderMap) -> Option<cookie::Cookie<'static>> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Ok(c) = cookie::Cookie::parse(part.to_owned()) {
            if c.name() == COOKIE_NAME {
                return Some(c);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `strip_tz_param` is the safety net that lives in the binary
    /// itself (not in the template's JS) so the fix works regardless
    /// of which template version is deployed. Strips both the
    /// modern `tz_offset_secs=` and the legacy `tz_offset_hours=`
    /// form so any cookie / link minted before the seconds migration
    /// still cleans up correctly.
    #[test]
    fn strip_tz_removes_only_the_offset_param() {
        assert_eq!(strip_tz_param("/?tz_offset_secs=0"), "/");
        assert_eq!(strip_tz_param("/?tz_offset_hours=0"), "/"); // legacy
        assert_eq!(
            strip_tz_param("/?tz_offset_secs=19800&caller=145,165,167"),
            "/?caller=145,165,167"
        );
        assert_eq!(
            strip_tz_param("/?caller=145,165,167&tz_offset_hours=0&page=2"),
            "/?caller=145,165,167&page=2"
        );
        // Other params with the same prefix stay — only the exact
        // `tz_offset_secs=` / `tz_offset_hours=` keys match.
        assert_eq!(
            strip_tz_param("/?tz_offset_secs_legacy=1&tz_offset_secs=0"),
            "/?tz_offset_secs_legacy=1"
        );
        // No query string → unchanged.
        assert_eq!(strip_tz_param("/"), "/");
        assert_eq!(strip_tz_param("/cdr/12345"), "/cdr/12345");
    }

    /// `parse_tz_form_value` extracts the i32-seconds TZ choice from
    /// the `<select name="tz_offset_secs">` form field. Until this
    /// commit, `Some("0")` collapsed to `None`, which silently
    /// prevented the operator from picking "UTC" via the topbar when
    /// the env default was a non-zero TZ like IST — exactly the bug
    /// a user hit in production (the audit log showed
    /// `new_tz_secs=None` after they tried to switch). The function
    /// now keeps `Some(0)` as a real UTC choice.
    #[test]
    fn parse_tz_form_value_treats_zero_as_real_utc_choice() {
        // The whole point of this commit. UTC used to be unreachable
        // from the topbar; now it round-trips.
        assert_eq!(parse_tz_form_value(Some("0")), Some(0));
    }

    /// Non-zero offsets pass through unchanged. Whole hours, half-
    /// hours, and quarter-hours — the union of the dropdown's
    /// emitted values.
    #[test]
    fn parse_tz_form_value_round_trips_known_offsets() {
        assert_eq!(parse_tz_form_value(Some("28800")), Some(28800)); // UTC+8
        assert_eq!(parse_tz_form_value(Some("19800")), Some(19800)); // IST +5:30
        assert_eq!(parse_tz_form_value(Some("20700")), Some(20700)); // Nepal +5:45
        assert_eq!(parse_tz_form_value(Some("-43200")), Some(-43200)); // Baker Island
        assert_eq!(parse_tz_form_value(Some("50400")), Some(50400)); // Kiribati +14
    }

    /// Whitespace-only and empty-string form values still resolve to
    /// `None` (cookie cleared, falls back to env default). The
    /// template's hidden-field fallback puts the resolved offset
    /// into the form, so a missing render-time value here means the
    /// operator's JS-driven form submit produced an empty string —
    /// which is the same as them asking to clear the override.
    #[test]
    fn parse_tz_form_value_empty_or_whitespace_clears_cookie() {
        assert_eq!(parse_tz_form_value(None), None);
        assert_eq!(parse_tz_form_value(Some("")), None);
        assert_eq!(parse_tz_form_value(Some("   ")), None);
    }

    /// Garbage that won't parse as an integer also clears the
    /// cookie rather than 500ing. Belt-and-suspenders against a
    /// hand-edited form or a misconfigured client.
    #[test]
    fn parse_tz_form_value_garbage_does_not_panic() {
        assert_eq!(parse_tz_form_value(Some("abc")), None);
        assert_eq!(parse_tz_form_value(Some("--")), None);
        assert_eq!(parse_tz_form_value(Some("0x10")), None);
    }

    /// Out-of-range values are rejected so an attacker who can
    /// change the dropdown can't make the server store a bogus TZ
    /// that breaks `FixedOffset::east_opt`. The bounds here match
    /// `chrono::FixedOffset`'s own range and what
    /// `render_tz_options_html` actually emits.
    #[test]
    fn parse_tz_form_value_rejects_out_of_range() {
        assert_eq!(parse_tz_form_value(Some("99999")), None);
        assert_eq!(parse_tz_form_value(Some("-99999")), None);
    }
}
