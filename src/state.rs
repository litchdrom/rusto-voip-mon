use std::sync::Arc;

use sqlx::MySqlPool;

use crate::auth::session::SessionUser;
use crate::auth::token::TokenStore;
use crate::config::Config;
use crate::db::{IpColumnShape, ReasonSchema, SensorSchema};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: MySqlPool,
    /// In-memory registry of API bearer tokens. See
    /// [`crate::auth::token`] for the design + lifetime notes.
    pub tokens: Arc<TokenStore>,
    /// Cached at boot via [`crate::db::detect_ip_column_shape`].
    /// Drives the read/write SQL for every IP-shaped column in
    /// `cdr` / `sip_msg` — see `cdr::ip::IpAddr` for the Rust side.
    pub ip_shape: Arc<IpColumnShape>,
    /// Cached at boot via [`crate::db::detect_reason_schema`].
    /// Tells the CDR queries whether the live schema carries the
    /// termination-reason columns (`cdr.reason_q850_text_id` …) and
    /// the `cdr_reason` lookup table. When unsupported, the reason
    /// column renders empty and the reason filter is skipped —
    /// instead of every query failing with "Unknown column".
    pub reason_schema: Arc<ReasonSchema>,
    /// Cached at boot via [`crate::db::detect_sensor_schema`].
    /// Tells the sensor admin UI which of the editable columns the
    /// live `sensors` table actually has. A column that isn't there
    /// is neither shown nor written — instead of every query failing
    /// with "Unknown column 'disable' in 'field list'".
    pub sensor_schema: Arc<SensorSchema>,
    /// The trigger engine's state — the rules as last loaded, the
    /// count each rule saw at its last evaluation, and the firings so
    /// far. Shared between the background evaluator and the dashboard.
    pub triggers: Arc<std::sync::Mutex<crate::triggers::TriggerState>>,
}

impl AppState {
    /// Server-default timezone (from `APP_TZ_OFFSET_SECS`).
    pub fn tz_default(&self) -> chrono::FixedOffset {
        self.config.tz()
    }

    /// Resolve the effective timezone for a request.
    ///
    /// Resolution order:
    ///   1. `?tz_offset_secs=N` query parameter — but `N == 0` is treated
    ///      as "no override" (use the env default), mirroring the
    ///      behavior of `POST /tz` which uses 0 as the "reset" sentinel.
    ///   2. The user's session-stored TZ (set via the topbar dropdown)
    ///   3. The server's `APP_TZ_OFFSET_SECS` env default
    ///
    /// Offsets are stored as `i32` seconds (not whole hours) so
    /// non-whole-hour zones work: India (+5:30 = 19800s), Iran
    /// (+4:30 = 16200s), Nepal (+5:45 = 20700s), Newfoundland
    /// (-3:30 = -12600s), Japan / Aus Central (+9:30 = 34200s),
    /// Chatham Islands (+12:45 = 45900s), etc.
    ///
    /// Returns `(FixedOffset, Option<i32>)` — the resolved offset and
    /// the active session-stored seconds (if any), used to render the
    /// dropdown's `selected` attribute.
    pub fn resolve_tz(
        &self,
        user: &SessionUser,
        query_override: Option<i32>,
    ) -> (chrono::FixedOffset, Option<i32>) {
        // Treat query_override == 0 as "reset / use default". Otherwise
        // an accidental tz_offset_secs=0 in the URL would shadow the
        // session TZ forever (the hidden form field would keep
        // rendering 0 and clobbering the user's dropdown choice).
        let query_override = query_override.filter(|&s| s != 0);
        let secs = query_override
            .or(user.tz_offset_secs)
            .unwrap_or(self.config.tz_offset_secs);
        let offset = chrono::FixedOffset::east_opt(secs)
            .unwrap_or_else(|| chrono::FixedOffset::east_opt(0).unwrap());
        (offset, user.tz_offset_secs)
    }
}
