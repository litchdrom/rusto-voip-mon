use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use axum::{
    middleware as axum_middleware,
    response::IntoResponse,
    routing::{get, post},
    Extension, Router,
};
use tower_http::{services::ServeDir, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

mod auth;
mod cdr;
mod chart;
mod config;
mod db;
mod error;
mod middleware;
mod paths;
mod routes;
mod sensors;
mod state;
mod stats;
mod triggers;
mod users;

use crate::auth::session::CookieSecret;
use crate::config::Config;
use crate::middleware::require_login;
use crate::paths::BasePath;
use crate::state::AppState;

/// Build identity baked into the binary at compile time via vergen.
/// `VERGEN_GIT_SHA` is "true" in a dirty worktree (the cargo metadata
/// won't have a clean SHA) and "unknown" if git isn't reachable —
/// both surface in --version output so a broken build is obvious
/// at a glance.
fn build_version() -> &'static str {
    concat!(
        env!("CARGO_PKG_VERSION"),
        " (commit ",
        env!("VERGEN_GIT_SHA"),
        ", built ",
        env!("VERGEN_BUILD_TIMESTAMP"),
        ")",
    )
}

/// One-line self-identification for `--version` / `-V`. Useful when
/// debugging a deployed server: compare against `git rev-parse HEAD`
/// on the build host to confirm the running binary matches source.
fn print_version_and_exit() -> ! {
    println!("rusto-voip-mon {}", build_version());
    std::process::exit(0);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Handle `--version` / `-V` before any heavy init (DB pool, env
    // loading). Cheap operation, never touches the network.
    if let Some(arg) = std::env::args().nth(1) {
        if arg == "--version" || arg == "-V" {
            print_version_and_exit();
        }
    }

    // .env is optional; ignore if missing
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();

    // First log line of every process — answers "what code is
    // actually running on this server?" without needing ssh + ps.
    tracing::info!(
        version = build_version(),
        "rusto-voip-mon starting"
    );

    let config = Arc::new(Config::from_env()?);
    tracing::info!(
        listen = %config.listen,
        base_path = %config.base_path.as_str(),
        "config loaded"
    );

    let pool = db::create_pool(&config.database_url).await?;
    tracing::info!("connected to MySQL");

    // Detect IP column shape (legacy INT UNSIGNED vs post-ipv6-alter
    // VARBINARY(16)). Cached on AppState and used by every IP-shaped
    // query in cdr / sip_msg to pick the right SQL + Rust types.
    let ip_shape = db::detect_ip_column_shape(&pool).await;
    tracing::info!(?ip_shape, "ip column shape detected");

    // Detect the termination-reason columns (`cdr.reason_q850_text_id`
    // …) + the `cdr_reason` lookup table. VoIPmonitor only creates
    // them when `cdr_reason_string_enable = yes`, so the app has to
    // branch the CDR SQL on what the live schema actually has.
    let reason_schema = db::detect_reason_schema(&pool).await;

    // Detect which of the editable columns the live `sensors` table
    // has. VoIPmonitor's own table shape depends on the version that
    // created it — an install without a `disable` column would
    // otherwise 500 the whole sensor admin page.
    let sensor_schema = db::detect_sensor_schema(&pool).await;

    let state = AppState {
        config: config.clone(),
        pool,
        tokens: std::sync::Arc::new(crate::auth::token::TokenStore::new()),
        ip_shape: std::sync::Arc::new(ip_shape),
        reason_schema: std::sync::Arc::new(reason_schema),
        sensor_schema: std::sync::Arc::new(sensor_schema),
        triggers: std::sync::Arc::new(std::sync::Mutex::new(Default::default())),
    };

    // The trigger engine — only when a rules file is configured. It
    // reads the file on every cycle, so the operator can edit the
    // rules without restarting the service.
    if let Some(path) = config.triggers_file.clone() {
        let trigger_state = state.clone();
        let interval = config.trigger_interval_secs;
        tokio::spawn(async move {
            crate::triggers::run(trigger_state, path, interval).await;
        });
    }

    let app = build_router(&config, state);

    let addr = SocketAddr::from_str(&config.listen)
        .map_err(|e| anyhow::anyhow!("invalid LISTEN address {:?}: {}", config.listen, e))?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("listening on http://{}", addr);
    axum::serve(listener, app).await?;

    Ok(())
}

/// Build the HTTP router.
///
/// Split out of `main` so the base-path mounting can be tested
/// against a real server: the prefix handling is a set of ordering
/// and layering decisions (nest → strip → re-prefix) that only show
/// their bugs at runtime.
fn build_router(config: &Config, state: AppState) -> Router {
    // Routes that require an authenticated session.
    let protected = Router::new()
        .route("/", get(routes::cdr::cdr_list))
        .route("/dashboard", get(routes::dashboard::dashboard))
        .route("/quality", get(routes::quality::quality))
        .route("/cdr/:id", get(routes::cdr::cdr_detail))
        .route("/cdr/:id/rtp-chart.json", get(routes::cdr::rtp_chart_json))
        .route("/cdr/:id/audio.wav", get(routes::cdr::cdr_audio_wav))
        .route("/cdr/export.csv", get(routes::cdr::cdr_export_csv).post(routes::cdr::cdr_export_csv_batch))
        .route("/cdr/select", post(routes::login::select_cdrs))
        .route("/pcap/:cdr_id", get(routes::pcap::download_single))
        // POST /pcap/batch  — JSON body, used by the JS frontend
        // GET  /pcap/batch  — query string, used by <noscript> links and
        //                     any no-JS client (curl, scripts, bookmarks)
        .route(
            "/pcap/batch",
            post(routes::pcap::download_batch).get(routes::pcap::download_batch_get),
        )
        .route("/auth/tokens", post(routes::auth::create_token).get(routes::auth::list_tokens))
        .route("/auth/tokens/:id", axum::routing::delete(routes::auth::revoke_token))
        // /admin/* — admin-only CRUD over VoIPmonitor entities. Each
        // handler enforces `is_admin` itself; the protected router
        // middleware only checks that a session exists. We keep the
        // admin gate close to the SQL so future refactors can't
        // accidentally expose a privileged path.
        .route("/admin/sensors", get(routes::sensors::list))
        .route(
            "/admin/sensors/new",
            get(routes::sensors::new_form).post(routes::sensors::create),
        )
        .route(
            "/admin/sensors/:id_sensor/edit",
            get(routes::sensors::edit_form).post(routes::sensors::update),
        )
        .route(
            "/admin/sensors/:id_sensor/delete",
            post(routes::sensors::delete),
        )
        // /admin/users — admin-only CRUD over VoIPmonitor's users
        // table. Same gating pattern as /admin/sensors: each handler
        // enforces `is_admin` itself, with self-protection rules
        // blocking accidental self-lockout at the route layer.
        .route("/admin/users", get(routes::users::list))
        .route(
            "/admin/users/new",
            get(routes::users::new_form).post(routes::users::create),
        )
        .route(
            "/admin/users/:id/edit",
            get(routes::users::edit_form).post(routes::users::update),
        )
        .route(
            "/admin/users/:id/reset-password",
            post(routes::users::reset_password),
        )
        .route(
            "/admin/users/:id/delete",
            post(routes::users::delete),
        )
        .route("/tz", post(routes::login::set_tz))
        .route_layer(axum_middleware::from_fn(require_login));

    // Public routes — login, health, static assets.
    let public = Router::new()
        .route(
            "/login",
            get(routes::login::login_form).post(routes::login::login_submit),
        )
        .route("/logout", post(routes::login::logout))
        .route("/healthz", get(healthz))
        .nest_service("/static", ServeDir::new("static"));

    let app = protected
        .merge(public)
        .layer(Extension(CookieSecret(
            config.cookie_secret.clone(),
        )))
        // Expose the token store as a request extension so the
        // SessionUser extractor (used by every protected handler) can
        // resolve `Authorization: Bearer …` without needing AppState in
        // its FromRequestParts bound.
        .layer(Extension(state.tokens.clone()))
        // The base path, as a request extension, so middleware and
        // handlers can build prefixed URLs without depending on the
        // router's state type.
        .layer(Extension(config.base_path.clone()))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    // Mount under the configured path prefix (empty = the root).
    //
    // `nest` strips the prefix before the inner router sees the
    // request, so the inner routes stay written as `/login`,
    // `/cdr/:id` and friends. `OriginalUri` (used by the auth
    // middleware) restores the full prefixed path when a redirect
    // needs to bounce the operator back to where they were.
    //
    // The prefix is nested WITH a trailing slash. axum's `nest` maps
    // the inner "/" onto the prefix itself, so `nest("/app", ...)`
    // would answer `/app` and 404 on `/app/` — but the app's own
    // links generate `/app/` (the prefix plus a slash), and a
    // trailing slash is what a directory-style mount should serve.
    // Nesting under `/app/` flips that: `/app/` answers, `/app`
    // gets an explicit redirect below.
    let base = config.base_path.clone();
    let app = if base.is_root() {
        app
    } else {
        let prefix = base.as_str().to_string();
        let with_slash = format!("{prefix}/");
        let redirect_to = with_slash.clone();
        let fallback_base = base.clone();
        Router::new()
            // The bare prefix, with no trailing slash, redirects to
            // the canonical form. A 307 keeps the method intact.
            .route(
                &prefix,
                get(move || {
                    let target = redirect_to.clone();
                    async move { axum::response::Redirect::temporary(&target) }
                }),
            )
            .nest(&with_slash, app)
            // A request that arrives OUTSIDE the mount is almost
            // always a reverse proxy that stripped the prefix.
            // Say so, instead of axum's blank 404 - "nothing reached
            // the app" is a miserable thing to debug from a browser.
            .fallback(move |req: axum::extract::Request| {
                let base = fallback_base.clone();
                async move { mount_mismatch_response(&base, req.uri().path()) }
            })
    };

    app
}

async fn healthz() -> &'static str {
    "ok"
}

/// The 404 body for a request that arrived outside the mount prefix.
///
/// The usual cause is a reverse proxy that strips the prefix before
/// forwarding, or a `BASE_PATH` that doesn't match the proxy's
/// prefix. From the browser that is indistinguishable from the app
/// not running at all, so the body names the mount and the fix.
fn mount_mismatch_response(base: &BasePath, path: &str) -> axum::response::Response {
    let prefix = base.as_str();
    let mounted = base.join("/");

    // A path that IS under the mount simply doesn't exist - no hint
    // needed, and the hint would be wrong.
    let under_mount = match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    };

    let body = if under_mount {
        format!("404 - not found: {path}\n")
    } else {
        format!(
            "404 - this app is mounted at {mounted}\n\
             \n\
             The request path {path} is outside the mount, so no route matched it.\n\
             If a reverse proxy sits in front of this app, it is most likely\n\
             stripping the prefix before forwarding. Forward the path unstripped:\n\
             \n\
             \x20 Apache:  ProxyPass {prefix} http://127.0.0.1:8080{prefix}\n\
             \x20 nginx:   proxy_pass http://127.0.0.1:8080;   (no URI, so the URI passes through)\n\
             \n\
             Or start the app without BASE_PATH - but then it only answers at the\n\
             root, and the proxy has to strip the prefix instead.\n",
            mounted = mounted,
            path = path,
            prefix = prefix,
        )
    };

    (
        axum::http::StatusCode::NOT_FOUND,
        [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    //! Live HTTP tests for the path-prefix mounting.
    //!
    //! These exercise the real server over a real socket rather than
    //! the router's internals, because the prefix handling depends on
    //! three things that only interact at runtime:
    //!
    //!   1. `Router::nest` strips the prefix before the inner router
    //!      sees the request.
    //!   2. `OriginalUri` restores the full prefixed path for the
    //!      auth middleware's `next` parameter.
    //!   3. The `Extension<BasePath>` layer must sit OUTSIDE the
    //!      `route_layer` middleware, or the middleware cannot
    //!      extract it and every protected page 500s.
    //!
    //! The pool is created lazily, so no MySQL is needed: the paths
    //! exercised here either never touch the DB (`/healthz`,
    //! `/static/...`) or are rejected by the auth middleware before
    //! the handler runs (`/cdr/...` with no session cookie).

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// A state whose pool never connects. Nothing in these tests
    /// reaches the DB.
    fn test_state(config: Config) -> AppState {
        let pool = sqlx::mysql::MySqlPoolOptions::new()
            .connect_lazy("mysql://user:pass@127.0.0.1:1/none")
            .expect("lazy pool");
        AppState {
            config: std::sync::Arc::new(config),
            pool,
            tokens: std::sync::Arc::new(crate::auth::token::TokenStore::new()),
            ip_shape: std::sync::Arc::new(crate::db::IpColumnShape::LegacyInt),
            reason_schema: std::sync::Arc::new(crate::db::ReasonSchema::UNSUPPORTED),
            sensor_schema: std::sync::Arc::new(crate::db::SensorSchema::FULL),
            triggers: std::sync::Arc::new(std::sync::Mutex::new(Default::default())),
        }
    }

    fn test_config(base_path: &str) -> Config {
        Config {
            listen: "127.0.0.1:0".to_string(),
            database_url: "mysql://user:pass@127.0.0.1:1/none".to_string(),
            pcap_dir: std::path::PathBuf::from("/tmp"),
            cookie_secret: "test-secret".to_string(),
            csv_export_limit: 10_000,
            tz_offset_secs: 0,
            db_tz_offset_secs: 0,
            query_timeout_secs: 30,
            ad: None,
            base_path: crate::paths::BasePath::parse(base_path),
            triggers_file: None,
            trigger_interval_secs: 60,
        }
    }

    /// Start the app on an ephemeral port and return it.
    async fn spawn(config: Config) -> u16 {
        let app = build_router(&config, test_state(config.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        port
    }

    /// A raw HTTP GET — returns (status line, headers+body).
    async fn http_get(port: u16, path: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn prefix_mounts_the_app_under_the_prefix() {
        let port = spawn(test_config("/app")).await;

        // The home page answers at the prefix with a trailing slash.
        let resp = http_get(port, "/app/").await;
        assert!(
            !resp.starts_with("HTTP/1.1 404"),
            "expected the home page to be served at /app/, got:\n{}",
            resp.lines().next().unwrap_or("")
        );

        // Inside the prefix: the health check answers.
        let resp = http_get(port, "/app/healthz").await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "expected 200 for /app/healthz, got:\n{}",
            resp.lines().next().unwrap_or("")
        );

        // Outside the prefix: nothing is mounted there, so the proxy
        // host does not expose a second, broken copy of the app.
        let resp = http_get(port, "/healthz").await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for /healthz, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
    }

    #[tokio::test]
    async fn request_outside_the_mount_says_where_the_app_lives() {
        let port = spawn(test_config("/app")).await;

        // A proxy that strips the prefix forwards /cdr/123 instead of
        // /app/cdr/123. The app must name its mount, not return a
        // blank 404 - "nothing reached the app" is the symptom this
        // exists to kill.
        let resp = http_get(port, "/cdr/123").await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for /cdr/123, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
        assert!(
            resp.contains("mounted at /app/"),
            "expected the mount hint in the body, got:\n{}",
            resp
        );
        assert!(
            resp.contains("/cdr/123"),
            "expected the request path in the body, got:\n{}",
            resp
        );

        // A page that is genuinely missing under the mount stays a
        // plain 404 - no misleading "outside the mount" hint.
        let resp = http_get(port, "/app/no-such-page").await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for /app/no-such-page, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
        assert!(
            !resp.contains("outside the mount"),
            "did not expect a mount hint for an in-mount path, got:\n{}",
            resp
        );
    }

    #[tokio::test]
    async fn static_assets_are_served_under_the_prefix() {
        let port = spawn(test_config("/app")).await;
        let resp = http_get(port, "/app/static/css/style.css").await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "expected 200 for /app/static/css/style.css, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
        // And not at the root.
        let resp = http_get(port, "/static/css/style.css").await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for /static/css/style.css, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
    }

    #[tokio::test]
    async fn unauthenticated_request_redirects_to_the_prefixed_login() {
        let port = spawn(test_config("/app")).await;
        let resp = http_get(port, "/app/cdr/123").await;
        // 302 to /app/login, with the original (prefixed) URL kept as
        // the `next` parameter so the operator lands back where they
        // were after signing in.
        assert!(
            resp.starts_with("HTTP/1.1 3"),
            "expected a redirect, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
        let location = resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("location:"))
            .expect("Location header")
            .to_string();
        assert!(
            location.contains("/app/login"),
            "Location must point at the prefixed login page, got: {location}"
        );
        assert!(
            location.contains("next=%2Fapp%2Fcdr%2F123"),
            "the next parameter must carry the prefixed path, got: {location}"
        );
    }

    #[tokio::test]
    async fn the_bare_prefix_redirects_to_the_prefix_with_a_slash() {
        // `nest` alone leaves "/app" (no trailing slash) as a 404.
        // The router adds an explicit redirect for it.
        let port = spawn(test_config("/app")).await;
        let resp = http_get(port, "/app").await;
        assert!(
            resp.starts_with("HTTP/1.1 307"),
            "expected a 307 for /app, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
        let location = resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("location:"))
            .expect("Location header")
            .to_string();
        assert!(
            location.contains("/app/"),
            "expected a redirect to /app/, got: {location}"
        );
    }

    #[tokio::test]
    async fn without_a_prefix_the_app_serves_at_the_root() {
        let port = spawn(test_config("")).await;

        let resp = http_get(port, "/healthz").await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "expected 200 for /healthz, got:\n{}",
            resp.lines().next().unwrap_or("")
        );

        let resp = http_get(port, "/cdr/123").await;
        assert!(
            resp.starts_with("HTTP/1.1 3"),
            "expected a redirect, got:\n{}",
            resp.lines().next().unwrap_or("")
        );
        let location = resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("location:"))
            .expect("Location header")
            .to_string();
        assert!(
            location.contains("/login"),
            "expected a redirect to /login, got: {location}"
        );
        assert!(
            !location.contains("/app/"),
            "no prefix must be added at the root, got: {location}"
        );
    }
}
