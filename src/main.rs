mod admin;
mod auth;
mod error;
mod shares;
mod util;
mod views;

use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::SqlitePool,
    pub cfg: Arc<Config>,
}

pub struct Config {
    pub bind: String,
    pub data_dir: PathBuf,
    /// Mark cookies `Secure`; turn on when served over HTTPS.
    pub secure_cookies: bool,
    /// Maximum total size of one share, in bytes. `None` means unlimited.
    pub max_share_bytes: Option<u64>,
}

impl Config {
    fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Config {
            bind: var("SHARE_BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            data_dir: var("SHARE_DATA_DIR").unwrap_or_else(|| "./data".into()).into(),
            secure_cookies: var("SHARE_SECURE_COOKIES")
                .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false),
            max_share_bytes: var("SHARE_MAX_SIZE_MB")
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&mb| mb > 0)
                .map(|mb| mb * 1024 * 1024),
        }
    }

    pub fn uploads_dir(&self) -> PathBuf {
        self.data_dir.join("uploads")
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("share=info,tower_http=info")),
        )
        .init();

    let cfg = Config::from_env();
    tokio::fs::create_dir_all(cfg.uploads_dir()).await?;

    let opts = SqliteConnectOptions::new()
        .filename(cfg.data_dir.join("share.db"))
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let db = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations").run(&db).await?;

    let bind = cfg.bind.clone();
    let state = AppState { db, cfg: Arc::new(cfg) };
    tokio::spawn(shares::cleanup_loop(state.clone()));

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!("share écoute sur http://{bind}");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(shares::dashboard))
        .route("/setup", get(auth::setup_page).post(auth::setup_submit))
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route("/logout", post(auth::logout))
        .route("/new", get(shares::new_page))
        .route("/shares/{id}/delete", post(shares::delete_share))
        .route("/api/shares", post(shares::api_create))
        .route("/api/shares/{id}/files", post(shares::api_add_file))
        .route("/api/shares/{id}/files/{fid}", put(shares::api_upload_chunk))
        .route("/api/shares/{id}/complete", post(shares::api_complete))
        .route("/s/{id}", get(shares::public_page))
        .route("/s/{id}/unlock", post(shares::unlock))
        .route("/s/{id}/f/{fid}", get(shares::download))
        .route("/admin", get(admin::page))
        .route("/admin/users", post(admin::create_user))
        .route("/admin/users/{uid}/delete", post(admin::delete_user))
        .route("/static/app.css", get(|| static_file("text/css", include_str!("../static/app.css"))))
        .route("/static/app.js", get(|| static_file("text/javascript", include_str!("../static/app.js"))))
        .route("/static/upload.js", get(|| static_file("text/javascript", include_str!("../static/upload.js"))))
        // Forms and JSON bodies are small. Chunk uploads read the raw body
        // stream, which this limit does not apply to, and enforce sizes themselves.
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn static_file(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Share links are secrets: never leak them through the Referer header.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
