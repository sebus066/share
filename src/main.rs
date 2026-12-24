mod admin;
mod auth;
mod error;
mod mail;
mod maintenance;
mod reset;
mod disk;
mod drive;
mod invites;
mod plain;
mod ratelimit;
mod shares;
mod util;
mod version;
mod views;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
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
    pub limiter: Arc<ratelimit::RateLimiter>,
}

/// Serveur d'envoi des e-mails (réinitialisation du mot de passe). Sans
/// `SHARE_SMTP_HOST`, la réinitialisation par e-mail est désactivée.
/// Le mot de passe SMTP n'est jamais lu dans l'environnement : il vient d'un
/// fichier (`SHARE_SMTP_PASSWORD_FILE`, par exemple un secret Docker).
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub from: String,
}

pub struct Config {
    pub bind: String,
    pub smtp: Option<Smtp>,
    pub data_dir: PathBuf,
    /// Dossier où sont montés les disques externes, un sous-dossier par disque.
    pub disks_dir: Option<PathBuf>,
    /// Mark cookies `Secure`; turn on when served over HTTPS.
    pub secure_cookies: bool,
    /// Maximum total size of one share, in bytes. `None` means unlimited.
    pub max_share_bytes: Option<u64>,
    /// Address put in share links, e.g. `http://192.168.1.20:8080`.
    pub public_url: String,
    /// Behind a reverse proxy: take the client address from the last
    /// `X-Forwarded-For` entry (added by the proxy) instead of the TCP peer.
    pub trust_proxy: bool,
    /// Disk space always left free; uploads that would eat into it are refused.
    pub min_free_bytes: u64,
}

fn env_flag(v: Option<String>) -> bool {
    v.map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes")).unwrap_or(false)
}

/// The machine's address on the local network: the source address the OS
/// would use to reach the internet. Connecting a UDP socket sends nothing.
fn lan_ip() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// `SHARE_BASE_URL` if set; otherwise built from the listening address, with
/// the machine's real network address instead of `0.0.0.0` or `localhost`.
fn public_url(base: Option<String>, bind: &str) -> String {
    if let Some(b) = base {
        return b.trim_end_matches('/').to_string();
    }
    let addr: Option<std::net::SocketAddr> = bind.parse().ok();
    let port = addr.map(|a| a.port()).unwrap_or(8080);
    let host = match addr.map(|a| a.ip()) {
        Some(ip) if !ip.is_unspecified() && !ip.is_loopback() => ip,
        _ => lan_ip().unwrap_or(std::net::IpAddr::from([127, 0, 0, 1])),
    };
    match host {
        std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
        v4 => format!("http://{v4}:{port}"),
    }
}

impl Config {
    fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let bind = var("SHARE_BIND").unwrap_or_else(|| "0.0.0.0:8080".into());
        if var("SHARE_SMTP_PASSWORD").is_some() {
            eprintln!("SHARE_SMTP_PASSWORD est ignoré : utilisez SHARE_SMTP_PASSWORD_FILE (fichier ou secret Docker).");
        }
        Config {
            smtp: var("SHARE_SMTP_HOST").map(|host| Smtp {
                host,
                port: var("SHARE_SMTP_PORT").and_then(|p| p.parse().ok()).unwrap_or(587),
                user: var("SHARE_SMTP_USER"),
                password: var("SHARE_SMTP_PASSWORD_FILE")
                    .and_then(|p| std::fs::read_to_string(p.trim()).map_err(|e| eprintln!("SHARE_SMTP_PASSWORD_FILE illisible : {e}")).ok())
                    .map(|s| s.trim().to_string()),
                from: var("SHARE_SMTP_FROM").unwrap_or_else(|| "share <ne-pas-repondre@localhost>".into()),
            }),
            public_url: public_url(var("SHARE_BASE_URL"), &bind),
            bind,
            data_dir: var("SHARE_DATA_DIR").unwrap_or_else(|| "./data".into()).into(),
            disks_dir: var("SHARE_DISKS_DIR").map(PathBuf::from),
            secure_cookies: env_flag(var("SHARE_SECURE_COOKIES")),
            trust_proxy: env_flag(var("SHARE_TRUST_PROXY")),
            max_share_bytes: var("SHARE_MAX_SIZE_MB")
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&mb| mb > 0)
                .map(|mb| mb * 1024 * 1024),
            min_free_bytes: var("SHARE_MIN_FREE_MB")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(512)
                * 1024
                * 1024,
        }
    }

    /// Fichiers du Cloud partagé, sur le disque interne ou sur un disque externe.
    pub fn plain_dir(&self, disk: Option<&str>) -> PathBuf {
        match (disk, &self.disks_dir) {
            (Some(name), Some(dir)) => dir.join(name).join("share"),
            _ => self.data_dir.join("plain"),
        }
    }

    pub fn uploads_dir(&self) -> PathBuf {
        self.data_dir.join("uploads")
    }

    /// Address used to count failed attempts per client.
    pub fn client_ip(&self, headers: &HeaderMap, peer: SocketAddr) -> String {
        if self.trust_proxy
            && let Some(ip) = headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return ip.to_string();
        }
        peer.ip().to_string()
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
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(if healthcheck(&cfg.bind) { 0 } else { 1 });
    }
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
    views::set_base_url(cfg.public_url.clone());
    let public = cfg.public_url.clone();
    let state = AppState { db, cfg: Arc::new(cfg), limiter: Arc::default() };
    tokio::spawn(shares::cleanup_loop(state.clone()));

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!("share écoute sur {bind}, accessible à l'adresse {public}");
    if std::path::Path::new("/.dockerenv").exists() && std::env::var("SHARE_BASE_URL").is_err() {
        tracing::warn!(
            "SHARE_BASE_URL n'est pas défini : dans Docker, l'adresse ci-dessus est celle du conteneur. \
             Définissez SHARE_BASE_URL (par exemple http://192.168.1.20:8080) pour que les liens copiés fonctionnent."
        );
    }
    axum::serve(listener, router(state).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(shares::home))
        .route("/partages", get(shares::dashboard))
        .route("/setup", get(auth::setup_page).post(auth::setup_submit))
        .route("/login", get(auth::login_page).post(auth::login_submit))
        .route("/logout", post(auth::logout))
        .route("/profil", get(auth::profile_get))
        .route("/profil/password", post(auth::profile_password))
        .route("/profil/email", post(auth::profile_email))
        .route("/profil/username", post(auth::profile_username))
        .route("/mot-de-passe-oublie", get(reset::forgot_page).post(reset::forgot_submit))
        .route("/reinitialiser", get(reset::reset_page).post(reset::reset_submit))
        .route("/admin/users/{uid}/email", post(admin::set_email))
        .route("/new", get(shares::new_page))
        .route("/cloud", get(drive::page))
        .route("/shares/{id}/delete", post(shares::delete_share))
        .route("/api/shares", post(shares::api_create))
        .route("/api/disk", get(disk::api_disk))
        .route("/api/shares/{id}/files", post(shares::api_add_file))
        .route("/api/shares/{id}/files/{fid}", put(shares::api_upload_chunk))
        .route("/api/shares/{id}/complete", post(shares::api_complete))
        .route("/s/{id}", get(shares::public_page))
        .route("/s/{id}/unlock", post(shares::unlock))
        .route("/s/{id}/f/{fid}", get(shares::download))
        .route("/api/drive/keys", get(drive::api_keys_get).post(drive::api_keys_create))
        .route("/api/drive/index", post(drive::api_index))
        .route("/api/drive/keypair", post(drive::api_keypair_create))
        .route("/api/drive/users/{username}/pubkey", get(drive::api_pubkey))
        .route("/api/drive/shares/{id}/recipients", post(drive::api_recipients_set))
        .route("/api/drive/shared", get(drive::api_shared))
        .route("/api/drive/invitations", post(invites::api_invitation_create))
        .route("/api/drive/shares/{id}/pending", post(invites::api_pending_set))
        .route("/api/drive/pending", get(invites::api_pending_list))
        .route("/invite/{token}", get(invites::invite_page))
        .route("/invite", post(invites::invite_submit))
        .route("/api/drive/keys/passphrase", post(drive::api_passphrase_change))
        .route("/api/drive/folders/tree", get(drive::api_folders_tree))
        .route("/api/drive/list", get(drive::api_list))
        .route("/api/drive/folders", post(drive::api_folder_create))
        .route("/api/drive/folders/{id}/update", post(drive::api_folder_update))
        .route("/api/drive/folders/{id}/delete", post(drive::api_folder_delete))
        .route("/api/drive/files", post(drive::api_file_create))
        .route("/api/drive/files/{id}/update", post(drive::api_file_update))
        .route("/api/drive/files/{id}/delete", post(drive::api_file_delete))
        .route("/api/drive/files/{id}/versions", get(drive::api_versions_list).post(drive::api_version_create))
        .route("/api/drive/versions/{vid}", get(drive::api_version_download).put(drive::api_version_chunk))
        .route("/api/drive/versions/{vid}/complete", post(drive::api_version_complete))
        .route("/api/drive/versions/{vid}/delete", post(drive::api_version_delete))
        // Cloud partagé (fichiers en clair, séparé du cloud chiffré)
        .route("/cloud-partage", get(plain::page))
        .route("/static/viewer.js", get(|| static_file("text/javascript", include_str!("../static/viewer.js"))))
        .route("/static/plain.js", get(|| static_file("text/javascript", include_str!("../static/plain.js"))))
        .route("/api/plain/list", get(plain::api_list))
        .route("/api/plain/disk", get(plain::api_disk))
        .route("/api/plain/links", post(plain::api_link_create))
        .route("/api/plain/folders", post(plain::api_folder_create))
        .route("/api/plain/folders/{id}/rename", post(plain::api_folder_rename))
        .route("/api/plain/folders/{id}/delete", post(plain::api_folder_delete))
        .route("/api/plain/folders/{id}/members", get(plain::api_members_list).post(plain::api_member_add))
        .route("/api/plain/members/{id}/role", post(plain::api_member_role))
        .route("/api/plain/members/{id}/delete", post(plain::api_member_delete))
        .route("/api/plain/files", post(plain::api_upload))
        .route("/api/plain/files/{id}", get(plain::api_download))
        .route("/api/plain/files/{id}/delete", post(plain::api_file_delete))
        .route("/admin", get(admin::page))
        .route("/admin/users", post(admin::create_user))
        .route("/admin/users/{uid}/delete", post(admin::delete_user))
        .route("/admin/users/{uid}/quota", post(admin::set_quota))
        .route("/admin/users/{uid}/password", post(admin::reset_password))
        .route("/admin/backup", get(maintenance::backup))
        .route("/admin/update", post(maintenance::update_request))
        .route("/admin/shares/{key}/delete", post(admin::delete_share))
        .route("/static/app.css", get(|| static_file("text/css", include_str!("../static/app.css"))))
        .route("/static/app.js", get(|| static_file("text/javascript", include_str!("../static/app.js"))))
        .route("/static/upload.js", get(|| static_file("text/javascript", include_str!("../static/upload.js"))))
        .route("/static/crypto.js", get(|| static_file("text/javascript", include_str!("../static/crypto.js"))))
        .route("/static/qrcode.js", get(|| static_file("text/javascript", include_str!("../static/qrcode.js"))))
        .route("/static/drive.js", get(|| static_file("text/javascript", include_str!("../static/drive.js"))))
        .route("/static/zip.js", get(|| static_file("text/javascript", include_str!("../static/zip.js"))))
        .route("/static/download.js", get(|| static_file("text/javascript", include_str!("../static/download.js"))))
        .route("/static/vendor/mammoth.js", get(|| static_file("text/javascript", include_str!("../static/vendor/mammoth.browser.min.js"))))
        .route("/static/vendor/xlsx.js", get(|| static_file("text/javascript", include_str!("../static/vendor/xlsx.full.min.js"))))
        .route("/static/logo.svg", get(|| static_file("image/svg+xml", include_str!("../static/logo.svg"))))
        .route("/static/manifest.webmanifest", get(|| static_file("application/manifest+json", include_str!("../static/manifest.webmanifest"))))
        .route("/static/apple-touch-icon.png", get(|| static_png(include_bytes!("../static/apple-touch-icon.png"))))
        .route("/static/icon-192.png", get(|| static_png(include_bytes!("../static/icon-192.png"))))
        .route("/static/icon-512.png", get(|| static_png(include_bytes!("../static/icon-512.png"))))
        // Forms and JSON bodies are small. Chunk uploads read the raw body
        // stream, which this limit does not apply to, and enforce sizes themselves.
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(reject_cross_site))
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn static_png(body: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

async fn static_file(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            // Revalidate every time so updates show up at once (the files are tiny).
            (header::CACHE_CONTROL, "no-cache"),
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
            "default-src 'self'; style-src 'self' 'sha256-bMwu19s/1WJ+lTrl8GGWAMOMXlASQZJTNRx+PbnzlCg='; img-src 'self' data: blob:; media-src 'self' blob:; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Share links are secrets: never send them to other sites in the Referer
    // header. "same-origin" (not "no-referrer") so that the browser still sends
    // the real Origin on this site's own forms; with "no-referrer" it sends
    // `Origin: null`, which reject_cross_site must treat as foreign.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

/// Refuses state-changing requests sent from another site, including other
/// apps on the same machine (another port is a different origin). Browsers say
/// where a request comes from in `Sec-Fetch-Site`, or else in `Origin`.
/// Requests with neither header (curl, scripts) are let through: they carry no
/// victim's cookies. Signed-in actions are also protected by a CSRF token.
async fn reject_cross_site(req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) && is_cross_site(req.headers()) {
        tracing::warn!("requête intersite refusée : {} {}", req.method(), req.uri().path());
        return (StatusCode::FORBIDDEN, "Requête refusée : elle ne provient pas de ce site.").into_response();
    }
    next.run(req).await
}

fn is_cross_site(headers: &HeaderMap) -> bool {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(site) = get("sec-fetch-site") {
        return !matches!(site, "same-origin" | "none");
    }
    match (get("origin"), get("host")) {
        (Some(origin), Some(host)) => {
            let origin_host = origin.split_once("://").map(|(_, h)| h).unwrap_or(origin);
            !origin_host.eq_ignore_ascii_case(host)
        }
        _ => false,
    }
}

/// `share healthcheck` (used by Docker): whether the server answers on its port.
fn healthcheck(bind: &str) -> bool {
    use std::io::{Read, Write};
    let port = bind.parse::<SocketAddr>().map(|a| a.port()).unwrap_or(8080);
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(3)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    if stream.write_all(b"GET /login HTTP/1.0\r\nHost: localhost\r\n\r\n").is_err() {
        return false;
    }
    let mut head = [0u8; 12];
    // "HTTP/1.x 2xx" or "3xx" (the sign-in page may redirect to setup).
    stream.read_exact(&mut head).is_ok() && head.starts_with(b"HTTP/1.") && matches!(head[9], b'2' | b'3')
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

#[cfg(test)]
mod tests {
    use super::{is_cross_site, public_url};
    use axum::http::HeaderMap;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn cross_site_detection() {
        assert!(!is_cross_site(&headers(&[("sec-fetch-site", "same-origin")])));
        assert!(!is_cross_site(&headers(&[("sec-fetch-site", "none")])));
        assert!(is_cross_site(&headers(&[("sec-fetch-site", "same-site")])));
        assert!(is_cross_site(&headers(&[("sec-fetch-site", "cross-site")])));
        assert!(!is_cross_site(&headers(&[("origin", "http://192.168.1.20:8090"), ("host", "192.168.1.20:8090")])));
        assert!(is_cross_site(&headers(&[("origin", "http://192.168.1.20:8777"), ("host", "192.168.1.20:8090")])));
        // Sent by browsers for requests from another origin (and on plain HTTP
        // pages, where Sec-Fetch-Site is missing, under a no-referrer policy).
        assert!(is_cross_site(&headers(&[("origin", "null"), ("host", "192.168.1.20:8090")])));
        assert!(!is_cross_site(&headers(&[])));
    }

    #[test]
    fn public_url_prefers_explicit_base() {
        assert_eq!(public_url(Some("https://share.example.org/".into()), "0.0.0.0:8080"), "https://share.example.org");
    }

    #[test]
    fn public_url_keeps_a_specific_bind_address() {
        assert_eq!(public_url(None, "192.168.1.20:9000"), "http://192.168.1.20:9000");
    }

    #[test]
    fn public_url_replaces_wildcard_and_loopback() {
        for bind in ["0.0.0.0:8080", "127.0.0.1:8080"] {
            let url = public_url(None, bind);
            assert!(url.ends_with(":8080"), "{url}");
            assert!(!url.contains("0.0.0.0"), "{url}");
        }
    }
}
