use std::{io::SeekFrom, net::SocketAddr, path::PathBuf, time::Duration};

use axum::{
    Form, Json,
    body::Body,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    auth::{AuthUser, CsrfForm, MaybeUser, User, too_many},
    error::{ApiResult, AppError, AppResult},
    ratelimit::{UNLOCK_PER_IP, UNLOCK_PER_SHARE, blocked_message},
    util::{content_disposition, format_date, format_size, hash_password, now, is_b64url, opt_text, random_id, sanitize_filename, verify_password},
    views::{DashboardPage, FileRow, HomePage, MessagePage, Nav, NewPage, PasswordPage, PublicEnc, PublicPage, PublicShare, ShareRow, render, render_with_status},
};

const MAX_FILES_PER_SHARE: i64 = 1000;
/// Position of a file in a copy made from the cloud (no count limit there).
const MAX_DRIVE_INDEX: i64 = 0xFFFF_FFFE;
const MAX_EXPIRY_SECS: i64 = 10 * 365 * 86_400;
const ACCESS_HOURS: i64 = 24;
/// Shares never completed (abandoned uploads) are removed after this long.
const DRAFT_TTL_SECS: i64 = 86_400;

#[derive(sqlx::FromRow)]
struct Share {
    id: String,
    owner_id: String,
    name: Option<String>,
    description: Option<String>,
    password_hash: Option<String>,
    max_downloads: Option<i64>,
    download_count: i64,
    expires_at: Option<i64>,
    completed: bool,
    enc_algo: Option<String>,
    enc_key_mode: Option<String>,
    enc_salt: Option<String>,
    enc_check: Option<String>,
    restricted: bool,
    from_drive: bool,
}

/// Encryption algorithms the browser may use, with their display names.
pub const ENC_ALGOS: [(&str, &str); 3] = [
    ("aes-256-gcm", "AES-256-GCM"),
    ("chacha20-poly1305", "ChaCha20-Poly1305"),
    ("aes-128-gcm", "AES-128-GCM"),
];

pub fn algo_label(algo: &str) -> Option<&'static str> {
    ENC_ALGOS.iter().find(|(id, _)| *id == algo).map(|(_, label)| *label)
}

impl Share {
    fn is_available(&self) -> bool {
        self.completed
            && self.expires_at.is_none_or(|t| t > now())
            && self.max_downloads.is_none_or(|m| self.download_count < m)
    }

    fn title(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("Partage {}", self.id))
    }

    fn access_cookie(&self) -> String {
        format!("share_access_{}", self.id)
    }
}

async fn load_share(state: &AppState, id: &str) -> AppResult<Option<Share>> {
    Ok(sqlx::query_as::<_, Share>(
        "SELECT id, owner_id, name, description, password_hash, max_downloads, download_count, expires_at, completed,
                enc_algo, enc_key_mode, enc_salt, enc_check, restricted, from_drive
         FROM shares WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?)
}

/// The share, if it exists and belongs to `user`. Administrators get no
/// exception: they clean up other users' shares from the admin page, which
/// never reveals a share's link (see `admin::delete_share`).
async fn owned_share(state: &AppState, user: &User, id: &str) -> AppResult<Share> {
    match load_share(state, id).await? {
        Some(s) if s.owner_id == user.id => Ok(s),
        Some(_) => Err(AppError::Forbidden),
        None => Err(AppError::NotFound),
    }
}

fn share_dir(state: &AppState, share_id: &str) -> PathBuf {
    state.cfg.uploads_dir().join(share_id)
}

fn file_path(state: &AppState, share_id: &str, file_id: &str) -> PathBuf {
    share_dir(state, share_id).join(file_id)
}

async fn remove_share_dir(state: &AppState, share_id: &str) {
    let dir = share_dir(state, share_id);
    if let Err(e) = tokio::fs::remove_dir_all(&dir).await
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!("suppression de {} impossible : {e}", dir.display());
    }
}

/// Deletes shares (rows and files on disk). Used by deletion, cleanup and user removal.
pub async fn delete_shares(state: &AppState, ids: &[String]) -> AppResult<()> {
    for id in ids {
        sqlx::query("DELETE FROM shares WHERE id = ?").bind(id).execute(&state.db).await?;
        remove_share_dir(state, id).await;
    }
    Ok(())
}

// ---- Dashboard ----

#[derive(sqlx::FromRow)]
struct DashRow {
    id: String,
    name: Option<String>,
    password_hash: Option<String>,
    max_downloads: Option<i64>,
    download_count: i64,
    expires_at: Option<i64>,
    created_at: i64,
    file_count: i64,
    total_size: i64,
    enc_algo: Option<String>,
    enc_key_mode: Option<String>,
}

/// `GET /` : tableau de bord après connexion.
pub async fn home(AuthUser(user): AuthUser) -> Response {
    render(&HomePage { nav: Nav::from(&user) })
}

/// `GET /partages` : la liste des partages de l'utilisateur.
pub async fn dashboard(State(state): State<AppState>, AuthUser(user): AuthUser) -> AppResult<Response> {
    let rows = sqlx::query_as::<_, DashRow>(
        "SELECT s.id, s.name, s.password_hash, s.max_downloads, s.download_count, s.expires_at, s.created_at,
                COUNT(f.id) AS file_count, COALESCE(SUM(f.size), 0) AS total_size, s.enc_algo, s.enc_key_mode
         FROM shares s LEFT JOIN files f ON f.share_id = s.id
         WHERE s.owner_id = ? AND s.completed = 1
         GROUP BY s.id ORDER BY s.created_at DESC",
    )
    .bind(&user.id)
    .fetch_all(&state.db)
    .await?;

    let t = now();
    let shares: Vec<ShareRow> = rows
        .into_iter()
        .map(|r| {
            let exhausted = r.max_downloads.is_some_and(|m| r.download_count >= m);
            let expired = r.expires_at.is_some_and(|e| e <= t);
            ShareRow {
                title: r.name.unwrap_or_else(|| format!("Partage {}", r.id)),
                files: r.file_count,
                size: format_size(r.total_size),
                downloads: match r.max_downloads {
                    Some(m) => format!("{} / {}", r.download_count, m),
                    None => r.download_count.to_string(),
                },
                expires: r.expires_at.map(format_date).unwrap_or_else(|| "Jamais".into()),
                created: format_date(r.created_at),
                protected: r.password_hash.is_some(),
                active: !exhausted && !expired,
                encryption: r.enc_algo.as_deref().and_then(algo_label),
                link_key: r.enc_key_mode.as_deref() == Some("link"),
                id: r.id,
            }
        })
        .collect();
    let active = shares.iter().filter(|s| s.active).count();
    let encrypted = shares.iter().filter(|s| s.encryption.is_some()).count();
    let disk = crate::disk::info(&state).await?;
    Ok(render(&DashboardPage { nav: Nav::from(&user), shares, active, encrypted, disk }))
}

pub async fn new_page(State(state): State<AppState>, AuthUser(user): AuthUser) -> AppResult<Response> {
    Ok(render(&NewPage {
        nav: Nav::from(&user),
        max_size: state.cfg.max_share_bytes.map(|b| format_size(b as i64)),
        max_size_bytes: state.cfg.max_share_bytes.unwrap_or(0),
        disk: crate::disk::info(&state).await?,
    }))
}

pub async fn delete_share(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Redirect> {
    user.check_csrf(&f.csrf)?;
    let share = owned_share(&state, &user, &id).await?;
    delete_shares(&state, &[share.id]).await?;
    Ok(Redirect::to("/partages"))
}

// ---- Upload API (used by static/upload.js) ----

#[derive(Deserialize)]
pub struct CreateShare {
    name: Option<String>,
    description: Option<String>,
    password: Option<String>,
    max_downloads: Option<i64>,
    /// Seconds from now; absent means the share never expires.
    expires_in: Option<i64>,
    /// Present when the browser encrypts the files (end-to-end).
    encryption: Option<EncryptionReq>,
    /// Only the listed recipients can open the share (end-to-end, from the cloud).
    #[serde(default)]
    restricted: bool,
    /// Copy made from the personal cloud: exempt from the share size and file-count limits.
    #[serde(default)]
    from_drive: bool,
}

#[derive(Deserialize)]
pub struct EncryptionReq {
    algo: String,
    key_mode: String,
    /// PBKDF2 salt (base64url), for the passphrase mode only.
    salt: Option<String>,
    /// Key check (base64url ciphertext of a known value).
    check: String,
}

/// Validated encryption settings: (algo, key_mode, salt, check).
type EncSettings = (String, String, Option<String>, String);

fn validate_encryption(req: EncryptionReq) -> AppResult<EncSettings> {
    let bad = |m: &str| AppError::BadRequest(m.into());
    if algo_label(&req.algo).is_none() {
        return Err(bad("Algorithme de chiffrement inconnu."));
    }
    let salt = match (req.key_mode.as_str(), req.salt) {
        ("link", None) => None,
        ("passphrase", Some(s)) if is_b64url(&s, 64) && s.len() >= 22 => Some(s),
        _ => return Err(bad("Paramètres de clé invalides.")),
    };
    if !is_b64url(&req.check, 128) {
        return Err(bad("Vérification de clé invalide."));
    }
    Ok((req.algo, req.key_mode, salt, req.check))
}

pub async fn api_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<CreateShare>,
) -> ApiResult<Json<serde_json::Value>> {
    user.check_csrf_header(&headers)?;
    let name = opt_text(req.name, 200)?;
    let enc = req.encryption.map(validate_encryption).transpose()?;
    if req.from_drive && enc.is_none() {
        return Err(AppError::BadRequest("Une copie du cloud doit être chiffrée.".into()).into());
    }
    if req.restricted
        && (enc.as_ref().is_none_or(|e| e.1 != "link")
            || req.password.as_deref().is_some_and(|p| !p.is_empty()))
    {
        return Err(AppError::BadRequest("Un partage réservé aux destinataires doit être chiffré (mode lien) et sans mot de passe.".into()).into());
    }
    // An encrypted share's message is ciphertext from the browser.
    let description = match &enc {
        Some(_) => match req.description.filter(|d| !d.is_empty()) {
            Some(d) if is_b64url(&d, 12_000) => Some(d),
            Some(_) => return Err(AppError::BadRequest("Message chiffré invalide.".into()).into()),
            None => None,
        },
        None => opt_text(req.description, 2000)?,
    };
    if let Some(m) = req.max_downloads
        && m < 1
    {
        return Err(AppError::BadRequest("Le nombre de téléchargements doit être d'au moins 1.".into()).into());
    }
    if let Some(e) = req.expires_in
        && !(60..=MAX_EXPIRY_SECS).contains(&e)
    {
        return Err(AppError::BadRequest("Durée d'expiration invalide.".into()).into());
    }
    let password_hash = match req.password.filter(|p| !p.is_empty()) {
        Some(p) if p.chars().count() > 200 => {
            return Err(AppError::BadRequest("Mot de passe trop long.".into()).into());
        }
        Some(p) => Some(hash_password(p).await?),
        None => None,
    };

    let id = random_id(12);
    let created = now();
    let (enc_algo, enc_key_mode, enc_salt, enc_check) = match enc {
        Some((a, m, s, c)) => (Some(a), Some(m), s, Some(c)),
        None => (None, None, None, None),
    };
    sqlx::query(
        "INSERT INTO shares (id, owner_id, name, description, password_hash, max_downloads, expires_at, created_at,
                             enc_algo, enc_key_mode, enc_salt, enc_check, restricted, from_drive)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&user.id)
    .bind(name)
    .bind(description)
    .bind(password_hash)
    .bind(req.max_downloads)
    .bind(req.expires_in.map(|e| created + e))
    .bind(created)
    .bind(enc_algo)
    .bind(enc_key_mode)
    .bind(enc_salt)
    .bind(enc_check)
    .bind(req.restricted)
    .bind(req.from_drive)
    .execute(&state.db)
    .await?;
    tokio::fs::create_dir_all(share_dir(&state, &id)).await?;
    Ok(Json(json!({ "id": id })))
}

/// A share the user is still uploading to.
async fn draft_share(state: &AppState, user: &User, id: &str) -> AppResult<Share> {
    let share = owned_share(state, user, id).await?;
    if share.completed {
        return Err(AppError::BadRequest("Ce partage est déjà finalisé.".into()));
    }
    Ok(share)
}

#[derive(Deserialize)]
pub struct AddFile {
    name: String,
    size: i64,
    /// Position of the file in an encrypted share (part of its nonces).
    index: Option<i64>,
}

pub async fn api_add_file(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<AddFile>,
) -> ApiResult<Json<serde_json::Value>> {
    user.check_csrf_header(&headers)?;
    let share = draft_share(&state, &user, &id).await?;
    // Encrypted shares get the name as ciphertext, only the browser can read it.
    let (name, enc_index) = if share.enc_algo.is_some() {
        let max_index = if share.from_drive { MAX_DRIVE_INDEX } else { MAX_FILES_PER_SHARE };
        let index = req.index.filter(|i| (0..max_index).contains(i));
        match index {
            Some(i) if is_b64url(&req.name, 1500) => (req.name, Some(i)),
            _ => return Err(AppError::BadRequest("Fichier chiffré invalide.".into()).into()),
        }
    } else {
        let name = sanitize_filename(&req.name).ok_or_else(|| AppError::BadRequest("Nom de fichier invalide.".into()))?;
        (name, None)
    };
    if req.size < 0 {
        return Err(AppError::BadRequest("Taille invalide.".into()).into());
    }
    let (count, total): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM files WHERE share_id = ?")
            .bind(&share.id)
            .fetch_one(&state.db)
            .await?;
    if let Some(i) = enc_index {
        let taken: Option<i64> = sqlx::query_scalar("SELECT 1 FROM files WHERE share_id = ? AND enc_index = ?")
            .bind(&share.id)
            .bind(i)
            .fetch_optional(&state.db)
            .await?;
        if taken.is_some() {
            return Err(AppError::BadRequest("Index de fichier déjà utilisé.".into()).into());
        }
    }
    if !share.from_drive && count >= MAX_FILES_PER_SHARE {
        return Err(AppError::BadRequest(format!("{MAX_FILES_PER_SHARE} fichiers maximum par partage.")).into());
    }
    if let Some(max) = state.cfg.max_share_bytes.filter(|_| !share.from_drive)
        && (total + req.size) as u64 > max
    {
        return Err(AppError::BadRequest(format!(
            "Le partage dépasse la taille maximale ({}).",
            format_size(max as i64)
        ))
        .into());
    }

    if let Some(disk) = crate::disk::info(&state).await?
        && req.size as u64 > disk.usable
    {
        return Err(AppError::BadRequest(format!(
            "Espace disque insuffisant sur le serveur : il reste {} disponibles pour les envois.",
            disk.usable_text
        ))
        .into());
    }

    let fid = random_id(16);
    tokio::fs::create_dir_all(share_dir(&state, &share.id)).await?;
    tokio::fs::File::create(file_path(&state, &share.id, &fid)).await?;
    sqlx::query("INSERT INTO files (id, share_id, name, size, created_at, enc_index) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&fid)
        .bind(&share.id)
        .bind(&name)
        .bind(req.size)
        .bind(now())
        .bind(enc_index)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "id": fid })))
}

#[derive(Deserialize)]
pub struct ChunkQuery {
    offset: i64,
}

/// Appends one chunk at `offset`. The offset must equal what the server already
/// has, so an interrupted upload resumes from the 409 response's `uploaded`.
pub async fn api_upload_chunk(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((id, fid)): Path<(String, String)>,
    Query(q): Query<ChunkQuery>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    user.check_csrf_header(&headers)?;
    let share = draft_share(&state, &user, &id).await?;
    let (size, uploaded): (i64, i64) =
        sqlx::query_as("SELECT size, uploaded FROM files WHERE id = ? AND share_id = ?")
            .bind(&fid)
            .bind(&share.id)
            .fetch_optional(&state.db)
            .await?
            .ok_or(AppError::NotFound)?;
    if q.offset != uploaded {
        return Ok((StatusCode::CONFLICT, Json(json!({ "uploaded": uploaded }))).into_response());
    }

    // The space was checked when the file was announced; something else may
    // have filled the disk since.
    let remaining = (size - q.offset).max(0) as u64;
    if let Some(space) = crate::disk::space(&state.cfg.data_dir)
        && space.free < remaining
    {
        return Err(AppError::BadRequest(format!(
            "Le disque du serveur est plein ({} libres) : envoi interrompu.",
            format_size(space.free as i64)
        ))
        .into());
    }

    let path = file_path(&state, &share.id, &fid);
    let mut file = tokio::fs::OpenOptions::new().write(true).open(&path).await?;
    // Drop bytes left over from a chunk that failed half-way.
    file.set_len(q.offset as u64).await?;
    file.seek(SeekFrom::Start(q.offset as u64)).await?;

    let mut written: i64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AppError::BadRequest(format!("Envoi interrompu : {e}")))?;
        written += chunk.len() as i64;
        if q.offset + written > size {
            file.set_len(q.offset as u64).await?;
            return Err(AppError::BadRequest("Le fichier dépasse la taille annoncée.".into()).into());
        }
        file.write_all(&chunk).await?;
    }
    file.flush().await?;

    let new_uploaded = q.offset + written;
    let res = sqlx::query("UPDATE files SET uploaded = ? WHERE id = ? AND uploaded = ?")
        .bind(new_uploaded)
        .bind(&fid)
        .bind(q.offset)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        // Another request for the same file got there first.
        let current: i64 = sqlx::query_scalar("SELECT uploaded FROM files WHERE id = ?")
            .bind(&fid)
            .fetch_one(&state.db)
            .await?;
        return Ok((StatusCode::CONFLICT, Json(json!({ "uploaded": current }))).into_response());
    }
    Ok(Json(json!({ "uploaded": new_uploaded })).into_response())
}

pub async fn api_complete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    user.check_csrf_header(&headers)?;
    let share = draft_share(&state, &user, &id).await?;
    let (count, incomplete): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(uploaded <> size), 0) FROM files WHERE share_id = ?")
            .bind(&share.id)
            .fetch_one(&state.db)
            .await?;
    if count == 0 {
        return Err(AppError::BadRequest("Ajoutez au moins un fichier.".into()).into());
    }
    if incomplete > 0 {
        return Err(AppError::BadRequest("Certains fichiers ne sont pas entièrement envoyés.".into()).into());
    }
    sqlx::query("UPDATE shares SET completed = 1 WHERE id = ?")
        .bind(&share.id)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "url": format!("/s/{}", share.id) })))
}

// ---- Public side ----

fn unavailable() -> Response {
    render_with_status(
        StatusCode::GONE,
        &MessagePage {
            nav: Nav::default(),
            title: "Partage indisponible".into(),
            message: "Ce partage n'existe pas, a expiré ou a atteint sa limite de téléchargements.".into(),
        },
    )
}

/// Whether this visitor may see the files: no password, owner, or a valid unlock cookie.
async fn has_access(state: &AppState, share: &Share, user: &Option<User>, jar: &CookieJar) -> AppResult<bool> {
    if share.restricted {
        let Some(u) = user else { return Ok(false) };
        if u.id == share.owner_id {
            return Ok(true);
        }
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM share_recipients WHERE share_id = ? AND user_id = ?")
                .bind(&share.id)
                .bind(&u.id)
                .fetch_optional(&state.db)
                .await?;
        return Ok(found.is_some());
    }
    if share.password_hash.is_none() || user.as_ref().is_some_and(|u| u.id == share.owner_id) {
        return Ok(true);
    }
    let Some(token) = jar.get(&share.access_cookie()).map(|c| c.value().to_string()) else {
        return Ok(false);
    };
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM share_access WHERE token = ? AND share_id = ? AND expires_at > ?")
            .bind(token)
            .bind(&share.id)
            .bind(now())
            .fetch_optional(&state.db)
            .await?;
    Ok(found.is_some())
}

pub async fn public_page(
    State(state): State<AppState>,
    MaybeUser(user): MaybeUser,
    jar: CookieJar,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let nav = user.as_ref().map(Nav::from).unwrap_or_default();
    let Some(share) = load_share(&state, &id).await?.filter(Share::is_available) else {
        return Ok(unavailable());
    };
    if share.restricted && !has_access(&state, &share, &user, &jar).await? {
        return Ok(render(&MessagePage {
            nav,
            title: share.title(),
            message: "Partage réservé : seules les personnes invitées peuvent l'ouvrir.".into(),
        }));
    }
    if !has_access(&state, &share, &user, &jar).await? {
        return Ok(render(&PasswordPage { nav, title: share.title(), id: share.id, error: None }));
    }

    let files: Vec<(String, String, i64, Option<i64>)> =
        sqlx::query_as("SELECT id, name, size, enc_index FROM files WHERE share_id = ? ORDER BY enc_index, name")
            .bind(&share.id)
            .fetch_all(&state.db)
            .await?;
    let total: i64 = files.iter().map(|f| f.2).sum();
    let enc = match (&share.enc_algo, &share.enc_key_mode, &share.enc_check) {
        (Some(algo), Some(mode), Some(check)) => Some(PublicEnc {
            label: algo_label(algo).unwrap_or("?"),
            algo: algo.clone(),
            passphrase: mode == "passphrase",
            salt: share.enc_salt.clone().unwrap_or_default(),
            check: check.clone(),
        }),
        _ => None,
    };
    let is_owner = user.as_ref().is_some_and(|u| u.id == share.owner_id);
    Ok(render(&PublicPage {
        nav,
        share: PublicShare {
            title: share.title(),
            description: share.description.clone(),
            expires: share.expires_at.map(format_date),
            downloads_left: share.max_downloads.map(|m| m - share.download_count),
            total_size: format_size(total),
            id: share.id,
            enc,
        },
        files: files
            .into_iter()
            .map(|(id, name, size, index)| FileRow { id, name, size: format_size(size), bytes: size, index: index.unwrap_or(0) })
            .collect(),
        is_owner,
    }))
}

#[derive(Deserialize)]
pub struct UnlockForm {
    password: String,
}

pub async fn unlock(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    MaybeUser(user): MaybeUser,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(f): Form<UnlockForm>,
) -> AppResult<Response> {
    let nav = user.as_ref().map(Nav::from).unwrap_or_default();
    let Some(share) = load_share(&state, &id).await?.filter(Share::is_available) else {
        return Ok(unavailable());
    };
    let Some(hash) = share.password_hash.clone() else {
        return Ok(Redirect::to(&format!("/s/{}", share.id)).into_response());
    };
    let ip_key = format!("unlock-ip:{}:{}", state.cfg.client_ip(&headers, peer), share.id);
    let share_key = format!("unlock-share:{}", share.id);
    if let Err(wait) = state
        .limiter
        .check(&ip_key, &UNLOCK_PER_IP)
        .and_then(|_| state.limiter.check(&share_key, &UNLOCK_PER_SHARE))
    {
        tracing::warn!("déverrouillage bloqué ({ip_key})");
        let page = render(&PasswordPage { nav, title: share.title(), id: share.id, error: Some(blocked_message(wait)) });
        return Ok(too_many(page, wait));
    }
    if !verify_password(f.password, hash).await? {
        state.limiter.record_failure(&ip_key, &UNLOCK_PER_IP);
        state.limiter.record_failure(&share_key, &UNLOCK_PER_SHARE);
        tokio::time::sleep(Duration::from_millis(400)).await;
        return Ok(render_with_status(
            StatusCode::UNAUTHORIZED,
            &PasswordPage { nav, title: share.title(), id: share.id, error: Some("Mot de passe incorrect.".into()) },
        ));
    }

    state.limiter.reset(&ip_key);
    let token = random_id(43);
    sqlx::query("INSERT INTO share_access (token, share_id, expires_at) VALUES (?, ?, ?)")
        .bind(&token)
        .bind(&share.id)
        .bind(now() + ACCESS_HOURS * 3600)
        .execute(&state.db)
        .await?;
    let cookie = Cookie::build((share.access_cookie(), token))
        .path(format!("/s/{}", share.id))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cfg.secure_cookies)
        .max_age(cookie::time::Duration::hours(ACCESS_HOURS))
        .build();
    Ok((jar.add(cookie), Redirect::to(&format!("/s/{}", share.id))).into_response())
}

pub async fn download(
    State(state): State<AppState>,
    MaybeUser(user): MaybeUser,
    jar: CookieJar,
    Path((id, fid)): Path<(String, String)>,
) -> AppResult<Response> {
    let Some(share) = load_share(&state, &id).await?.filter(Share::is_available) else {
        return Ok(unavailable());
    };
    if !has_access(&state, &share, &user, &jar).await? {
        return Ok(Redirect::to(&format!("/s/{}", share.id)).into_response());
    }
    let (name, size): (String, i64) = sqlx::query_as("SELECT name, size FROM files WHERE id = ? AND share_id = ?")
        .bind(&fid)
        .bind(&share.id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    // The owner's own downloads don't count. For everyone else, take a download
    // atomically so concurrent requests cannot go past the limit.
    let is_owner = user.as_ref().is_some_and(|u| u.id == share.owner_id);
    if !is_owner {
        let res = sqlx::query(
            "UPDATE shares SET download_count = download_count + 1
             WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)",
        )
        .bind(&share.id)
        .execute(&state.db)
        .await?;
        if res.rows_affected() == 0 {
            return Ok(unavailable());
        }
    }

    // Encrypted files are fetched and decrypted by the page; the stored name is ciphertext.
    let name = if share.enc_algo.is_some() { format!("{fid}.chiffre") } else { name };
    let file = tokio::fs::File::open(file_path(&state, &share.id, &fid)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
            (header::CONTENT_DISPOSITION, content_disposition(&name)),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response())
}

// ---- Background cleanup ----

/// Deletes from disk whatever no longer belongs to a share or a file in the
/// database: leftovers of a deletion that failed half-way, or of a crash.
/// Recent entries are left alone, in case a share is being created right now.
async fn remove_orphans(state: &AppState) -> AppResult<()> {
    use std::collections::HashSet;
    let shares: HashSet<String> = sqlx::query_scalar("SELECT id FROM shares").fetch_all(&state.db).await?.into_iter().collect();
    let files: HashSet<String> = sqlx::query_scalar("SELECT id FROM files").fetch_all(&state.db).await?.into_iter().collect();
    let recent = |meta: &std::fs::Metadata| {
        meta.modified().ok().and_then(|m| m.elapsed().ok()).is_none_or(|age| age < Duration::from_secs(3600))
    };

    let mut dirs = match tokio::fs::read_dir(state.cfg.uploads_dir()).await {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut removed = 0u32;
    while let Some(entry) = dirs.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata().await?;
        if !shares.contains(&name) {
            if recent(&meta) {
                continue;
            }
            let res = if meta.is_dir() {
                tokio::fs::remove_dir_all(entry.path()).await
            } else {
                tokio::fs::remove_file(entry.path()).await
            };
            match res {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!("suppression de {} impossible : {e}", entry.path().display()),
            }
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let mut inner = tokio::fs::read_dir(entry.path()).await?;
        while let Some(f) = inner.next_entry().await? {
            let fname = f.file_name().to_string_lossy().into_owned();
            if files.contains(&fname) || recent(&f.metadata().await?) {
                continue;
            }
            match tokio::fs::remove_file(f.path()).await {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!("suppression de {} impossible : {e}", f.path().display()),
            }
        }
    }
    if removed > 0 {
        tracing::info!("nettoyage : {removed} fichier(s) ou dossier(s) orphelin(s) supprimé(s) du disque");
    }
    Ok(())
}

pub async fn cleanup_loop(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(600));
    loop {
        tick.tick().await;
        if let Err(e) = cleanup(&state).await {
            tracing::error!("nettoyage : {e:?}");
        }
    }
}

/// Removes expired, exhausted and abandoned shares, and stale sessions.
pub async fn cleanup(state: &AppState) -> AppResult<()> {
    let t = now();
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM shares
         WHERE (expires_at IS NOT NULL AND expires_at <= ?)
            OR (max_downloads IS NOT NULL AND download_count >= max_downloads)
            OR (completed = 0 AND created_at <= ?)",
    )
    .bind(t)
    .bind(t - DRAFT_TTL_SECS)
    .fetch_all(&state.db)
    .await?;
    if !ids.is_empty() {
        tracing::info!("nettoyage : suppression de {} partage(s)", ids.len());
    }
    delete_shares(state, &ids).await?;
    remove_orphans(state).await?;
    state.limiter.prune();
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?").bind(t).execute(&state.db).await?;
    sqlx::query("DELETE FROM share_access WHERE expires_at <= ?").bind(t).execute(&state.db).await?;
    Ok(())
}
