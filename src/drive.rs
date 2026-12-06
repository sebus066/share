//! Cloud personnel : dossiers, fichiers et historique des versions.
//!
//! Le serveur ne reçoit que du texte chiffré (noms et contenus). Le navigateur
//! déchiffre tout avec la clé du cloud, dérivée de la phrase secrète.
//! Chaque envoi d'un fichier crée une nouvelle version ; les anciennes restent
//! jusqu'à ce qu'on les supprime.
//!
//! Chaque chiffrement reçoit un index unique, attribué par le serveur
//! (`POST /api/drive/index`). Deux chiffrements ne partagent donc jamais un
//! nonce avec la même clé.

use std::path::PathBuf;

use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    auth::{AuthUser, User},
    error::{ApiResult, AppError, AppResult},
    shares::algo_label,
    util::{format_size, is_b64url, now, random_id},
    views::{DrivePage, Nav, render},
};

/// Longueur maximale d'un nom chiffré (base64url).
const MAX_NAME: usize = 2000;
/// Longueur maximale d'un contrôle ou d'une clé enveloppée (base64url).
const MAX_BLOB: usize = 512;
/// Index réservé par le partage (voir crypto.js) : jamais attribué ici.
const MAX_INDEX: i64 = 0xFFFF_FFFE;

/// `GET /cloud` : the page. Everything it shows is decrypted by `drive.js`.
pub async fn page(AuthUser(user): AuthUser) -> Response {
    render(&DrivePage { nav: Nav::from(&user) })
}

fn bad(message: &str) -> AppError {
    AppError::BadRequest(message.into())
}

fn version_path(state: &AppState, version_id: &str) -> PathBuf {
    state.cfg.data_dir.join("drive").join(version_id)
}

fn check_name(name: &str) -> AppResult<()> {
    if is_b64url(name, MAX_NAME) { Ok(()) } else { Err(bad("Nom chiffré invalide.")) }
}

fn check_index(index: i64) -> AppResult<()> {
    if (0..=MAX_INDEX).contains(&index) { Ok(()) } else { Err(bad("Index de chiffrement invalide.")) }
}

/// The folder must exist and belong to `user`. `None` means the root.
async fn check_folder(state: &AppState, user: &User, folder: Option<&str>) -> AppResult<()> {
    let Some(id) = folder else { return Ok(()) };
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM drive_folders WHERE id = ? AND owner_id = ?")
        .bind(id)
        .bind(&user.id)
        .fetch_optional(&state.db)
        .await?;
    found.map(|_| ()).ok_or(AppError::NotFound)
}

/// The file must exist and belong to `user`.
async fn check_file(state: &AppState, user: &User, file_id: &str) -> AppResult<()> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM drive_files WHERE id = ? AND owner_id = ?")
        .bind(file_id)
        .bind(&user.id)
        .fetch_optional(&state.db)
        .await?;
    found.map(|_| ()).ok_or(AppError::NotFound)
}

/// (file id, encrypted size, uploaded bytes, complete) of a version the user owns.
async fn owned_version(state: &AppState, user: &User, version_id: &str) -> AppResult<(String, i64, i64, bool)> {
    sqlx::query_as::<_, (String, i64, i64, i64)>(
        "SELECT v.file_id, v.size, v.uploaded, v.complete FROM drive_versions v
         JOIN drive_files f ON f.id = v.file_id WHERE v.id = ? AND f.owner_id = ?",
    )
    .bind(version_id)
    .bind(&user.id)
    .fetch_optional(&state.db)
    .await?
    .map(|(file, size, uploaded, complete)| (file, size, uploaded, complete != 0))
    .ok_or(AppError::NotFound)
}

/// Bytes the user already uses (every version counts, including unfinished ones).
async fn used_bytes(state: &AppState, user: &User) -> AppResult<i64> {
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(v.size), 0) FROM drive_versions v
         JOIN drive_files f ON f.id = v.file_id WHERE f.owner_id = ?",
    )
    .bind(&user.id)
    .fetch_one(&state.db)
    .await?;
    Ok(used)
}

/// Refuses a new version that exceeds the user's quota or the free disk space.
async fn check_room(state: &AppState, user: &User, size: i64) -> AppResult<()> {
    let quota: Option<i64> = sqlx::query_scalar("SELECT quota_bytes FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&state.db)
        .await?;
    if let Some(quota) = quota
        && used_bytes(state, user).await? + size > quota
    {
        return Err(bad(&format!("Quota dépassé : {} maximum pour votre espace.", format_size(quota))));
    }
    if let Some(disk) = crate::disk::info(state).await?
        && size as u64 > disk.usable
    {
        return Err(bad(&format!(
            "Espace disque insuffisant sur le serveur : il reste {} disponibles pour les envois.",
            disk.usable_text
        )));
    }
    Ok(())
}

// ---- Clé du cloud ----

/// `GET /api/drive/keys` : the wrapped key material, or `configured: false`.
pub async fn api_keys_get(State(state): State<AppState>, AuthUser(user): AuthUser) -> ApiResult<Json<Value>> {
    type Row = (String, String, String, String, String, String, Option<String>, Option<String>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT algo, salt, check_value, wrapped_key, recovery_salt, recovery_wrapped, pub_key, priv_wrapped
         FROM drive_keys WHERE user_id = ?",
    )
    .bind(&user.id)
    .fetch_optional(&state.db)
    .await?;
    Ok(Json(match row {
        None => json!({ "configured": false }),
        Some((algo, salt, check, wrapped, recovery_salt, recovery_wrapped, pub_key, priv_wrapped)) => json!({
            "configured": true,
            "algo": algo,
            "salt": salt,
            "check": check,
            "wrapped_key": wrapped,
            "recovery_salt": recovery_salt,
            "recovery_wrapped": recovery_wrapped,
            "pub_key": pub_key,
            "priv_wrapped": priv_wrapped,
        }),
    }))
}

#[derive(Deserialize)]
pub struct KeySetup {
    algo: String,
    salt: String,
    check: String,
    wrapped_key: String,
    recovery_salt: String,
    recovery_wrapped: String,
}

/// `POST /api/drive/keys` : created once. The browser makes the key and wraps
/// it with the passphrase and with the recovery phrase; the server keeps only
/// the wrapped copies.
pub async fn api_keys_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<KeySetup>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if algo_label(&req.algo).is_none() {
        return Err(bad("Algorithme de chiffrement inconnu.").into());
    }
    for field in [&req.salt, &req.check, &req.wrapped_key, &req.recovery_salt, &req.recovery_wrapped] {
        if !is_b64url(field, MAX_BLOB) {
            return Err(bad("Clé du cloud invalide.").into());
        }
    }
    let res = sqlx::query(
        "INSERT OR IGNORE INTO drive_keys
         (user_id, algo, salt, check_value, wrapped_key, recovery_salt, recovery_wrapped, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&user.id)
    .bind(&req.algo)
    .bind(&req.salt)
    .bind(&req.check)
    .bind(&req.wrapped_key)
    .bind(&req.recovery_salt)
    .bind(&req.recovery_wrapped)
    .bind(now())
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(bad("Le cloud est déjà configuré.").into());
    }
    Ok(Json(json!({ "configured": true })))
}

/// `POST /api/drive/index` : the next unused encryption index for this user.
pub async fn api_index(State(state): State<AppState>, AuthUser(user): AuthUser, headers: HeaderMap) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let index: Option<i64> = sqlx::query_scalar(
        "UPDATE drive_keys SET next_index = next_index + 1 WHERE user_id = ? RETURNING next_index - 1",
    )
    .bind(&user.id)
    .fetch_optional(&state.db)
    .await?;
    let index = index.ok_or_else(|| bad("Configurez d'abord le cloud."))?;
    if index > MAX_INDEX {
        return Err(bad("Plus d'index de chiffrement disponibles.").into());
    }
    Ok(Json(json!({ "index": index })))
}

// ---- Dossiers et listing ----

#[derive(Deserialize)]
pub struct ListQuery {
    /// Folder id, or absent for the root.
    folder: Option<String>,
}

/// `GET /api/drive/list?folder=` : sub-folders and files of a folder, with the
/// current version of each file and the quota.
pub async fn api_list(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    check_folder(&state, &user, q.folder.as_deref()).await?;
    let folders: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT id, name, name_index, created_at FROM drive_folders
         WHERE owner_id = ? AND parent_id IS ?",
    )
    .bind(&user.id)
    .bind(&q.folder)
    .fetch_all(&state.db)
    .await?;
    // The current version is the newest complete one.
    let files: Vec<(String, String, i64, i64, Option<String>, Option<i64>, Option<i64>, i64)> = sqlx::query_as(
        "SELECT f.id, f.name, f.name_index, f.created_at,
                (SELECT v.id FROM drive_versions v WHERE v.file_id = f.id AND v.complete = 1
                 ORDER BY v.rowid DESC LIMIT 1),
                (SELECT v.size FROM drive_versions v WHERE v.file_id = f.id AND v.complete = 1
                 ORDER BY v.rowid DESC LIMIT 1),
                (SELECT v.enc_index FROM drive_versions v WHERE v.file_id = f.id AND v.complete = 1
                 ORDER BY v.rowid DESC LIMIT 1),
                (SELECT COUNT(*) FROM drive_versions v WHERE v.file_id = f.id AND v.complete = 1)
         FROM drive_files f WHERE f.owner_id = ? AND f.folder_id IS ?",
    )
    .bind(&user.id)
    .bind(&q.folder)
    .fetch_all(&state.db)
    .await?;
    let quota: Option<i64> = sqlx::query_scalar("SELECT quota_bytes FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(json!({
        "folders": folders.into_iter().map(|(id, name, name_index, created_at)| json!({
            "id": id, "name": name, "name_index": name_index, "created_at": created_at,
        })).collect::<Vec<_>>(),
        "files": files.into_iter().map(|(id, name, name_index, created_at, version, size, enc_index, versions)| json!({
            "id": id, "name": name, "name_index": name_index, "created_at": created_at,
            "version": version, "size": size, "enc_index": enc_index, "versions": versions,
        })).collect::<Vec<_>>(),
        "used": used_bytes(&state, &user).await?,
        "quota": quota,
    })))
}

#[derive(Deserialize)]
pub struct NewFolder {
    parent: Option<String>,
    name: String,
    name_index: i64,
}

/// `POST /api/drive/folders`
pub async fn api_folder_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<NewFolder>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_name(&req.name)?;
    check_index(req.name_index)?;
    check_folder(&state, &user, req.parent.as_deref()).await?;
    let id = random_id(16);
    sqlx::query(
        "INSERT INTO drive_folders (id, owner_id, parent_id, name, name_index, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&user.id)
    .bind(&req.parent)
    .bind(&req.name)
    .bind(req.name_index)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
pub struct UpdateFolder {
    /// New encrypted name and its index, if renaming.
    name: Option<String>,
    name_index: Option<i64>,
    /// New parent (`null` = root), if moving. Absent = don't move.
    parent: Option<Option<String>>,
}

/// `POST /api/drive/folders/{id}/update` : rename and/or move.
pub async fn api_folder_update(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateFolder>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_folder(&state, &user, Some(&id)).await?;
    if let Some(name) = &req.name {
        let index = req.name_index.ok_or_else(|| bad("Index du nom manquant."))?;
        check_name(name)?;
        check_index(index)?;
        sqlx::query("UPDATE drive_folders SET name = ?, name_index = ? WHERE id = ? AND owner_id = ?")
            .bind(name)
            .bind(index)
            .bind(&id)
            .bind(&user.id)
            .execute(&state.db)
            .await?;
    }
    if let Some(parent) = &req.parent {
        check_folder(&state, &user, parent.as_deref()).await?;
        // A folder cannot move into itself or into one of its own sub-folders.
        if let Some(parent) = parent {
            let inside: Option<i64> = sqlx::query_scalar(
                "WITH RECURSIVE sub(id) AS (
                    SELECT id FROM drive_folders WHERE id = ?
                    UNION ALL SELECT f.id FROM drive_folders f JOIN sub ON f.parent_id = sub.id)
                 SELECT 1 FROM sub WHERE id = ?",
            )
            .bind(&id)
            .bind(parent)
            .fetch_optional(&state.db)
            .await?;
            if inside.is_some() {
                return Err(bad("Impossible de déplacer un dossier dans lui-même.").into());
            }
        }
        sqlx::query("UPDATE drive_folders SET parent_id = ? WHERE id = ? AND owner_id = ?")
            .bind(parent)
            .bind(&id)
            .bind(&user.id)
            .execute(&state.db)
            .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

/// Removes the files on disk for the given version ids.
async fn remove_versions_on_disk(state: &AppState, version_ids: &[String]) {
    for vid in version_ids {
        // A file already gone is fine; the row is deleted either way.
        let _ = tokio::fs::remove_file(version_path(state, vid)).await;
    }
}

/// `POST /api/drive/folders/{id}/delete` : deletes the folder, its sub-folders,
/// their files and every version, on disk too.
pub async fn api_folder_delete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_folder(&state, &user, Some(&id)).await?;
    let versions: Vec<(String,)> = sqlx::query_as(
        "WITH RECURSIVE sub(id) AS (
            SELECT id FROM drive_folders WHERE id = ?
            UNION ALL SELECT f.id FROM drive_folders f JOIN sub ON f.parent_id = sub.id)
         SELECT v.id FROM drive_versions v JOIN drive_files f ON f.id = v.file_id
         WHERE f.folder_id IN (SELECT id FROM sub)",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    let ids: Vec<String> = versions.into_iter().map(|(v,)| v).collect();
    remove_versions_on_disk(&state, &ids).await;
    sqlx::query("DELETE FROM drive_folders WHERE id = ? AND owner_id = ?")
        .bind(&id)
        .bind(&user.id)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "ok": true, "versions_removed": ids.len() })))
}

// ---- Fichiers et versions ----

#[derive(Deserialize)]
pub struct NewFile {
    folder: Option<String>,
    name: String,
    name_index: i64,
    enc_index: i64,
    /// Encrypted size, as stored on disk.
    size: i64,
}

/// `POST /api/drive/files` : creates a file and its first version. Returns the
/// version id to upload the chunks to.
pub async fn api_file_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<NewFile>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_name(&req.name)?;
    check_index(req.name_index)?;
    check_index(req.enc_index)?;
    if req.size < 0 {
        return Err(bad("Taille invalide.").into());
    }
    check_folder(&state, &user, req.folder.as_deref()).await?;
    check_room(&state, &user, req.size).await?;
    let file_id = random_id(16);
    let version_id = random_id(16);
    sqlx::query(
        "INSERT INTO drive_files (id, owner_id, folder_id, name, name_index, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&file_id)
    .bind(&user.id)
    .bind(&req.folder)
    .bind(&req.name)
    .bind(req.name_index)
    .bind(now())
    .execute(&state.db)
    .await?;
    create_version_row(&state, &version_id, &file_id, req.size, req.enc_index).await?;
    Ok(Json(json!({ "file_id": file_id, "version_id": version_id })))
}

async fn create_version_row(
    state: &AppState,
    version_id: &str,
    file_id: &str,
    size: i64,
    enc_index: i64,
) -> AppResult<()> {
    tokio::fs::create_dir_all(state.cfg.data_dir.join("drive")).await?;
    tokio::fs::File::create(version_path(state, version_id)).await?;
    sqlx::query("INSERT INTO drive_versions (id, file_id, size, enc_index, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(version_id)
        .bind(file_id)
        .bind(size)
        .bind(enc_index)
        .bind(now())
        .execute(&state.db)
        .await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct NewVersion {
    size: i64,
    enc_index: i64,
}

/// `POST /api/drive/files/{id}/versions` : uploads a new version of a file. The
/// previous versions stay in the history.
pub async fn api_version_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<NewVersion>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_file(&state, &user, &id).await?;
    check_index(req.enc_index)?;
    if req.size < 0 {
        return Err(bad("Taille invalide.").into());
    }
    check_room(&state, &user, req.size).await?;
    let version_id = random_id(16);
    create_version_row(&state, &version_id, &id, req.size, req.enc_index).await?;
    Ok(Json(json!({ "version_id": version_id })))
}

#[derive(Deserialize)]
pub struct ChunkQuery {
    offset: i64,
}

/// `PUT /api/drive/versions/{vid}?offset=` : appends one chunk. Same rules as the
/// share upload: the offset must match what the server has, so an interrupted
/// upload resumes from the `uploaded` value in the 409 response.
pub async fn api_version_chunk(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(vid): Path<String>,
    Query(q): Query<ChunkQuery>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    user.check_csrf_header(&headers)?;
    let (_, size, uploaded, complete) = owned_version(&state, &user, &vid).await?;
    if complete {
        return Err(bad("Cette version est déjà complète.").into());
    }
    if q.offset != uploaded {
        return Ok((StatusCode::CONFLICT, Json(json!({ "uploaded": uploaded }))).into_response());
    }
    let remaining = (size - q.offset).max(0) as u64;
    if let Some(space) = crate::disk::space(&state.cfg.data_dir)
        && space.free < remaining
    {
        return Err(bad("Le disque du serveur est plein : envoi interrompu.").into());
    }

    let path = version_path(&state, &vid);
    let mut file = tokio::fs::OpenOptions::new().write(true).open(&path).await?;
    // Drop bytes left over from a chunk that failed half-way.
    file.set_len(q.offset as u64).await?;
    file.seek(std::io::SeekFrom::Start(q.offset as u64)).await?;

    let mut written: i64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| bad(&format!("Envoi interrompu : {e}")))?;
        written += chunk.len() as i64;
        if q.offset + written > size {
            file.set_len(q.offset as u64).await?;
            return Err(bad("Le fichier dépasse la taille annoncée.").into());
        }
        file.write_all(&chunk).await?;
    }
    file.flush().await?;

    let new_uploaded = q.offset + written;
    let res = sqlx::query("UPDATE drive_versions SET uploaded = ? WHERE id = ? AND uploaded = ?")
        .bind(new_uploaded)
        .bind(&vid)
        .bind(q.offset)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        let current: i64 = sqlx::query_scalar("SELECT uploaded FROM drive_versions WHERE id = ?")
            .bind(&vid)
            .fetch_one(&state.db)
            .await?;
        return Ok((StatusCode::CONFLICT, Json(json!({ "uploaded": current }))).into_response());
    }
    Ok(Json(json!({ "uploaded": new_uploaded })).into_response())
}

/// `POST /api/drive/versions/{vid}/complete` : marks the version as the current
/// one once every byte is there.
pub async fn api_version_complete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(vid): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let (_, size, uploaded, complete) = owned_version(&state, &user, &vid).await?;
    if complete {
        return Ok(Json(json!({ "ok": true })));
    }
    if uploaded != size {
        return Err(bad("Envoi incomplet.").into());
    }
    sqlx::query("UPDATE drive_versions SET complete = 1 WHERE id = ?")
        .bind(&vid)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

/// `GET /api/drive/versions/{vid}` : the encrypted bytes of one version.
pub async fn api_version_download(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(vid): Path<String>,
) -> ApiResult<Response> {
    let (_, size, _, complete) = owned_version(&state, &user, &vid).await?;
    if !complete {
        return Err(AppError::NotFound.into());
    }
    let file = tokio::fs::File::open(version_path(&state, &vid)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
            (header::CONTENT_DISPOSITION, "attachment".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response())
}

/// `GET /api/drive/files/{id}/versions` : the history, newest first.
pub async fn api_versions_list(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    check_file(&state, &user, &id).await?;
    let rows: Vec<(String, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT id, size, enc_index, uploaded, complete, created_at FROM drive_versions
         WHERE file_id = ? ORDER BY rowid DESC",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(vid, size, enc_index, uploaded, complete, created_at)| json!({
            "id": vid, "size": size, "enc_index": enc_index, "uploaded": uploaded,
            "complete": complete != 0, "created_at": created_at,
        }))
        .collect::<Vec<_>>())))
}

/// `POST /api/drive/versions/{vid}/delete` : removes one version from the
/// history. If it was the last one, the file goes too.
pub async fn api_version_delete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(vid): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let (file_id, _, _, _) = owned_version(&state, &user, &vid).await?;
    remove_versions_on_disk(&state, std::slice::from_ref(&vid)).await;
    sqlx::query("DELETE FROM drive_versions WHERE id = ?").bind(&vid).execute(&state.db).await?;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM drive_versions WHERE file_id = ?")
        .bind(&file_id)
        .fetch_one(&state.db)
        .await?;
    if left == 0 {
        sqlx::query("DELETE FROM drive_files WHERE id = ?").bind(&file_id).execute(&state.db).await?;
    }
    Ok(Json(json!({ "ok": true, "file_removed": left == 0 })))
}

#[derive(Deserialize)]
pub struct UpdateFile {
    name: Option<String>,
    name_index: Option<i64>,
    folder: Option<Option<String>>,
}

/// `POST /api/drive/files/{id}/update` : rename and/or move a file.
pub async fn api_file_update(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateFile>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_file(&state, &user, &id).await?;
    if let Some(name) = &req.name {
        let index = req.name_index.ok_or_else(|| bad("Index du nom manquant."))?;
        check_name(name)?;
        check_index(index)?;
        sqlx::query("UPDATE drive_files SET name = ?, name_index = ? WHERE id = ?")
            .bind(name)
            .bind(index)
            .bind(&id)
            .execute(&state.db)
            .await?;
    }
    if let Some(folder) = &req.folder {
        check_folder(&state, &user, folder.as_deref()).await?;
        sqlx::query("UPDATE drive_files SET folder_id = ? WHERE id = ?")
            .bind(folder)
            .bind(&id)
            .execute(&state.db)
            .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

/// `POST /api/drive/files/{id}/delete` : removes the file and its whole history.
pub async fn api_file_delete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    check_file(&state, &user, &id).await?;
    let versions: Vec<(String,)> = sqlx::query_as("SELECT id FROM drive_versions WHERE file_id = ?")
        .bind(&id)
        .fetch_all(&state.db)
        .await?;
    let ids: Vec<String> = versions.into_iter().map(|(v,)| v).collect();
    remove_versions_on_disk(&state, &ids).await;
    sqlx::query("DELETE FROM drive_files WHERE id = ?").bind(&id).execute(&state.db).await?;
    Ok(Json(json!({ "ok": true, "versions_removed": ids.len() })))
}

/// `GET /api/drive/folders/tree` : every folder of the user, to choose a
/// destination when moving something. Names are still encrypted.
pub async fn api_folders_tree(State(state): State<AppState>, AuthUser(user): AuthUser) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, String, i64, Option<String>)> = sqlx::query_as(
        "SELECT id, name, name_index, parent_id FROM drive_folders WHERE owner_id = ?",
    )
    .bind(&user.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(id, name, name_index, parent)| json!({
            "id": id, "name": name, "name_index": name_index, "parent": parent,
        }))
        .collect::<Vec<_>>())))
}

#[derive(Deserialize)]
pub struct NewPassphrase {
    salt: String,
    wrapped_key: String,
}

/// `POST /api/drive/keys/passphrase` : the browser re-wraps the same cloud key
/// with a new passphrase. The recovery phrase and the files are unchanged.
pub async fn api_passphrase_change(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<NewPassphrase>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if !is_b64url(&req.salt, MAX_BLOB) || !is_b64url(&req.wrapped_key, MAX_BLOB) {
        return Err(bad("Clé du cloud invalide.").into());
    }
    let res = sqlx::query("UPDATE drive_keys SET salt = ?, wrapped_key = ? WHERE user_id = ?")
        .bind(&req.salt)
        .bind(&req.wrapped_key)
        .bind(&user.id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(bad("Configurez d'abord le cloud.").into());
    }
    Ok(Json(json!({ "ok": true })))
}

// ---- Partage avec d'autres comptes ----
//
// Chaque compte a une paire de clés ECDH (P-256). La clé publique est visible
// des comptes connectés ; la clé privée n'est stockée que scellée avec la clé
// du cloud. Pour partager, le navigateur de l'expéditeur enveloppe la clé du
// partage pour chaque destinataire, avec un secret ECDH partagé.

#[derive(Deserialize)]
pub struct KeyPairSetup {
    pub_key: String,
    priv_wrapped: String,
}

/// `POST /api/drive/keypair` : created once, when the cloud is first used for sharing.
pub async fn api_keypair_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<KeyPairSetup>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if !is_b64url(&req.pub_key, MAX_BLOB) || !is_b64url(&req.priv_wrapped, MAX_BLOB) {
        return Err(bad("Clé de partage invalide.").into());
    }
    let res = sqlx::query("UPDATE drive_keys SET pub_key = ?, priv_wrapped = ? WHERE user_id = ? AND pub_key IS NULL")
        .bind(&req.pub_key)
        .bind(&req.priv_wrapped)
        .bind(&user.id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(bad("Clé de partage déjà créée ou cloud non configuré.").into());
    }
    Ok(Json(json!({ "ok": true })))
}

/// `GET /api/drive/users/{username}/pubkey` : the public key of an account that
/// has enabled sharing. Only signed-in users can ask.
pub async fn api_pubkey(
    State(state): State<AppState>,
    AuthUser(_): AuthUser,
    Path(username): Path<String>,
) -> ApiResult<Json<Value>> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT u.username, k.pub_key FROM users u
         JOIN drive_keys k ON k.user_id = u.id
         WHERE u.username = ? COLLATE NOCASE",
    )
    .bind(&username)
    .fetch_optional(&state.db)
    .await?;
    match row {
        Some((name, Some(pub_key))) => Ok(Json(json!({ "username": name, "pub_key": pub_key }))),
        _ => Err(AppError::NotFound.into()),
    }
}

#[derive(Deserialize)]
pub struct RecipientReq {
    username: String,
    /// The share key, wrapped for this recipient (base64url).
    wrapped_key: String,
}

#[derive(Deserialize)]
pub struct RecipientsReq {
    recipients: Vec<RecipientReq>,
}

const MAX_RECIPIENTS: usize = 50;

/// `POST /api/drive/shares/{id}/recipients` : the owner of a restricted share
/// names the accounts allowed to open it. Adding again replaces the wrapped key.
pub async fn api_recipients_set(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RecipientsReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if req.recipients.is_empty() || req.recipients.len() > MAX_RECIPIENTS {
        return Err(bad("Nombre de destinataires invalide.").into());
    }
    let owned: Option<i64> = sqlx::query_scalar("SELECT 1 FROM shares WHERE id = ? AND owner_id = ? AND restricted = 1")
        .bind(&id)
        .bind(&user.id)
        .fetch_optional(&state.db)
        .await?;
    if owned.is_none() {
        return Err(AppError::NotFound.into());
    }
    let mut tx = state.db.begin().await?;
    for r in &req.recipients {
        if !is_b64url(&r.wrapped_key, MAX_BLOB) {
            return Err(bad("Clé du partage invalide.").into());
        }
        let found: Option<String> = sqlx::query_scalar(
            "SELECT u.id FROM users u JOIN drive_keys k ON k.user_id = u.id
             WHERE u.username = ? COLLATE NOCASE AND k.pub_key IS NOT NULL",
        )
        .bind(&r.username)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(recipient_id) = found else {
            return Err(bad(&format!("Destinataire inconnu ou sans clé de partage : {}", r.username)).into());
        };
        sqlx::query(
            "INSERT OR REPLACE INTO share_recipients (share_id, user_id, sender_id, wrapped_key, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&recipient_id)
        .bind(&user.id)
        .bind(&r.wrapped_key)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        // Si ce compte venait d'une invitation, sa clé est maintenant enveloppée : le partage en attente est clos.
        sqlx::query(
            "DELETE FROM pending_shares WHERE share_id = ? AND sender_id = ?
             AND invite_id IN (SELECT id FROM invitations WHERE user_id = ?)",
        )
        .bind(&id)
        .bind(&user.id)
        .bind(&recipient_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "count": req.recipients.len() })))
}

/// `GET /api/drive/shared` : shares other accounts sent to the signed-in user.
pub async fn api_shared(State(state): State<AppState>, AuthUser(user): AuthUser) -> ApiResult<Json<Value>> {
    type Row = (String, Option<String>, String, Option<String>, String, Option<String>, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.enc_algo, r.wrapped_key, s.enc_check, u.username, k.pub_key, r.created_at
         FROM share_recipients r
         JOIN shares s ON s.id = r.share_id
         JOIN users u ON u.id = r.sender_id
         LEFT JOIN drive_keys k ON k.user_id = r.sender_id
         WHERE r.user_id = ? AND s.completed = 1
           AND (s.expires_at IS NULL OR s.expires_at > ?)
           AND (s.max_downloads IS NULL OR s.download_count < s.max_downloads)
         ORDER BY r.created_at DESC",
    )
    .bind(&user.id)
    .bind(now())
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (share_id, algo, wrapped_key, check, sender, sender_pub, created_at) in rows {
        let files: Vec<(String, String, i64, Option<i64>)> =
            sqlx::query_as("SELECT id, name, size, enc_index FROM files WHERE share_id = ? ORDER BY enc_index, name")
                .bind(&share_id)
                .fetch_all(&state.db)
                .await?;
        out.push(json!({
            "share_id": share_id,
            "algo": algo,
            "wrapped_key": wrapped_key,
            "check": check,
            "sender": sender,
            "sender_pub": sender_pub,
            "created_at": created_at,
            "files": files
                .into_iter()
                .map(|(id, name, size, index)| json!({ "id": id, "name": name, "size": size, "index": index.unwrap_or(0) }))
                .collect::<Vec<_>>(),
        }));
    }
    Ok(Json(json!(out)))
}
