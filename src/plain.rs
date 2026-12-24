//! Cloud partagé : fichiers en clair, séparés du cloud chiffré.
//!
//! Ici le serveur lit et écrit les fichiers. Les droits sont tenus dans la base :
//! le propriétaire d'un dossier choisit, pour chaque personne invitée, « read »
//! (lecture) ou « write » (modification). Une personne sans compte reçoit une
//! invitation par e-mail ; son accès apparaît dès qu'elle a créé son compte.

use std::path::PathBuf;

use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    views::{Nav, PlainPage, render},
    auth::{AuthUser, User, valid_email},
    error::{ApiResult, AppError, AppResult},
    invites::{DAILY_LIMIT, INVITE_SECONDS},
    reset::digest,
    util::{content_disposition, format_size, hash_password, now, random_id, sanitize_filename},
};

const MAX_NAME: usize = 255;

/// `GET /cloud-partage` : la page (tout le contenu est chargé par `plain.js`).
pub async fn page(State(state): State<AppState>, AuthUser(user): AuthUser) -> AppResult<Response> {
    Ok(render(&PlainPage { nav: Nav::from(&user), disk: crate::disk::plain_info(&state, None).await? }))
}

fn bad(message: &str) -> AppError {
    AppError::BadRequest(message.into())
}

fn disk_full(usable: u64) -> AppError {
    AppError::BadRequest(format!(
        "Espace disque insuffisant pour le Cloud partagé : il reste {} disponibles.",
        format_size(usable as i64)
    ))
}

fn file_path(state: &AppState, disk: Option<&str>, id: &str) -> PathBuf {
    state.cfg.plain_dir(disk).join(id)
}

/// Refuse d'agir sur un disque externe débranché.
fn check_disk(state: &AppState, disk: Option<&str>) -> AppResult<()> {
    match disk {
        Some(name) if !crate::disk::connected(state, name) => {
            Err(AppError::BadRequest(format!("Le disque externe « {name} » est débranché.")))
        }
        _ => Ok(()),
    }
}

async fn folder_disk(state: &AppState, folder: &str) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar("SELECT disk FROM plain_folders WHERE id = ?").bind(folder).fetch_one(&state.db).await?)
}

async fn file_disk(state: &AppState, file: &str) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar("SELECT disk FROM plain_files WHERE id = ?").bind(file).fetch_one(&state.db).await?)
}

/// Chaque disque branché apparaît chez l'administrateur comme un dossier racine,
/// qu'il peut partager comme les autres.
async fn ensure_disk_folders(state: &AppState, user: &User) -> AppResult<()> {
    if !user.is_admin {
        return Ok(());
    }
    for name in crate::disk::external(state) {
        sqlx::query(
            "INSERT INTO plain_folders (id, owner_id, parent_id, name, created_at, disk) VALUES (?, ?, NULL, ?, ?, ?)
             ON CONFLICT DO NOTHING",
        )
        .bind(random_id(16))
        .bind(&user.id)
        .bind(&name)
        .bind(now())
        .bind(&name)
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

/// `GET /api/plain/disk[?folder=ID]` : espace du disque où se trouve ce dossier.
pub async fn api_disk(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Option<crate::disk::DiskInfo>>> {
    let disk = match &q.folder {
        Some(folder) => {
            role_on(&state, &user, folder).await?.ok_or(AppError::NotFound)?;
            folder_disk(&state, folder).await?
        }
        None => None,
    };
    Ok(Json(crate::disk::plain_info(&state, disk.as_deref()).await?))
}

/// Efface les fichiers d'un compte, avant la suppression de ses lignes en base.
pub async fn remove_user_files(state: &AppState, uid: &str) -> AppResult<()> {
    let files: Vec<(String, Option<String>)> = sqlx::query_as("SELECT id, disk FROM plain_files WHERE owner_id = ?")
        .bind(uid)
        .fetch_all(&state.db)
        .await?;
    for (id, disk) in files {
        let _ = tokio::fs::remove_file(file_path(state, disk.as_deref(), &id)).await;
    }
    Ok(())
}

fn check_name(name: &str) -> AppResult<String> {
    let clean = name.trim().to_string();
    if clean.is_empty() || clean.len() > MAX_NAME || clean.contains('/') || clean.contains('\\') {
        return Err(bad("Nom invalide."));
    }
    Ok(clean)
}

/// Rôle d'un utilisateur sur un dossier : "owner", "write", "read" ou None.
/// Un droit accordé sur un dossier vaut aussi pour ses sous-dossiers.
async fn role_on(state: &AppState, user: &User, folder: &str) -> AppResult<Option<String>> {
    let owner: Option<String> = sqlx::query_scalar("SELECT owner_id FROM plain_folders WHERE id = ?")
        .bind(folder)
        .fetch_optional(&state.db)
        .await?;
    let Some(owner) = owner else {
        return Err(AppError::NotFound);
    };
    if owner == user.id {
        return Ok(Some("owner".into()));
    }
    let role: Option<String> = sqlx::query_scalar(
        "WITH RECURSIVE anc(id, parent_id) AS (
             SELECT id, parent_id FROM plain_folders WHERE id = ?
             UNION ALL
             SELECT f.id, f.parent_id FROM plain_folders f JOIN anc ON f.id = anc.parent_id
         )
         SELECT m.role FROM plain_members m
         JOIN anc ON anc.id = m.folder_id
         WHERE m.user_id = ? OR m.invite_id IN (SELECT id FROM invitations WHERE user_id = ?)
         ORDER BY CASE m.role WHEN 'write' THEN 0 ELSE 1 END
         LIMIT 1",
    )
    .bind(folder)
    .bind(&user.id)
    .bind(&user.id)
    .fetch_optional(&state.db)
    .await?;
    Ok(role)
}

/// Droit sur un fichier : celui du dossier qui le contient, ou propriétaire seul à la racine.
async fn file_role(state: &AppState, user: &User, file: &str) -> AppResult<(String, Option<String>)> {
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT owner_id, folder_id FROM plain_files WHERE id = ?")
            .bind(file)
            .fetch_optional(&state.db)
            .await?;
    let Some((owner, folder)) = row else {
        return Err(AppError::NotFound);
    };
    match folder {
        Some(f) => Ok((owner, role_on(state, user, &f).await?)),
        None if owner == user.id => Ok((owner, Some("owner".into()))),
        None => Ok((owner, None)),
    }
}

fn can_write(role: &Option<String>) -> bool {
    matches!(role.as_deref(), Some("owner") | Some("write"))
}

// ---- Listes ----

#[derive(Deserialize)]
pub struct ListQuery {
    /// Dossier à afficher ; absent = racine (mes dossiers et ceux partagés avec moi).
    folder: Option<String>,
}

/// `GET /api/plain/list` : contenu d'un dossier, ou la racine.
pub async fn api_list(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    match q.folder {
        None => {
            ensure_disk_folders(&state, &user).await?;
            let owned: Vec<(String, String, Option<String>)> = sqlx::query_as(
                "SELECT id, name, disk FROM plain_folders WHERE owner_id = ? AND parent_id IS NULL ORDER BY name",
            )
            .bind(&user.id)
            .fetch_all(&state.db)
            .await?;
            let shared: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT DISTINCT f.id, f.name, m.role, u.username FROM plain_folders f
                 JOIN plain_members m ON m.folder_id = f.id
                 JOIN users u ON u.id = f.owner_id
                 WHERE m.user_id = ? OR m.invite_id IN (SELECT id FROM invitations WHERE user_id = ?)
                 ORDER BY f.name",
            )
            .bind(&user.id)
            .bind(&user.id)
            .fetch_all(&state.db)
            .await?;
            let mut folders: Vec<Value> = Vec::new();
            for (id, name, disk) in owned {
                let mut f = json!({ "id": id, "name": name, "role": "owner", "owner": user.username });
                if disk.is_some() {
                    // Racine d'un disque externe ; `null` = débranché.
                    let info = crate::disk::plain_info(&state, disk.as_deref()).await?;
                    f["disk"] = json!({ "connected": info.is_some(), "usable_text": info.map(|i| i.usable_text) });
                }
                folders.push(f);
            }
            folders.extend(shared.into_iter().map(|(id, name, role, owner)| json!({ "id": id, "name": name, "role": role, "owner": owner })));
            let files: Vec<(String, String, i64, i64)> = sqlx::query_as(
                "SELECT id, name, size, created_at FROM plain_files WHERE owner_id = ? AND folder_id IS NULL ORDER BY name",
            )
            .bind(&user.id)
            .fetch_all(&state.db)
            .await?;
            Ok(Json(json!({
                "folder": null,
                "folders": folders,
                "files": files_json(files, "owner"),
            })))
        }
        Some(folder) => {
            let role = role_on(&state, &user, &folder).await?.ok_or(AppError::NotFound)?;
            let name: String = sqlx::query_scalar("SELECT name FROM plain_folders WHERE id = ?")
                .bind(&folder)
                .fetch_one(&state.db)
                .await?;
            let children: Vec<(String, String)> = sqlx::query_as(
                "SELECT id, name FROM plain_folders WHERE parent_id = ? ORDER BY name",
            )
            .bind(&folder)
            .fetch_all(&state.db)
            .await?;
            let files: Vec<(String, String, i64, i64)> = sqlx::query_as(
                "SELECT id, name, size, created_at FROM plain_files WHERE folder_id = ? ORDER BY name",
            )
            .bind(&folder)
            .fetch_all(&state.db)
            .await?;
            Ok(Json(json!({
                "folder": { "id": folder, "name": name, "role": role },
                "folders": children.into_iter().map(|(id, name)| json!({ "id": id, "name": name, "role": role })).collect::<Vec<_>>(),
                "files": files_json(files, &role),
            })))
        }
    }
}

fn files_json(files: Vec<(String, String, i64, i64)>, role: &str) -> Vec<Value> {
    files
        .into_iter()
        .map(|(id, name, size, created)| json!({ "id": id, "name": name, "size": size, "created_at": created, "role": role }))
        .collect()
}

// ---- Dossiers ----

#[derive(Deserialize)]
pub struct NewFolder {
    name: String,
    /// Dossier parent ; absent = racine.
    parent: Option<String>,
}

/// `POST /api/plain/folders` : crée un dossier (propriétaire ou modification requise).
pub async fn api_folder_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<NewFolder>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let name = check_name(&req.name)?;
    let owner = match &req.parent {
        Some(parent) => {
            let role = role_on(&state, &user, parent).await?;
            if !can_write(&role) {
                return Err(AppError::Forbidden.into());
            }
            sqlx::query_scalar::<_, String>("SELECT owner_id FROM plain_folders WHERE id = ?")
                .bind(parent)
                .fetch_one(&state.db)
                .await?
        }
        None => user.id.clone(),
    };
    let disk = match &req.parent {
        Some(parent) => folder_disk(&state, parent).await?,
        None => None,
    };
    let id = random_id(16);
    sqlx::query("INSERT INTO plain_folders (id, owner_id, parent_id, name, created_at, disk) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(&owner)
        .bind(&req.parent)
        .bind(&name)
        .bind(now())
        .bind(&disk)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
pub struct RenameReq {
    name: String,
}

/// `POST /api/plain/folders/{id}/rename`
pub async fn api_folder_rename(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RenameReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let name = check_name(&req.name)?;
    if !can_write(&role_on(&state, &user, &id).await?) {
        return Err(AppError::Forbidden.into());
    }
    sqlx::query("UPDATE plain_folders SET name = ? WHERE id = ?")
        .bind(&name)
        .bind(&id)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

/// `POST /api/plain/folders/{id}/delete` : seul le propriétaire supprime un dossier (et son contenu).
pub async fn api_folder_delete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if role_on(&state, &user, &id).await? != Some("owner".into()) {
        return Err(AppError::Forbidden.into());
    }
    let (parent, disk): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT parent_id, disk FROM plain_folders WHERE id = ?").bind(&id).fetch_one(&state.db).await?;
    if parent.is_none() && disk.is_some() {
        return Err(bad("C'est un disque externe : supprimez plutôt son contenu.").into());
    }
    check_disk(&state, disk.as_deref())?;
    // Fichiers de tout l'arbre, à effacer du disque après la suppression en base.
    let files: Vec<String> = sqlx::query_scalar(
        "WITH RECURSIVE sub(id) AS (
             SELECT id FROM plain_folders WHERE id = ?
             UNION ALL
             SELECT p.id FROM plain_folders p JOIN sub ON p.parent_id = sub.id
         )
         SELECT f.id FROM plain_files f WHERE f.folder_id IN (SELECT id FROM sub)",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    sqlx::query("DELETE FROM plain_folders WHERE id = ?").bind(&id).execute(&state.db).await?;
    for f in files {
        let _ = tokio::fs::remove_file(file_path(&state, disk.as_deref(), &f)).await;
    }
    Ok(Json(json!({ "ok": true })))
}

// ---- Fichiers ----

#[derive(Deserialize)]
pub struct UploadQuery {
    /// Dossier de destination ; absent = racine.
    folder: Option<String>,
    /// Nom du fichier, encodé en URL.
    name: String,
}

/// `POST /api/plain/files?folder=…&name=…` : le corps de la requête est le fichier.
pub async fn api_upload(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let name = sanitize_filename(&q.name).ok_or_else(|| bad("Nom invalide."))?;
    let name = check_name(&name)?;
    let owner = match &q.folder {
        Some(folder) => {
            if !can_write(&role_on(&state, &user, folder).await?) {
                return Err(AppError::Forbidden.into());
            }
            sqlx::query_scalar::<_, String>("SELECT owner_id FROM plain_folders WHERE id = ?")
                .bind(folder)
                .fetch_one(&state.db)
                .await?
        }
        None => user.id.clone(),
    };
    // Place restante sur le disque du Cloud partagé, réserve déduite.
    let disk = match &q.folder {
        Some(folder) => folder_disk(&state, folder).await?,
        None => None,
    };
    let disk = disk.as_deref();
    check_disk(&state, disk)?;
    let usable = crate::disk::plain_info(&state, disk).await?.map(|d| d.usable);
    let announced = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if let (Some(size), Some(usable)) = (announced, usable)
        && size > usable
    {
        return Err(disk_full(usable).into());
    }
    let id = random_id(16);
    // `create_dir` et non `create_dir_all` : ne recrée jamais le dossier d'un disque absent.
    match tokio::fs::create_dir(state.cfg.plain_dir(disk)).await {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    let path = file_path(&state, disk, &id);
    let mut out = tokio::fs::File::create(&path).await?;
    let mut size: u64 = 0;
    let limit = state.cfg.max_share_bytes;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(_) => {
                drop(out);
                let _ = tokio::fs::remove_file(&path).await;
                return Err(bad("Envoi interrompu.").into());
            }
        };
        size += chunk.len() as u64;
        if limit.is_some_and(|l| size > l) {
            drop(out);
            let _ = tokio::fs::remove_file(&path).await;
            return Err(bad("Fichier trop volumineux pour ce serveur.").into());
        }
        if let Some(usable) = usable.filter(|&u| size > u) {
            drop(out);
            let _ = tokio::fs::remove_file(&path).await;
            return Err(disk_full(usable).into());
        }
        if let Err(e) = out.write_all(&chunk).await {
            drop(out);
            let _ = tokio::fs::remove_file(&path).await;
            return Err(e.into());
        }
    }
    // Un disque plein peut n'être signalé qu'ici.
    if let Err(e) = out.flush().await {
        drop(out);
        let _ = tokio::fs::remove_file(&path).await;
        return Err(e.into());
    }
    sqlx::query("INSERT INTO plain_files (id, owner_id, folder_id, name, size, created_at, disk) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(&owner)
        .bind(&q.folder)
        .bind(&name)
        .bind(size as i64)
        .bind(now())
        .bind(disk)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "id": id, "name": name, "size": size })))
}

/// `GET /api/plain/files/{id}` : téléchargement (lecture requise).
pub async fn api_download(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let (owner, role) = file_role(&state, &user, &id).await?;
    if role.is_none() && owner != user.id {
        return Err(AppError::NotFound.into());
    }
    let (name, size): (String, i64) = sqlx::query_as("SELECT name, size FROM plain_files WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
    let disk = file_disk(&state, &id).await?;
    check_disk(&state, disk.as_deref())?;
    let file = tokio::fs::File::open(file_path(&state, disk.as_deref(), &id)).await?;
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

/// `POST /api/plain/files/{id}/delete` (modification requise).
pub async fn api_file_delete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let (_, role) = file_role(&state, &user, &id).await?;
    if !can_write(&role) {
        return Err(AppError::Forbidden.into());
    }
    let disk = file_disk(&state, &id).await?;
    check_disk(&state, disk.as_deref())?;
    sqlx::query("DELETE FROM plain_files WHERE id = ?").bind(&id).execute(&state.db).await?;
    let _ = tokio::fs::remove_file(file_path(&state, disk.as_deref(), &id)).await;
    Ok(Json(json!({ "ok": true })))
}

// ---- Partage ----

#[derive(Deserialize)]
pub struct MemberReq {
    /// Nom d'utilisateur ou adresse e-mail.
    identifier: String,
    /// "read" ou "write".
    role: String,
}

fn check_role(role: &str) -> AppResult<&str> {
    match role {
        "read" | "write" => Ok(role),
        _ => Err(bad("Droit inconnu.")),
    }
}

/// `POST /api/plain/folders/{id}/members` : partage avec un compte ou une adresse
/// sans compte (invitation). Seul le propriétaire partage.
pub async fn api_member_add(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(folder): Path<String>,
    Json(req): Json<MemberReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if role_on(&state, &user, &folder).await? != Some("owner".into()) {
        return Err(AppError::Forbidden.into());
    }
    let role = check_role(&req.role)?;
    let ident = req.identifier.trim().to_lowercase();
    if ident.is_empty() {
        return Err(bad("Indiquez un nom d'utilisateur ou une adresse e-mail.").into());
    }
    let found: Option<(String, String)> = sqlx::query_as(
        "SELECT id, username FROM users WHERE lower(username) = ? OR email = ?",
    )
    .bind(&ident)
    .bind(&ident)
    .fetch_optional(&state.db)
    .await?;
    if let Some((uid, username)) = found {
        if uid == user.id {
            return Err(bad("Vous êtes déjà propriétaire de ce dossier.").into());
        }
        sqlx::query(
            "INSERT INTO plain_members (id, folder_id, user_id, role, created_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(folder_id, user_id) WHERE user_id IS NOT NULL DO UPDATE SET role = excluded.role",
        )
        .bind(random_id(16))
        .bind(&folder)
        .bind(&uid)
        .bind(role)
        .bind(now())
        .execute(&state.db)
        .await?;
        return Ok(Json(json!({ "status": "added", "username": username })));
    }
    if !valid_email(&ident) {
        return Err(bad("Ce nom d'utilisateur n'existe pas, et ce n'est pas une adresse e-mail valide.").into());
    }
    let already: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM plain_members m JOIN invitations i ON i.id = m.invite_id
         WHERE m.folder_id = ? AND i.email = ?",
    )
    .bind(&folder)
    .bind(&ident)
    .fetch_one(&state.db)
    .await?;
    if already > 0 {
        return Err(bad("Cette adresse a déjà été invitée à ce dossier.").into());
    }
    let recent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invitations WHERE created_by = ? AND created_at > ?")
        .bind(&user.id)
        .bind(now() - 24 * 60 * 60)
        .fetch_one(&state.db)
        .await?;
    if recent >= DAILY_LIMIT {
        return Err(bad("Trop d'invitations aujourd'hui. Réessayez demain.").into());
    }
    let token = random_id(43);
    let invite_id = random_id(16);
    sqlx::query(
        "INSERT INTO invitations (id, token_hash, email, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&invite_id)
    .bind(digest(&token))
    .bind(&ident)
    .bind(&user.id)
    .bind(now())
    .bind(now() + INVITE_SECONDS)
    .execute(&state.db)
    .await?;
    sqlx::query(
        "INSERT INTO plain_members (id, folder_id, invite_id, role, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(random_id(16))
    .bind(&folder)
    .bind(&invite_id)
    .bind(role)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok(Json(json!({
        "status": "invited",
        "email": ident,
        "url": format!("{}/invite/{token}", state.cfg.public_url),
    })))
}

/// `GET /api/plain/folders/{id}/members` : qui a accès (propriétaire seulement).
pub async fn api_members_list(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(folder): Path<String>,
) -> ApiResult<Json<Value>> {
    if role_on(&state, &user, &folder).await? != Some("owner".into()) {
        return Err(AppError::Forbidden.into());
    }
    let rows: Vec<(String, String, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT m.id, m.role, u.username, i.email, i.user_id
         FROM plain_members m
         LEFT JOIN users u ON u.id = m.user_id
         LEFT JOIN invitations i ON i.id = m.invite_id
         WHERE m.folder_id = ?
         ORDER BY m.created_at",
    )
    .bind(&folder)
    .fetch_all(&state.db)
    .await?;
    let members: Vec<Value> = rows
        .into_iter()
        .map(|(id, role, username, email, inv_user)| {
            let label = username.clone().or(email.clone()).unwrap_or_default();
            let pending = username.is_none() && inv_user.is_none();
            json!({ "id": id, "role": role, "label": label, "pending": pending })
        })
        .collect();
    Ok(Json(json!({ "members": members })))
}

#[derive(Deserialize)]
pub struct RoleReq {
    role: String,
}

/// `POST /api/plain/members/{id}/role` : change le droit (propriétaire seulement).
pub async fn api_member_role(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(member): Path<String>,
    Json(req): Json<RoleReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let role = check_role(&req.role)?;
    let folder = member_folder(&state, &member).await?;
    if role_on(&state, &user, &folder).await? != Some("owner".into()) {
        return Err(AppError::Forbidden.into());
    }
    sqlx::query("UPDATE plain_members SET role = ? WHERE id = ?")
        .bind(role)
        .bind(&member)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

/// `POST /api/plain/members/{id}/delete` : retire l'accès (propriétaire seulement).
pub async fn api_member_delete(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(member): Path<String>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let folder = member_folder(&state, &member).await?;
    if role_on(&state, &user, &folder).await? != Some("owner".into()) {
        return Err(AppError::Forbidden.into());
    }
    sqlx::query("DELETE FROM plain_members WHERE id = ?").bind(&member).execute(&state.db).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn member_folder(state: &AppState, member: &str) -> AppResult<String> {
    sqlx::query_scalar("SELECT folder_id FROM plain_members WHERE id = ?")
        .bind(member)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)
}

// ---- Lien public, sans compte ----

const LINK_MAX_FILES: usize = 1000;

#[derive(Deserialize)]
pub struct LinkReq {
    /// Dossier entier ou fichier seul : l'un des deux.
    folder: Option<String>,
    file: Option<String>,
    password: Option<String>,
    /// Secondes à partir de maintenant ; absent = n'expire jamais.
    expires_in: Option<i64>,
}

/// `POST /api/plain/links` : crée un partage public (page « Mes partages ») avec une
/// copie figée du dossier ou du fichier. Seul le propriétaire peut le faire.
pub async fn api_link_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<LinkReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let (title, files, disk) = match (&req.folder, &req.file) {
        (Some(folder), None) => {
            if role_on(&state, &user, folder).await?.as_deref() != Some("owner") {
                return Err(AppError::Forbidden.into());
            }
            let (name, files) = folder_files(&state, folder).await?;
            (name, files, folder_disk(&state, folder).await?)
        }
        (None, Some(file)) => {
            if file_role(&state, &user, file).await?.1.as_deref() != Some("owner") {
                return Err(AppError::Forbidden.into());
            }
            let (name, size): (String, i64) = sqlx::query_as("SELECT name, size FROM plain_files WHERE id = ?")
                .bind(file)
                .fetch_one(&state.db)
                .await?;
            (name.clone(), vec![(file.clone(), name, size)], file_disk(&state, file).await?)
        }
        _ => return Err(bad("Choisissez un dossier ou un fichier.").into()),
    };
    let disk = disk.as_deref();
    check_disk(&state, disk)?;
    if files.is_empty() {
        return Err(bad("Ce dossier est vide : ajoutez d'abord des fichiers.").into());
    }
    if files.len() > LINK_MAX_FILES {
        return Err(AppError::BadRequest(format!(
            "Ce dossier contient {} fichiers. Un lien en accepte {LINK_MAX_FILES} au plus.",
            files.len()
        ))
        .into());
    }
    let total: i64 = files.iter().map(|f| f.2).sum();
    if let Some(max) = state.cfg.max_share_bytes
        && total as u64 > max
    {
        return Err(AppError::BadRequest(format!(
            "Le partage dépasse la taille maximale ({}).",
            format_size(max as i64)
        ))
        .into());
    }
    if req.expires_in.is_some_and(|e| !(60..=10 * 365 * 86_400).contains(&e)) {
        return Err(bad("Durée d'expiration invalide.").into());
    }
    let password_hash = match req.password.filter(|p| !p.is_empty()) {
        Some(p) if p.chars().count() > 200 => return Err(bad("Mot de passe trop long.").into()),
        Some(p) => Some(hash_password(p).await?),
        None => None,
    };

    let share = random_id(12);
    let created = now();
    sqlx::query(
        "INSERT INTO shares (id, owner_id, name, password_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&share)
    .bind(&user.id)
    .bind(title.chars().take(200).collect::<String>())
    .bind(password_hash)
    .bind(req.expires_in.map(|e| created + e))
    .bind(created)
    .execute(&state.db)
    .await?;
    if let Err(e) = fill_link(&state, &share, disk, &files).await {
        // Ne laisse pas de copie inachevée.
        let _ = crate::shares::delete_shares(&state, &[share]).await;
        return Err(e.into());
    }
    Ok(Json(json!({ "url": format!("{}/s/{share}", state.cfg.public_url) })))
}

/// Nom du dossier et fichiers de tout l'arbre : (id, nom, taille). La page publique
/// est une simple liste : le nom du sous-dossier est mis devant celui du fichier.
async fn folder_files(state: &AppState, folder: &str) -> AppResult<(String, Vec<(String, String, i64)>)> {
    let name: String = sqlx::query_scalar("SELECT name FROM plain_folders WHERE id = ?")
        .bind(folder)
        .fetch_one(&state.db)
        .await?;
    let files = sqlx::query_as(
        "WITH RECURSIVE sub(id, prefix) AS (
             SELECT id, '' FROM plain_folders WHERE id = ?
             UNION ALL
             SELECT p.id, sub.prefix || p.name || ' - ' FROM plain_folders p JOIN sub ON p.parent_id = sub.id
         )
         SELECT f.id, sub.prefix || f.name, f.size FROM plain_files f JOIN sub ON f.folder_id = sub.id
         ORDER BY 2",
    )
    .bind(folder)
    .fetch_all(&state.db)
    .await?;
    Ok((name, files))
}

async fn fill_link(state: &AppState, share: &str, disk: Option<&str>, files: &[(String, String, i64)]) -> AppResult<()> {
    let dir = state.cfg.uploads_dir().join(share);
    tokio::fs::create_dir_all(&dir).await?;
    for (id, name, size) in files {
        let fid = random_id(16);
        let (from, to) = (file_path(state, disk, id), dir.join(&fid));
        // Un fichier déposé n'est jamais modifié : un lien physique vaut une copie, sans
        // prendre de place, et survit à la suppression de l'original.
        if tokio::fs::hard_link(&from, &to).await.is_err() {
            if let Some(disk) = crate::disk::info(state).await?
                && *size as u64 > disk.usable
            {
                return Err(bad("Plus assez de place sur le serveur pour la copie."));
            }
            tokio::fs::copy(&from, &to).await?;
        }
        // Garde la fin du nom (l'extension) si les sous-dossiers le rendent trop long.
        let skip = name.chars().count().saturating_sub(255);
        let name: String = name.chars().skip(skip).collect();
        sqlx::query("INSERT INTO files (id, share_id, name, size, uploaded, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(&fid)
            .bind(share)
            .bind(name)
            .bind(size)
            .bind(size)
            .bind(now())
            .execute(&state.db)
            .await?;
    }
    sqlx::query("UPDATE shares SET completed = 1 WHERE id = ?").bind(share).execute(&state.db).await?;
    Ok(())
}
