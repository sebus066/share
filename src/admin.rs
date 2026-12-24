use axum::{
    Form,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::{
    AppState,
    auth::{AdminUser, CsrfForm, MIN_PASSWORD_LEN, User, create_user as insert_user, email_taken, valid_email, validate_credentials},
    error::{AppError, AppResult},
    shares::delete_shares,
    util::{format_date, format_size, hash_password, now},
    views::{AdminPage, AdminShareRow, Nav, UserRow, render_with_status},
};

#[derive(sqlx::FromRow)]
struct AdminShareDb {
    rowid: i64,
    owner: String,
    name: Option<String>,
    encrypted: bool,
    protected: bool,
    completed: bool,
    max_downloads: Option<i64>,
    download_count: i64,
    expires_at: Option<i64>,
    created_at: i64,
    file_count: i64,
    total_size: i64,
}

async fn page_with(state: &AppState, me: &User, status: StatusCode, error: Option<String>) -> AppResult<Response> {
    let rows: Vec<(String, String, bool, i64, i64, i64, i64, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT u.id, u.username, u.is_admin, u.created_at,
                (SELECT COUNT(*) FROM shares s WHERE s.owner_id = u.id AND s.completed = 1),
                (SELECT COALESCE(SUM(f.size), 0) FROM files f JOIN shares s ON s.id = f.share_id WHERE s.owner_id = u.id),
                (SELECT COALESCE(SUM(v.size), 0) FROM drive_versions v JOIN drive_files d ON d.id = v.file_id WHERE d.owner_id = u.id),
                u.quota_bytes, u.email
         FROM users u ORDER BY u.created_at",
    )
    .fetch_all(&state.db)
    .await?;
    let users = rows
        .into_iter()
        .map(|(id, username, is_admin, created, shares, bytes, cloud, quota, email)| UserRow {
            is_me: id == me.id,
            id,
            username,
            email: email.unwrap_or_default(),
            is_admin,
            shares,
            size: format_size(bytes + cloud),
            quota_mb: quota.map(|q| (q / (1024 * 1024)).to_string()).unwrap_or_default(),
            created: format_date(created),
        })
        .collect();

    // Every user's shares, for cleaning up. Deliberately without the share id:
    // it is the secret part of the link, and file names are left out too.
    let share_rows = sqlx::query_as::<_, AdminShareDb>(
        "SELECT s.rowid AS rowid, u.username AS owner, s.name, s.enc_algo IS NOT NULL AS encrypted,
                s.password_hash IS NOT NULL AS protected, s.completed, s.max_downloads, s.download_count,
                s.expires_at, s.created_at, COUNT(f.id) AS file_count, COALESCE(SUM(f.size), 0) AS total_size
         FROM shares s JOIN users u ON u.id = s.owner_id LEFT JOIN files f ON f.share_id = s.id
         GROUP BY s.id ORDER BY total_size DESC, s.created_at",
    )
    .fetch_all(&state.db)
    .await?;
    let t = now();
    let all_shares = share_rows
        .into_iter()
        .map(|r| {
            let state_label = if !r.completed {
                "envoi en cours"
            } else if r.expires_at.is_some_and(|e| e <= t) {
                "expiré"
            } else if r.max_downloads.is_some_and(|m| r.download_count >= m) {
                "épuisé"
            } else {
                "actif"
            };
            AdminShareRow {
                key: r.rowid,
                owner: r.owner,
                title: r.name.unwrap_or_else(|| "Sans nom".into()),
                files: r.file_count,
                size: format_size(r.total_size),
                downloads: match r.max_downloads {
                    Some(m) => format!("{} / {}", r.download_count, m),
                    None => r.download_count.to_string(),
                },
                created: format_date(r.created_at),
                expires: r.expires_at.map(format_date).unwrap_or_else(|| "Jamais".into()),
                encrypted: r.encrypted,
                protected: r.protected,
                active: state_label == "actif",
                state: state_label,
            }
        })
        .collect();

    Ok(render_with_status(
        status,
        &AdminPage {
            nav: Nav::from(me),
            update: crate::maintenance::update_info(state).await,
            users,
            all_shares,
            error,
            disk: crate::disk::info(state).await?,
        },
    ))
}

/// Deletes any user's share from the admin page. The share is designated by
/// an internal row number, never by its id, so the page cannot be used to
/// open or download other users' files.
pub async fn delete_share(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    Path(key): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    let id: String = sqlx::query_scalar("SELECT id FROM shares WHERE rowid = ?")
        .bind(key)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    delete_shares(&state, &[id]).await?;
    tracing::info!("partage supprimé par l'administrateur {}", me.username);
    Ok(Redirect::to("/admin#partages").into_response())
}

pub async fn page(State(state): State<AppState>, AdminUser(me): AdminUser) -> AppResult<Response> {
    page_with(&state, &me, StatusCode::OK, None).await
}

#[derive(Deserialize)]
pub struct NewUserForm {
    username: String,
    email: String,
    password: String,
    is_admin: Option<String>,
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

pub async fn create_user(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    Form(f): Form<NewUserForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    let username = f.username.trim().to_string();
    let email = f.email.trim().to_lowercase();
    if let Some(e) = validate_credentials(&username, &f.password) {
        return page_with(&state, &me, StatusCode::BAD_REQUEST, Some(e.into())).await;
    }
    if !valid_email(&email) {
        return page_with(&state, &me, StatusCode::BAD_REQUEST, Some("Adresse e-mail invalide.".into())).await;
    }
    if email_taken(&state, &email, None).await? {
        return page_with(&state, &me, StatusCode::BAD_REQUEST, Some("Cette adresse e-mail est déjà utilisée.".into())).await;
    }
    if insert_user(&state, &username, &email, f.password, f.is_admin.is_some()).await?.is_none() {
        return page_with(&state, &me, StatusCode::BAD_REQUEST, Some("Ce nom d'utilisateur est déjà pris.".into())).await;
    }
    Ok(Redirect::to("/admin").into_response())
}

pub async fn delete_user(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    Path(uid): Path<String>,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    if uid == me.id {
        return Err(AppError::BadRequest("Vous ne pouvez pas supprimer votre propre compte.".into()));
    }
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = ?")
        .bind(&uid)
        .fetch_optional(&state.db)
        .await?;
    if exists.is_none() {
        return Err(AppError::NotFound);
    }
    // Remove the files on disk first; the rows would cascade, the files would not.
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM shares WHERE owner_id = ?")
        .bind(&uid)
        .fetch_all(&state.db)
        .await?;
    delete_shares(&state, &ids).await?;
    crate::plain::remove_user_files(&state, &uid).await?;
    sqlx::query("DELETE FROM users WHERE id = ?").bind(&uid).execute(&state.db).await?;
    Ok(Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct QuotaForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    /// Mo ; vide = pas de limite.
    quota_mb: String,
}

/// `POST /admin/users/{uid}/quota` : sets a user's personal cloud quota.
pub async fn set_quota(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    Path(uid): Path<String>,
    Form(f): Form<QuotaForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    let quota = match f.quota_mb.trim() {
        "" => None,
        mb => {
            let mb: i64 = mb.parse().ok().filter(|m| *m >= 0).ok_or_else(|| AppError::BadRequest("Quota invalide.".into()))?;
            Some(mb.saturating_mul(1024 * 1024))
        }
    };
    let res = sqlx::query("UPDATE users SET quota_bytes = ? WHERE id = ?")
        .bind(quota)
        .bind(&uid)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(Redirect::to("/admin#utilisateurs").into_response())
}

#[derive(Deserialize)]
pub struct PasswordResetForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    password: String,
    confirm: String,
}

/// `POST /admin/users/{uid}/password` : sets a new password for a user, without
/// the current one. Their other sessions are signed out (yours too, if it is
/// your own account, except this one).
pub async fn reset_password(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    Path(uid): Path<String>,
    Form(f): Form<PasswordResetForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    if f.password.chars().count() < MIN_PASSWORD_LEN {
        return Err(AppError::BadRequest("Le mot de passe doit faire au moins 8 caractères.".into()));
    }
    if f.password != f.confirm {
        return Err(AppError::BadRequest("Les deux mots de passe ne correspondent pas.".into()));
    }
    let hash = hash_password(f.password).await?;
    let res = sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(hash)
        .bind(&uid)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND csrf_token != ?")
        .bind(&uid)
        .bind(&me.csrf)
        .execute(&state.db)
        .await?;
    Ok(Redirect::to("/admin#utilisateurs").into_response())
}

#[derive(Deserialize)]
pub struct EmailChangeForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    /// Vide = pas d'adresse (la réinitialisation par e-mail ne sera pas possible).
    email: String,
}

/// `POST /admin/users/{uid}/email` : définit l'adresse de réinitialisation d'un compte.
pub async fn set_email(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    Path(uid): Path<String>,
    Form(f): Form<EmailChangeForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    let email = f.email.trim().to_lowercase();
    let value = if email.is_empty() {
        None
    } else if !valid_email(&email) {
        return Err(AppError::BadRequest("Adresse e-mail invalide.".into()));
    } else if email_taken(&state, &email, Some(&uid)).await? {
        return Err(AppError::BadRequest("Cette adresse e-mail est déjà utilisée par un autre compte.".into()));
    } else {
        Some(email)
    };
    let res = sqlx::query("UPDATE users SET email = ? WHERE id = ?")
        .bind(value)
        .bind(&uid)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(Redirect::to("/admin#utilisateurs").into_response())
}
