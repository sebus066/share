use axum::{
    Form,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::{
    AppState,
    auth::{AdminUser, CsrfForm, User, create_user as insert_user, validate_credentials},
    error::{AppError, AppResult},
    shares::delete_shares,
    util::format_date,
    views::{AdminPage, Nav, UserRow, render_with_status},
};

async fn page_with(state: &AppState, me: &User, status: StatusCode, error: Option<String>) -> AppResult<Response> {
    let rows: Vec<(String, String, bool, i64, i64)> = sqlx::query_as(
        "SELECT u.id, u.username, u.is_admin, u.created_at,
                (SELECT COUNT(*) FROM shares s WHERE s.owner_id = u.id AND s.completed = 1)
         FROM users u ORDER BY u.created_at",
    )
    .fetch_all(&state.db)
    .await?;
    let users = rows
        .into_iter()
        .map(|(id, username, is_admin, created, shares)| UserRow {
            is_me: id == me.id,
            id,
            username,
            is_admin,
            shares,
            created: format_date(created),
        })
        .collect();
    Ok(render_with_status(status, &AdminPage { nav: Nav::from(me), users, error, disk: crate::disk::info(state).await? }))
}

pub async fn page(State(state): State<AppState>, AdminUser(me): AdminUser) -> AppResult<Response> {
    page_with(&state, &me, StatusCode::OK, None).await
}

#[derive(Deserialize)]
pub struct NewUserForm {
    username: String,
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
    if let Some(e) = validate_credentials(&username, &f.password) {
        return page_with(&state, &me, StatusCode::BAD_REQUEST, Some(e.into())).await;
    }
    if insert_user(&state, &username, f.password, f.is_admin.is_some()).await?.is_none() {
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
    sqlx::query("DELETE FROM users WHERE id = ?").bind(&uid).execute(&state.db).await?;
    Ok(Redirect::to("/admin").into_response())
}
