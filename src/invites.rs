//! Invitations par e-mail. Une personne sans compte reçoit un lien à usage
//! unique pour créer le sien. Les partages qui lui sont destinés restent en
//! attente : l'expéditeur, dont le navigateur détient la clé du partage, les
//! enveloppe pour elle dès qu'elle a un cloud (voir drive.js, finalizePending).

use axum::{
    Form, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::{self, AuthUser, valid_email},
    error::{ApiResult, AppError, AppResult},
    reset::digest,
    util::{is_b64url, now, random_id},
    views::{InvitePage, Nav, render, render_with_status},
};

pub(crate) const INVITE_SECONDS: i64 = 14 * 24 * 60 * 60;
/// Nombre maximal d'invitations créées par un compte en 24 heures.
pub(crate) const DAILY_LIMIT: i64 = 50;
/// Même borne que pour les clés de partage du cloud.
const MAX_BLOB: usize = 512;

fn bad(message: &str) -> AppError {
    AppError::BadRequest(message.into())
}

/// L'adresse de l'invitation, si le jeton est valide, non expiré et pas encore utilisé.
async fn invitation_email(state: &AppState, token: &str) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT email FROM invitations WHERE token_hash = ? AND expires_at > ? AND user_id IS NULL",
    )
    .bind(digest(token))
    .bind(now())
    .fetch_optional(&state.db)
    .await?)
}

#[derive(Deserialize)]
pub struct EmailReq {
    email: String,
}

/// `POST /api/drive/invitations` : une adresse saisie pour un partage.
/// Si elle correspond déjà à un compte, on renvoie son nom d'utilisateur ; sinon
/// on crée une invitation et on renvoie le lien à transmettre à la personne.
pub async fn api_invitation_create(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<EmailReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    let email = req.email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(bad("Adresse e-mail invalide.").into());
    }
    let existing: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.db)
        .await?;
    if let Some(username) = existing {
        return Ok(Json(json!({ "username": username })));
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
    let id = random_id(16);
    sqlx::query(
        "INSERT INTO invitations (id, token_hash, email, created_by, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(digest(&token))
    .bind(&email)
    .bind(&user.id)
    .bind(now())
    .bind(now() + INVITE_SECONDS)
    .execute(&state.db)
    .await?;
    Ok(Json(json!({
        "id": id,
        "email": email,
        "url": format!("{}/invite/{token}", state.cfg.public_url),
    })))
}

#[derive(Deserialize)]
pub struct PendingReq {
    invite_id: String,
    /// La clé du partage, chiffrée pour l'expéditeur lui-même (base64url).
    self_wrapped: String,
}

/// `POST /api/drive/shares/{id}/pending` : garde la clé d'un partage destiné à une
/// adresse sans compte, chiffrée pour l'expéditeur seul.
pub async fn api_pending_set(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PendingReq>,
) -> ApiResult<Json<Value>> {
    user.check_csrf_header(&headers)?;
    if !is_b64url(&req.self_wrapped, MAX_BLOB) {
        return Err(bad("Clé du partage invalide.").into());
    }
    let owned: Option<i64> = sqlx::query_scalar("SELECT 1 FROM shares WHERE id = ? AND owner_id = ? AND restricted = 1")
        .bind(&id)
        .bind(&user.id)
        .fetch_optional(&state.db)
        .await?;
    if owned.is_none() {
        return Err(AppError::NotFound.into());
    }
    let invited: Option<i64> = sqlx::query_scalar("SELECT 1 FROM invitations WHERE id = ? AND created_by = ?")
        .bind(&req.invite_id)
        .bind(&user.id)
        .fetch_optional(&state.db)
        .await?;
    if invited.is_none() {
        return Err(AppError::NotFound.into());
    }
    sqlx::query(
        "INSERT OR REPLACE INTO pending_shares (share_id, invite_id, sender_id, self_wrapped, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&req.invite_id)
    .bind(&user.id)
    .bind(&req.self_wrapped)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok(Json(json!({ "ok": true })))
}

/// `GET /api/drive/pending` : les partages de l'utilisateur dont le destinataire
/// a maintenant créé son compte. Le navigateur finit de les envoyer à l'ouverture du cloud.
pub async fn api_pending_list(State(state): State<AppState>, AuthUser(user): AuthUser) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT p.share_id, p.self_wrapped, u.username
         FROM pending_shares p
         JOIN invitations i ON i.id = p.invite_id
         JOIN users u ON u.id = i.user_id
         WHERE p.sender_id = ? AND i.user_id IS NOT NULL
         ORDER BY p.created_at
         LIMIT 200",
    )
    .bind(&user.id)
    .fetch_all(&state.db)
    .await?;
    let pending: Vec<Value> = rows
        .into_iter()
        .map(|(share_id, self_wrapped, username)| {
            json!({ "share_id": share_id, "self_wrapped": self_wrapped, "username": username })
        })
        .collect();
    Ok(Json(json!({ "pending": pending })))
}

/// `GET /invite/{token}` : formulaire de création de compte pour l'adresse invitée.
pub async fn invite_page(State(state): State<AppState>, Path(token): Path<String>) -> AppResult<Response> {
    let email = invitation_email(&state, &token).await?;
    Ok(render(&InvitePage {
        nav: Nav::default(),
        token: if email.is_some() { token } else { String::new() },
        email: email.clone().unwrap_or_default(),
        username: String::new(),
        invalid: email.is_none(),
        error: None,
    }))
}

#[derive(Deserialize)]
pub struct InviteForm {
    token: String,
    username: String,
    password: String,
    confirm: String,
}

/// `POST /invite` : crée le compte, relie toutes les invitations de cette adresse
/// à ce compte, puis ouvre la session.
pub async fn invite_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(f): Form<InviteForm>,
) -> AppResult<Response> {
    let Some(email) = invitation_email(&state, &f.token).await? else {
        return Ok(render_with_status(StatusCode::BAD_REQUEST, &InvitePage {
            nav: Nav::default(),
            token: String::new(),
            email: String::new(),
            username: String::new(),
            invalid: true,
            error: None,
        }));
    };
    let username = f.username.trim().to_string();
    let error: Option<&str> = if auth::email_taken(&state, &email, None).await? {
        Some("Un compte existe déjà avec cette adresse. Connectez-vous à la place.")
    } else {
        auth::validate_credentials(&username, &f.password)
            .or_else(|| (f.password != f.confirm).then_some("Les deux mots de passe ne correspondent pas."))
    };
    if let Some(message) = error {
        return Ok(render_with_status(StatusCode::BAD_REQUEST, &InvitePage {
            nav: Nav::default(),
            token: f.token,
            email,
            username,
            invalid: false,
            error: Some(message.into()),
        }));
    }
    let Some(id) = auth::create_user(&state, &username, &email, f.password, false).await? else {
        return Ok(render_with_status(StatusCode::BAD_REQUEST, &InvitePage {
            nav: Nav::default(),
            token: f.token,
            email,
            username,
            invalid: false,
            error: Some("Ce nom d'utilisateur est déjà pris.".into()),
        }));
    };
    // Toutes les invitations encore valables pour cette adresse sont désormais liées à ce compte.
    sqlx::query("UPDATE invitations SET user_id = ? WHERE email = ? AND user_id IS NULL AND expires_at > ?")
        .bind(&id)
        .bind(&email)
        .bind(now())
        .execute(&state.db)
        .await?;
    let jar = auth::start_session(&state, jar, &id).await?;
    Ok((jar, Redirect::to("/cloud")).into_response())
}
