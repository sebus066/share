use std::net::SocketAddr;

use axum::{
    Form,
    extract::{ConnectInfo, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;

use crate::{
    AppState,
    error::{AppError, AppResult},
    ratelimit::{LOGIN_PER_IP, LOGIN_PER_USER, blocked_message},
    util::{hash_password, now, random_id, verify_password},
    views::{LoginPage, Nav, SetupPage, render, render_with_status},
};

pub const SESSION_COOKIE: &str = "share_session";
const SESSION_DAYS: i64 = 30;
pub const MIN_PASSWORD_LEN: usize = 8;

#[derive(Clone, sqlx::FromRow)]
pub struct User {
    pub id: String,
    pub username: String,
    pub is_admin: bool,
    /// The session's anti-CSRF token, required on every signed-in action.
    pub csrf: String,
}

pub const CSRF_HEADER: &str = "x-csrf-token";

/// Body of forms that only need the CSRF token (delete buttons, sign-out).
#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl User {
    /// Checks the token sent with a form against this session's token.
    pub fn check_csrf(&self, token: &str) -> AppResult<()> {
        if !self.csrf.is_empty() && constant_time_eq(self.csrf.as_bytes(), token.as_bytes()) {
            Ok(())
        } else {
            Err(AppError::BadRequest(
                "Formulaire expiré ou invalide. Rechargez la page et réessayez.".into(),
            ))
        }
    }

    /// Same check for the upload API, which sends the token in a header.
    pub fn check_csrf_header(&self, headers: &HeaderMap) -> AppResult<()> {
        self.check_csrf(headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()).unwrap_or(""))
    }
}

/// The signed-in user, if any.
pub struct MaybeUser(pub Option<User>);

/// A signed-in user. Pages redirect to the login page otherwise; `/api` gets a 401.
pub struct AuthUser(pub User);

/// A signed-in administrator.
pub struct AdminUser(pub User);

async fn user_from_parts(parts: &Parts, state: &AppState) -> AppResult<Option<User>> {
    let jar = CookieJar::from_headers(&parts.headers);
    let Some(token) = jar.get(SESSION_COOKIE).map(|c| c.value().to_string()) else {
        return Ok(None);
    };
    Ok(sqlx::query_as::<_, User>(
        "SELECT u.id, u.username, u.is_admin, s.csrf_token AS csrf FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token = ? AND s.expires_at > ?",
    )
    .bind(token)
    .bind(now())
    .fetch_optional(&state.db)
    .await?)
}

impl FromRequestParts<AppState> for MaybeUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        Ok(MaybeUser(user_from_parts(parts, state).await?))
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match user_from_parts(parts, state).await {
            Ok(Some(u)) => Ok(AuthUser(u)),
            Ok(None) if parts.uri.path().starts_with("/api/") => {
                Err((StatusCode::UNAUTHORIZED, "connexion requise").into_response())
            }
            Ok(None) => match has_users(state).await {
                Ok(true) => Err(Redirect::to("/login").into_response()),
                Ok(false) => Err(Redirect::to("/setup").into_response()),
                Err(e) => Err(e.into_response()),
            },
            Err(e) => Err(e.into_response()),
        }
    }
}

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let AuthUser(u) = AuthUser::from_request_parts(parts, state).await?;
        if u.is_admin {
            Ok(AdminUser(u))
        } else {
            Err(AppError::Forbidden.into_response())
        }
    }
}

async fn has_users(state: &AppState) -> AppResult<bool> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.db)
        .await?;
    Ok(n > 0)
}

async fn start_session(state: &AppState, jar: CookieJar, user_id: &str) -> AppResult<CookieJar> {
    let token = random_id(43);
    sqlx::query("INSERT INTO sessions (token, user_id, expires_at, csrf_token) VALUES (?, ?, ?, ?)")
        .bind(&token)
        .bind(user_id)
        .bind(now() + SESSION_DAYS * 86_400)
        .bind(random_id(32))
        .execute(&state.db)
        .await?;
    let cookie = Cookie::build((SESSION_COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cfg.secure_cookies)
        .max_age(cookie::time::Duration::days(SESSION_DAYS))
        .build();
    Ok(jar.add(cookie))
}

/// Inserts a user; returns `Ok(false)` when the username is taken.
pub async fn create_user(state: &AppState, username: &str, password: String, is_admin: bool) -> AppResult<Option<String>> {
    let id = random_id(16);
    let hash = hash_password(password).await?;
    let res = sqlx::query(
        "INSERT INTO users (id, username, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(username) DO NOTHING",
    )
    .bind(&id)
    .bind(username)
    .bind(hash)
    .bind(is_admin)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok((res.rows_affected() == 1).then_some(id))
}

/// Checks a new username and password; returns the error message to show.
pub fn validate_credentials(username: &str, password: &str) -> Option<&'static str> {
    if username.is_empty() || username.chars().count() > 64 {
        return Some("Le nom d'utilisateur doit faire entre 1 et 64 caractères.");
    }
    if !username.chars().all(|c| c.is_alphanumeric() || "._-@".contains(c)) {
        return Some("Le nom d'utilisateur ne peut contenir que des lettres, chiffres, « . », « _ », « - » et « @ ».");
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Some("Le mot de passe doit faire au moins 8 caractères.");
    }
    None
}

// ---- First-run setup ----

pub async fn setup_page(State(state): State<AppState>) -> AppResult<Response> {
    if has_users(&state).await? {
        return Ok(Redirect::to("/").into_response());
    }
    Ok(render(&SetupPage { nav: Nav::default(), error: None, username: String::new() }))
}

#[derive(Deserialize)]
pub struct SetupForm {
    username: String,
    password: String,
    confirm: String,
}

pub async fn setup_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(f): Form<SetupForm>,
) -> AppResult<Response> {
    if has_users(&state).await? {
        return Ok(Redirect::to("/").into_response());
    }
    let username = f.username.trim().to_string();
    let error = validate_credentials(&username, &f.password)
        .or_else(|| (f.password != f.confirm).then_some("Les deux mots de passe ne correspondent pas."));
    if let Some(e) = error {
        return Ok(render_with_status(
            StatusCode::BAD_REQUEST,
            &SetupPage { nav: Nav::default(), error: Some(e.into()), username },
        ));
    }
    // Only the very first account becomes admin; a concurrent setup loses on has_users.
    let Some(id) = create_user(&state, &username, f.password, true).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let jar = start_session(&state, jar, &id).await?;
    Ok((jar, Redirect::to("/")).into_response())
}

// ---- Login / logout ----

pub async fn login_page(State(state): State<AppState>, MaybeUser(user): MaybeUser) -> AppResult<Response> {
    if user.is_some() {
        return Ok(Redirect::to("/").into_response());
    }
    if !has_users(&state).await? {
        return Ok(Redirect::to("/setup").into_response());
    }
    Ok(render(&LoginPage { nav: Nav::default(), error: None, username: String::new() }))
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

fn login_error(status: StatusCode, username: String, message: String) -> Response {
    render_with_status(status, &LoginPage { nav: Nav::default(), error: Some(message), username })
}

/// 429 page with a `Retry-After` header.
pub fn too_many(mut res: Response, retry_secs: u64) -> Response {
    *res.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    if let Ok(v) = HeaderValue::from_str(&retry_secs.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, v);
    }
    res
}

pub async fn login_submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(f): Form<LoginForm>,
) -> AppResult<Response> {
    let username = f.username.trim().to_string();
    let ip_key = format!("login-ip:{}", state.cfg.client_ip(&headers, peer));
    let user_key = format!("login-user:{}", username.to_lowercase());
    // Refuse before running Argon2 at all.
    if let Err(wait) = state
        .limiter
        .check(&ip_key, &LOGIN_PER_IP)
        .and_then(|_| state.limiter.check(&user_key, &LOGIN_PER_USER))
    {
        tracing::warn!("connexion bloquée ({ip_key}, {user_key})");
        return Ok(too_many(login_error(StatusCode::TOO_MANY_REQUESTS, username, blocked_message(wait)), wait));
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE username = ?")
            .bind(&username)
            .fetch_optional(&state.db)
            .await?;
    let ok_id = match row {
        Some((id, hash)) => verify_password(f.password, hash).await?.then_some(id),
        None => None,
    };
    let Some(id) = ok_id else {
        state.limiter.record_failure(&ip_key, &LOGIN_PER_IP);
        state.limiter.record_failure(&user_key, &LOGIN_PER_USER);
        // Slow down guessing a little.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        return Ok(login_error(
            StatusCode::UNAUTHORIZED,
            username,
            "Nom d'utilisateur ou mot de passe incorrect.".into(),
        ));
    };
    state.limiter.reset(&ip_key);
    state.limiter.reset(&user_key);
    let jar = start_session(&state, jar, &id).await?;
    Ok((jar, Redirect::to("/")).into_response())
}

pub async fn logout(
    State(state): State<AppState>,
    MaybeUser(user): MaybeUser,
    jar: CookieJar,
    Form(f): Form<CsrfForm>,
) -> AppResult<Response> {
    if let Some(u) = &user {
        u.check_csrf(&f.csrf)?;
    }
    if let Some(c) = jar.get(SESSION_COOKIE) {
        sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(c.value())
            .execute(&state.db)
            .await?;
    }
    let jar = jar.remove(Cookie::build(SESSION_COOKIE).path("/").build());
    Ok((jar, Redirect::to("/login")).into_response())
}
