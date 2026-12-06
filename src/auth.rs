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
    views::{LoginPage, Nav, ProfilePage, SetupPage, render, render_with_status},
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

pub async fn start_session(state: &AppState, jar: CookieJar, user_id: &str) -> AppResult<CookieJar> {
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
pub async fn create_user(
    state: &AppState,
    username: &str,
    email: &str,
    password: String,
    is_admin: bool,
) -> AppResult<Option<String>> {
    let id = random_id(16);
    let hash = hash_password(password).await?;
    let res = sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(username) DO NOTHING",
    )
    .bind(&id)
    .bind(username)
    .bind(email)
    .bind(hash)
    .bind(is_admin)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok((res.rows_affected() == 1).then_some(id))
}

/// Règles du nom d'utilisateur ; renvoie le message d'erreur à afficher.
pub fn validate_username(username: &str) -> Option<&'static str> {
    if username.is_empty() || username.chars().count() > 64 {
        return Some("Le nom d'utilisateur doit faire entre 1 et 64 caractères.");
    }
    if !username.chars().all(|c| c.is_alphanumeric() || "._-@".contains(c)) {
        return Some("Le nom d'utilisateur ne peut contenir que des lettres, chiffres, « . », « _ », « - » et « @ ».");
    }
    None
}

/// Checks a new username and password; returns the error message to show.
pub fn validate_credentials(username: &str, password: &str) -> Option<&'static str> {
    if let Some(e) = validate_username(username) {
        return Some(e);
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Some("Le mot de passe doit faire au moins 8 caractères.");
    }
    None
}

/// Forme minimale d'une adresse e-mail : une seule @, un domaine avec un point.
pub fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    email.len() <= 254
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && !email.chars().any(|c| c.is_whitespace())
}

/// Vrai si une autre adresse que celle de `except` (ou toute adresse si `None`) porte déjà `email`.
pub async fn email_taken(state: &AppState, email: &str, except: Option<&str>) -> AppResult<bool> {
    let row: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .fetch_optional(&state.db)
        .await?;
    Ok(row.is_some_and(|(id,)| Some(id.as_str()) != except))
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
    email: String,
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
    let email = f.email.trim().to_lowercase();
    let error = validate_credentials(&username, &f.password)
        .or_else(|| (!valid_email(&email)).then_some("Adresse e-mail invalide."))
        .or_else(|| (f.password != f.confirm).then_some("Les deux mots de passe ne correspondent pas."));
    if let Some(e) = error {
        return Ok(render_with_status(
            StatusCode::BAD_REQUEST,
            &SetupPage { nav: Nav::default(), error: Some(e.into()), username },
        ));
    }
    // Only the very first account becomes admin; a concurrent setup loses on has_users.
    let Some(id) = create_user(&state, &username, &email, f.password, true).await? else {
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

// ---- Mon profil : adresse e-mail et mot de passe ----

#[derive(Deserialize)]
pub struct PasswordForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    current: String,
    password: String,
    confirm: String,
}

#[derive(Deserialize)]
pub struct UsernameForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    current: String,
    username: String,
}

#[derive(Deserialize)]
pub struct EmailForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    current: String,
    email: String,
}

/// La page de profil, avec l'adresse actuelle et un message optionnel.
async fn profile_page(state: &AppState, user: &User, status: StatusCode, error: Option<String>, notice: Option<String>) -> AppResult<Response> {
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&state.db)
        .await?;
    Ok(render_with_status(status, &ProfilePage {
        nav: Nav::from(user),
        username: user.username.clone(),
        is_admin: user.is_admin,
        email: email.unwrap_or_default(),
        error,
        notice,
    }))
}

/// Vérifie le mot de passe actuel du compte connecté.
async fn current_password_ok(state: &AppState, user: &User, current: &str) -> AppResult<bool> {
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&state.db)
        .await?;
    verify_password(current.to_string(), hash).await
}

/// `GET /profil`
pub async fn profile_get(State(state): State<AppState>, AuthUser(user): AuthUser) -> AppResult<Response> {
    profile_page(&state, &user, StatusCode::OK, None, None).await
}

/// `POST /profil/password` : le mot de passe actuel est demandé. Les autres
/// sessions du compte sont fermées ; celle-ci reste ouverte.
pub async fn profile_password(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Form(f): Form<PasswordForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let problem = if !current_password_ok(&state, &user, &f.current).await? {
        Some("Le mot de passe actuel est incorrect.")
    } else if f.password.chars().count() < MIN_PASSWORD_LEN {
        Some("Le nouveau mot de passe doit faire au moins 8 caractères.")
    } else if f.password != f.confirm {
        Some("Les deux nouveaux mots de passe ne correspondent pas.")
    } else {
        None
    };
    if let Some(message) = problem {
        return profile_page(&state, &user, StatusCode::BAD_REQUEST, Some(message.into()), None).await;
    }
    let new_hash = hash_password(f.password).await?;
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(new_hash)
        .bind(&user.id)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND csrf_token != ?")
        .bind(&user.id)
        .bind(&user.csrf)
        .execute(&state.db)
        .await?;
    profile_page(&state, &user, StatusCode::OK, None, Some("Mot de passe modifié. Vos autres appareils ont été déconnectés.".into())).await
}

/// `POST /profil/username` : change le nom de connexion (mot de passe actuel requis).
/// La session reste ouverte : elle est liée au compte, pas au nom.
pub async fn profile_username(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Form(f): Form<UsernameForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let username = f.username.trim().to_string();
    let taken: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE username = ? AND id != ?")
        .bind(&username)
        .bind(&user.id)
        .fetch_optional(&state.db)
        .await?;
    let problem = if !current_password_ok(&state, &user, &f.current).await? {
        Some("Le mot de passe actuel est incorrect.")
    } else if let Some(e) = validate_username(&username) {
        Some(e)
    } else if taken.is_some() {
        Some("Ce nom d'utilisateur est déjà pris.")
    } else {
        None
    };
    if let Some(message) = problem {
        return profile_page(&state, &user, StatusCode::BAD_REQUEST, Some(message.into()), None).await;
    }
    sqlx::query("UPDATE users SET username = ? WHERE id = ?")
        .bind(&username)
        .bind(&user.id)
        .execute(&state.db)
        .await?;
    // Le nom affiché vient de la session : on la relit pour la page suivante.
    let mut renamed = user.clone();
    renamed.username = username;
    profile_page(&state, &renamed, StatusCode::OK, None, Some("Nom d'utilisateur modifié.".into())).await
}

/// `POST /profil/email` : change l'adresse de réinitialisation (mot de passe actuel requis).
pub async fn profile_email(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Form(f): Form<EmailForm>,
) -> AppResult<Response> {
    user.check_csrf(&f.csrf)?;
    let email = f.email.trim().to_lowercase();
    let problem = if !current_password_ok(&state, &user, &f.current).await? {
        Some("Le mot de passe actuel est incorrect.")
    } else if !valid_email(&email) {
        Some("Adresse e-mail invalide.")
    } else if email_taken(&state, &email, Some(&user.id)).await? {
        Some("Cette adresse e-mail est déjà utilisée par un autre compte.")
    } else {
        None
    };
    if let Some(message) = problem {
        return profile_page(&state, &user, StatusCode::BAD_REQUEST, Some(message.into()), None).await;
    }
    sqlx::query("UPDATE users SET email = ? WHERE id = ?")
        .bind(&email)
        .bind(&user.id)
        .execute(&state.db)
        .await?;
    profile_page(&state, &user, StatusCode::OK, None, Some("Adresse e-mail enregistrée.".into())).await
}
