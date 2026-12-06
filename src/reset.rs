//! Mot de passe oublié : un lien de réinitialisation envoyé à l'adresse e-mail
//! du compte. Le jeton n'est valable qu'une heure et qu'une fois ; seul son
//! condensé SHA-256 est stocké.

use axum::{
    Form,
    extract::{Query, State},
    http::StatusCode,
    response::Response,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    AppState,
    auth::{MIN_PASSWORD_LEN, valid_email},
    error::AppResult,
    mail,
    util::{hash_password, now, random_id},
    views::{ForgotPage, Nav, ResetPage, render, render_with_status},
};

const LINK_SECONDS: i64 = 60 * 60;
/// Pas plus d'un e-mail de réinitialisation toutes les cinq minutes par compte.
const RESEND_SECONDS: i64 = 5 * 60;
const GENERIC_SENT: &str = "Si cette adresse correspond à un compte, un lien de réinitialisation vient d'être envoyé. Pensez à regarder vos courriers indésirables.";

pub fn digest(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// L'identifiant du compte si le jeton est valide et non expiré.
async fn valid_token(state: &AppState, token: &str) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar("SELECT user_id FROM password_resets WHERE token_hash = ? AND expires_at > ?")
        .bind(digest(token))
        .bind(now())
        .fetch_optional(&state.db)
        .await?)
}

#[derive(Deserialize)]
pub struct ForgotForm {
    email: String,
}

/// `GET /mot-de-passe-oublie`
pub async fn forgot_page(State(state): State<AppState>) -> Response {
    render(&ForgotPage {
        nav: Nav::default(),
        enabled: state.cfg.smtp.is_some(),
        message: None,
        error: None,
    })
}

/// `POST /mot-de-passe-oublie` : la réponse est la même que l'adresse existe
/// ou non, pour ne pas révéler quels comptes existent.
pub async fn forgot_submit(State(state): State<AppState>, Form(f): Form<ForgotForm>) -> AppResult<Response> {
    let Some(smtp) = &state.cfg.smtp else {
        return Ok(render_with_status(StatusCode::BAD_REQUEST, &ForgotPage {
            nav: Nav::default(),
            enabled: false,
            message: None,
            error: Some("La réinitialisation par e-mail n'est pas activée sur ce serveur. Demandez à l'administrateur.".into()),
        }));
    };
    let email = f.email.trim().to_lowercase();
    if valid_email(&email) {
        let account: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE email = ?")
            .bind(&email)
            .fetch_optional(&state.db)
            .await?;
        if let Some((uid,)) = account {
            let last: Option<i64> = sqlx::query_scalar("SELECT MAX(created_at) FROM password_resets WHERE user_id = ?")
                .bind(&uid)
                .fetch_one(&state.db)
                .await?;
            if last.is_none_or(|t| now() - t >= RESEND_SECONDS) {
                let token = random_id(43);
                sqlx::query("DELETE FROM password_resets WHERE user_id = ?").bind(&uid).execute(&state.db).await?;
                sqlx::query("INSERT INTO password_resets (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
                    .bind(digest(&token))
                    .bind(&uid)
                    .bind(now())
                    .bind(now() + LINK_SECONDS)
                    .execute(&state.db)
                    .await?;
                let link = format!("{}/reinitialiser?token={token}", state.cfg.public_url);
                let body = format!(
                    "Bonjour,\n\nPour choisir un nouveau mot de passe sur share, ouvrez ce lien. Il est valable une heure et ne fonctionne qu'une fois :\n\n{link}\n\nSi vous n'avez rien demandé, ignorez ce message : votre mot de passe ne change pas.\n"
                );
                // Un échec d'envoi est journalisé ; la réponse reste identique.
                if let Err(e) = mail::send(smtp, &email, "share : réinitialisation du mot de passe", body).await {
                    tracing::error!("réinitialisation : envoi échoué pour un compte ({e:?})");
                }
            }
        }
    }
    Ok(render(&ForgotPage {
        nav: Nav::default(),
        enabled: true,
        message: Some(GENERIC_SENT.into()),
        error: None,
    }))
}

#[derive(Deserialize)]
pub struct TokenQuery {
    token: Option<String>,
}

/// `GET /reinitialiser?token=…`
pub async fn reset_page(State(state): State<AppState>, Query(q): Query<TokenQuery>) -> AppResult<Response> {
    let token = q.token.unwrap_or_default();
    let valid = !token.is_empty() && valid_token(&state, &token).await?.is_some();
    Ok(render(&ResetPage {
        nav: Nav::default(),
        token: if valid { token } else { String::new() },
        invalid: !valid,
        done: false,
        error: None,
    }))
}

#[derive(Deserialize)]
pub struct ResetForm {
    token: String,
    password: String,
    confirm: String,
}

/// `POST /reinitialiser` : change le mot de passe, puis ferme toutes les sessions du compte.
pub async fn reset_submit(State(state): State<AppState>, Form(f): Form<ResetForm>) -> AppResult<Response> {
    let Some(uid) = valid_token(&state, &f.token).await? else {
        return Ok(render_with_status(StatusCode::BAD_REQUEST, &ResetPage {
            nav: Nav::default(),
            token: String::new(),
            invalid: true,
            done: false,
            error: None,
        }));
    };
    let problem = if f.password.chars().count() < MIN_PASSWORD_LEN {
        Some("Le mot de passe doit faire au moins 8 caractères.")
    } else if f.password != f.confirm {
        Some("Les deux mots de passe ne correspondent pas.")
    } else {
        None
    };
    if let Some(message) = problem {
        return Ok(render_with_status(StatusCode::BAD_REQUEST, &ResetPage {
            nav: Nav::default(),
            token: f.token,
            invalid: false,
            done: false,
            error: Some(message.into()),
        }));
    }
    let hash = hash_password(f.password).await?;
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(hash)
        .bind(&uid)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM password_resets WHERE user_id = ?").bind(&uid).execute(&state.db).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(&uid).execute(&state.db).await?;
    Ok(render(&ResetPage {
        nav: Nav::default(),
        token: String::new(),
        invalid: false,
        done: true,
        error: None,
    }))
}
