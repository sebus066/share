use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

use crate::views::{MessagePage, Nav, render_with_status};

#[derive(Debug)]
pub enum AppError {
    NotFound,
    Forbidden,
    BadRequest(String),
    Internal(String),
}

pub type AppResult<T> = Result<T, AppError>;

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, title, message) = match self {
            AppError::NotFound => (StatusCode::NOT_FOUND, "Introuvable", "Cette page n'existe pas.".to_string()),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "Accès refusé", "Vous n'avez pas accès à cette page.".to_string()),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "Requête invalide", m),
            AppError::Internal(m) => {
                tracing::error!("erreur interne : {m}");
                (StatusCode::INTERNAL_SERVER_ERROR, "Erreur", "Une erreur interne est survenue.".to_string())
            }
        };
        render_with_status(
            status,
            &MessagePage { nav: Nav::default(), title: title.into(), message },
        )
    }
}

/// Same errors, as JSON, for the upload API used by `upload.js`.
pub struct ApiError(pub AppError);

pub type ApiResult<T> = Result<T, ApiError>;

impl<E: Into<AppError>> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self.0 {
            AppError::NotFound => (StatusCode::NOT_FOUND, "introuvable".to_string()),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "accès refusé".to_string()),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            AppError::Internal(m) => {
                tracing::error!("erreur interne : {m}");
                (StatusCode::INTERNAL_SERVER_ERROR, "erreur interne".to_string())
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        AppError::Internal(format!("base de données : {e}"))
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Internal(format!("fichier : {e}"))
    }
}

impl From<tokio::task::JoinError> for AppError {
    fn from(e: tokio::task::JoinError) -> Self {
        AppError::Internal(format!("tâche : {e}"))
    }
}
