//! Administration du serveur : sauvegarde complète et mise à jour.
//!
//! La mise à jour n'a pas accès à Docker : l'application écrit seulement une
//! demande dans le dossier de données. Un petit script sur l'hôte (voir
//! `deploy/share-update.sh`) la lit, puis relance l'image. Le script écrit son
//! résultat dans un fichier d'état que la page d'administration affiche.

use std::process::Stdio;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, header},
    response::{IntoResponse, Redirect, Response},
};
use tokio_util::io::ReaderStream;

use crate::{
    AppState,
    auth::{AdminUser, CsrfForm},
    error::{AppError, AppResult},
    util::{now, random_id},
};

/// Fichier écrit par l'administrateur pour demander une mise à jour.
pub const UPDATE_REQUEST: &str = "update-request";
/// Dernier résultat écrit par le script de mise à jour de l'hôte.
pub const UPDATE_STATUS: &str = "update-status";

/// Version de l'application (celle de l'image en cours d'exécution).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// État affiché dans la page d'administration.
pub struct UpdateInfo {
    pub version: &'static str,
    /// Une demande attend le script de l'hôte.
    pub pending: bool,
    /// Dernière ligne écrite par le script (date et résultat).
    pub status: Option<String>,
    /// Dernière release publiée sur GitHub, si elle est connue.
    pub latest: Option<String>,
    /// La release publiée est plus récente que la version installée.
    pub newer: bool,
}

pub async fn update_info(state: &AppState) -> UpdateInfo {
    let dir = &state.cfg.data_dir;
    let latest = crate::version::latest_tag().await;
    let newer = latest.as_deref().is_some_and(|l| crate::version::is_newer(l, VERSION));
    UpdateInfo {
        latest,
        newer,
        version: VERSION,
        pending: tokio::fs::try_exists(dir.join(UPDATE_REQUEST)).await.unwrap_or(false),
        status: tokio::fs::read_to_string(dir.join(UPDATE_STATUS))
            .await
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    }
}

/// `POST /admin/update` : demande la mise à jour de l'image.
pub async fn update_request(
    State(state): State<AppState>,
    AdminUser(me): AdminUser,
    axum::Form(f): axum::Form<CsrfForm>,
) -> AppResult<Response> {
    me.check_csrf(&f.csrf)?;
    tokio::fs::write(state.cfg.data_dir.join(UPDATE_REQUEST), now().to_string()).await?;
    Ok(Redirect::to("/admin#mise-a-jour").into_response())
}

/// `GET /admin/backup` : archive `.tar.gz` de la base et des fichiers chiffrés.
///
/// La base est copiée à chaud avec `VACUUM INTO`, ce qui donne une copie
/// cohérente même pendant des envois. L'archive est streamée : elle n'est pas
/// stockée en entier sur le disque.
pub async fn backup(State(state): State<AppState>, AdminUser(_me): AdminUser) -> AppResult<Response> {
    let data = state.cfg.data_dir.clone();
    let work = data.join(format!("backup-{}", random_id(12)));
    tokio::fs::create_dir_all(&work).await?;
    let snapshot = work.join("share.db");
    if let Err(e) = sqlx::query("VACUUM INTO ?")
        .bind(snapshot.to_string_lossy().into_owned())
        .execute(&state.db)
        .await
    {
        let _ = tokio::fs::remove_dir_all(&work).await;
        return Err(e.into());
    }

    let mut child = tokio::process::Command::new("tar")
        .arg("-czf")
        .arg("-")
        .arg("-C")
        .arg(&work)
        .arg("share.db")
        .arg("-C")
        .arg(&data)
        .arg("uploads")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            tracing::error!("sauvegarde : impossible de lancer tar : {e}");
            AppError::Internal("Sauvegarde impossible (tar absent).".into())
        })?;
    let stdout = child.stdout.take().ok_or_else(|| AppError::Internal("Sauvegarde impossible.".into()))?;
    // Nettoyage une fois tar terminé (ou interrompu par la fermeture de la connexion).
    tokio::spawn(async move {
        let _ = child.wait().await;
        let _ = tokio::fs::remove_dir_all(&work).await;
    });

    let name = format!("share-sauvegarde-{}.tar.gz", chrono::Utc::now().format("%Y-%m-%d-%H%M"));
    Ok((
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/gzip")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")).unwrap_or(HeaderValue::from_static("attachment")),
            ),
        ],
        Body::from_stream(ReaderStream::new(stdout)),
    )
        .into_response())
}
