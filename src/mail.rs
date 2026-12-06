//! Envoi d'e-mails par SMTP (réinitialisation du mot de passe).

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};

use crate::{
    Smtp,
    error::{AppError, AppResult},
};

/// Journalise la cause réelle sans rien montrer de plus à l'utilisateur.
fn mail_error(step: &str, e: impl std::fmt::Display) -> AppError {
    tracing::error!("e-mail ({step}) : {e}");
    AppError::Internal("L'e-mail n'a pas pu être envoyé. Réessayez plus tard.".into())
}

pub async fn send(smtp: &Smtp, to: &str, subject: &str, body: String) -> AppResult<()> {
    let from: Mailbox = smtp.from.parse().map_err(|e| mail_error("expéditeur", e))?;
    let to: Mailbox = to.parse().map_err(|e| mail_error("destinataire", e))?;
    let message = Message::builder()
        .from(from)
        .to(to)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|e| mail_error("message", e))?;

    // Port 465 : TLS dès la connexion ; sinon STARTTLS (587 en général).
    let mut transport = if smtp.port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
    }
    .map_err(|e| mail_error("connexion", e))?
    .port(smtp.port);
    if let (Some(user), Some(password)) = (&smtp.user, &smtp.password) {
        transport = transport.credentials(Credentials::new(user.clone(), password.clone()));
    }
    transport.build().send(message).await.map_err(|e| mail_error("envoi", e))?;
    Ok(())
}
