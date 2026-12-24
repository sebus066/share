//! Page templates (in `templates/`) and the data they show.

use askama::Template;
use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};

use crate::{auth::User, disk::DiskInfo};

/// Header navigation: who is signed in.
#[derive(Default)]
pub struct Nav {
    pub username: Option<String>,
    pub is_admin: bool,
    /// Anti-CSRF token of the session (empty when signed out).
    pub csrf: String,
}

impl Nav {
    pub fn from(u: &User) -> Self {
        Nav { username: Some(u.username.clone()), is_admin: u.is_admin, csrf: u.csrf.clone() }
    }

    /// Address used to build share links (see `Config::public_url`).
    pub fn base_url(&self) -> &'static str {
        BASE_URL.get().map(String::as_str).unwrap_or("")
    }

    /// Version of the program, from Cargo.toml (shown in the footer).
    pub fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }
}

static BASE_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_base_url(url: String) {
    let _ = BASE_URL.set(url);
}

pub fn render<T: Template>(t: &T) -> Response {
    render_with_status(StatusCode::OK, t)
}

pub fn render_with_status<T: Template>(status: StatusCode, t: &T) -> Response {
    match t.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(e) => {
            tracing::error!("rendu du gabarit : {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Erreur de rendu").into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "message.html")]
pub struct MessagePage {
    pub nav: Nav,
    pub title: String,
    pub message: String,
}

#[derive(Template)]
#[template(path = "setup.html")]
pub struct SetupPage {
    pub nav: Nav,
    pub error: Option<String>,
    pub username: String,
}

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginPage {
    pub nav: Nav,
    pub error: Option<String>,
    pub username: String,
}

pub struct ShareRow {
    pub id: String,
    pub title: String,
    pub files: i64,
    pub size: String,
    pub downloads: String,
    pub expires: String,
    pub created: String,
    pub protected: bool,
    pub active: bool,
    /// Algorithm name when the share is end-to-end encrypted.
    pub encryption: Option<&'static str>,
    /// The key is in the link: the dashboard can only copy it from this browser's storage.
    pub link_key: bool,
}

#[derive(Template)]
#[template(path = "drive.html")]
pub struct DrivePage {
    pub nav: Nav,
}

#[derive(Template)]
#[template(path = "plain.html")]
pub struct PlainPage {
    pub nav: Nav,
    pub disk: Option<DiskInfo>,
}

#[derive(Template)]
#[template(path = "home.html")]
pub struct HomePage {
    pub nav: Nav,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub struct DashboardPage {
    pub nav: Nav,
    pub shares: Vec<ShareRow>,
    /// Shares still reachable (not expired or used up).
    pub active: usize,
    /// Shares that are end-to-end encrypted.
    pub encrypted: usize,
    pub disk: Option<DiskInfo>,
}

#[derive(Template)]
#[template(path = "new.html")]
pub struct NewPage {
    pub nav: Nav,
    pub max_size: Option<String>,
    /// 0 when unlimited; read by upload.js.
    pub max_size_bytes: u64,
    pub disk: Option<DiskInfo>,
}

pub struct PublicShare {
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    pub expires: Option<String>,
    pub downloads_left: Option<i64>,
    pub total_size: String,
    pub enc: Option<PublicEnc>,
}

/// What the page script needs to decrypt an end-to-end encrypted share.
pub struct PublicEnc {
    pub algo: String,
    pub label: &'static str,
    pub passphrase: bool,
    pub salt: String,
    pub check: String,
}

pub struct FileRow {
    pub id: String,
    pub name: String,
    pub size: String,
    /// Stored size in bytes (ciphertext size for encrypted shares).
    pub bytes: i64,
    /// Position in an encrypted share.
    pub index: i64,
}

impl FileRow {
    /// Short extension shown on the file icon ("pdf", "zip"…), or "fich".
    pub fn ext(&self) -> String {
        match self.name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && (1..=4).contains(&ext.chars().count()) => ext.to_lowercase(),
            _ => "fich".into(),
        }
    }
}

#[derive(Template)]
#[template(path = "share.html")]
pub struct PublicPage {
    pub nav: Nav,
    pub share: PublicShare,
    pub files: Vec<FileRow>,
    pub is_owner: bool,
}

#[derive(Template)]
#[template(path = "password.html")]
pub struct PasswordPage {
    pub nav: Nav,
    pub id: String,
    pub title: String,
    pub error: Option<String>,
}

pub struct UserRow {
    pub id: String,
    pub username: String,
    /// Recovery address (empty when not set).
    pub email: String,
    pub is_admin: bool,
    pub is_me: bool,
    pub shares: i64,
    /// Disk space taken by the user's shares and cloud.
    pub size: String,
    /// Quota in Mo for the form field (empty = no limit).
    pub quota_mb: String,
    pub created: String,
}

/// A share as the administrator sees it: enough to clean up, nothing to open.
pub struct AdminShareRow {
    /// Internal row number, used to delete (not the share id, which is the link).
    pub key: i64,
    pub owner: String,
    pub title: String,
    pub files: i64,
    pub size: String,
    pub downloads: String,
    pub created: String,
    pub expires: String,
    pub encrypted: bool,
    pub protected: bool,
    pub active: bool,
    pub state: &'static str,
}

#[derive(Template)]
#[template(path = "profile.html")]
pub struct ProfilePage {
    pub nav: Nav,
    pub username: String,
    pub is_admin: bool,
    /// Recovery address (empty when not set yet).
    pub email: String,
    pub error: Option<String>,
    /// Confirmation after a successful change.
    pub notice: Option<String>,
}

#[derive(Template)]
#[template(path = "forgot.html")]
pub struct ForgotPage {
    pub nav: Nav,
    /// Whether the server can send e-mails.
    pub enabled: bool,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "reset.html")]
pub struct ResetPage {
    pub nav: Nav,
    /// Token to resend with the new password.
    pub token: String,
    /// The link is unknown, used or expired.
    pub invalid: bool,
    pub done: bool,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "invite.html")]
pub struct InvitePage {
    pub nav: Nav,
    /// Invitation token to resend with the form.
    pub token: String,
    /// Address the account must use (fixed by the invitation).
    pub email: String,
    pub username: String,
    /// The link is unknown, used or expired.
    pub invalid: bool,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "admin.html")]
pub struct AdminPage {
    pub nav: Nav,
    pub update: crate::maintenance::UpdateInfo,
    pub users: Vec<UserRow>,
    pub all_shares: Vec<AdminShareRow>,
    pub error: Option<String>,
    pub disk: Option<DiskInfo>,
}
