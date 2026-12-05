use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier},
};
use chrono::{Local, TimeZone};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use crate::error::{AppError, AppResult};

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Random base62 string from the OS random generator (through UUID v4).
pub fn random_id(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        // A v4 UUID holds 122 random bits; 20 base62 digits use about 119 of them.
        let mut n = uuid::Uuid::new_v4().as_u128();
        for _ in 0..20 {
            if out.len() == len {
                break;
            }
            out.push(ALPHABET[(n % 62) as usize] as char);
            n /= 62;
        }
    }
    out
}

/// At most this many Argon2 computations run at once, so a flood of sign-in
/// attempts cannot take every CPU core (each one is deliberately slow).
static ARGON2_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn argon2_slot() -> AppResult<tokio::sync::SemaphorePermit<'static>> {
    ARGON2_SLOTS
        .acquire()
        .await
        .map_err(|e| AppError::Internal(format!("argon2 : {e}")))
}

/// Hashes on a blocking thread: Argon2 is deliberately slow.
pub async fn hash_password(password: String) -> AppResult<String> {
    let _slot = argon2_slot().await?;
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| AppError::Internal(format!("argon2 : {e}")))
    })
    .await?
}

pub async fn verify_password(password: String, hash: String) -> AppResult<bool> {
    let _slot = argon2_slot().await?;
    Ok(tokio::task::spawn_blocking(move || {
        Argon2::default()
            .verify_password(password.as_bytes(), hash.as_str())
            .is_ok()
    })
    .await?)
}

pub fn format_size(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    const UNITS: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", bytes.max(0), UNITS[0])
    } else {
        format!("{:.1} {}", v, UNITS[i]).replace('.', ",")
    }
}

pub fn format_date(ts: i64) -> String {
    match Local.timestamp_opt(ts, 0).single() {
        Some(d) => d.format("%d/%m/%Y à %H:%M").to_string(),
        None => "?".into(),
    }
}

/// `Content-Disposition` that always downloads, with a UTF-8 filename.
pub fn content_disposition(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' })
        .collect();
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii,
        utf8_percent_encode(name, NON_ALPHANUMERIC)
    )
}

/// Keeps only the last path component and drops control characters.
pub fn sanitize_filename(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = base.chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim();
    if clean.is_empty() || clean == "." || clean == ".." {
        return None;
    }
    Some(clean.chars().take(255).collect())
}

/// Whether `s` is non-empty unpadded base64url of at most `max` characters
/// (how the browser sends ciphertext of encrypted shares).
pub fn is_b64url(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Optional text field from a form or JSON body: trimmed, empty means absent.
pub fn opt_text(v: Option<String>, max: usize) -> AppResult<Option<String>> {
    match v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(s) if s.chars().count() > max => {
            Err(AppError::BadRequest(format!("Texte trop long ({max} caractères maximum).")))
        }
        other => Ok(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_check() {
        assert!(is_b64url("aZ09-_", 10));
        assert!(!is_b64url("", 10));
        assert!(!is_b64url("abc=", 10));
        assert!(!is_b64url("a/b", 10));
        assert!(!is_b64url("abcdef", 5));
    }

    #[test]
    fn random_ids_have_requested_length_and_alphabet() {
        for len in [1, 12, 20, 43] {
            let id = random_id(len);
            assert_eq!(id.len(), len);
            assert!(id.bytes().all(|b| ALPHABET.contains(&b)));
        }
        assert_ne!(random_id(12), random_id(12));
    }

    #[test]
    fn sanitizes_filenames() {
        assert_eq!(sanitize_filename("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_filename("C:\\a\\b.txt").as_deref(), Some("b.txt"));
        assert_eq!(sanitize_filename("a\nb.txt").as_deref(), Some("ab.txt"));
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("  "), None);
    }

    #[test]
    fn formats_sizes() {
        assert_eq!(format_size(512), "512 o");
        assert_eq!(format_size(1536), "1,5 Ko");
        assert_eq!(format_size(5 * 1024 * 1024 * 1024), "5,0 Go");
    }

    #[test]
    fn content_disposition_encodes_unicode() {
        let h = content_disposition("rapport é\"x.pdf");
        assert!(h.starts_with("attachment; filename=\"rapport __x.pdf\""));
        assert!(h.contains("filename*=UTF-8''rapport%20%C3%A9%22x%2Epdf"));
    }

    #[tokio::test]
    async fn password_roundtrip() {
        let h = hash_password("correct horse".into()).await.unwrap();
        assert!(verify_password("correct horse".into(), h.clone()).await.unwrap());
        assert!(!verify_password("wrong".into(), h).await.unwrap());
    }
}
