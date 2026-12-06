//! Vérifie si une version plus récente de share est publiée sur GitHub.
//!
//! Seule la dernière release publique est demandée (aucune donnée de
//! l'utilisateur n'est envoyée). Le résultat est gardé six heures, pour ne
//! pas interroger GitHub à chaque ouverture de la page d'administration.

use std::{sync::Mutex, time::Duration};

const LATEST_URL: &str = "https://api.github.com/repos/sebus066/share/releases/latest";
const CACHE_SECONDS: i64 = 6 * 60 * 60;

/// Dernier résultat : (moment de la vérification, tag trouvé ou `None`).
static CACHE: Mutex<Option<(i64, Option<String>)>> = Mutex::new(None);

/// Tag de la dernière release (par exemple `v0.2.0`), ou `None` si GitHub ne
/// répond pas ou qu'aucune release n'est publiée.
pub async fn latest_tag() -> Option<String> {
    let now = crate::util::now();
    if let Ok(cache) = CACHE.lock() {
        if let Some((at, tag)) = cache.as_ref() {
            if now - at < CACHE_SECONDS {
                return tag.clone();
            }
        }
    }
    let tag = tokio::task::spawn_blocking(fetch).await.ok().flatten();
    if let Ok(mut cache) = CACHE.lock() {
        *cache = Some((now, tag.clone()));
    }
    tag
}

fn fetch() -> Option<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let mut response = agent
        .get(LATEST_URL)
        .header("User-Agent", "share-server")
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| tracing::warn!("version : GitHub injoignable ({e})"))
        .ok()?;
    let body = response.body_mut().read_to_string().ok()?;
    let json: serde_json::Value = serde_json::from_str(&body).ok()?;
    json.get("tag_name").and_then(|t| t.as_str()).map(str::to_string)
}

/// Version numérique `x.y.z` d'un tag (`v` facultatif), ou `None` si elle n'est pas lisible.
fn parse(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.trim_start_matches('v').split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// Vrai si `latest` est une version strictement plus récente que `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((parse(latest), parse(current)), (Some(l), Some(c)) if l > c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("1.0.0", "0.9.9"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(!is_newer("v0.1.0", "0.2.0"));
        assert!(!is_newer("nightly", "0.1.0"));
    }
}
