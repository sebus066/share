//! Free space on the disk that holds the uploads, so an upload that cannot fit
//! is refused up front instead of filling the disk half-way.

use std::path::Path;

use axum::{Json, extract::State};
use serde::Serialize;

use crate::{AppState, auth::AuthUser, error::AppResult, util::format_size};

/// Size and free space of a filesystem, in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Space {
    /// Space this process may use (blocks available to non-root users).
    pub free: u64,
    pub total: u64,
}

#[cfg(unix)]
pub fn space(path: &Path) -> Option<Space> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs only writes into the zeroed struct we pass.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)] // field types differ between Linux and macOS
    let unit = if s.f_frsize > 0 { s.f_frsize as u64 } else { s.f_bsize as u64 };
    #[allow(clippy::unnecessary_cast)]
    Some(Space { free: s.f_bavail as u64 * unit, total: s.f_blocks as u64 * unit })
}

#[cfg(not(unix))]
pub fn space(_path: &Path) -> Option<Space> {
    None
}

/// Bytes still expected by uploads in progress (announced but not received).
pub async fn pending_bytes(state: &AppState) -> AppResult<u64> {
    let pending: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(f.size - f.uploaded), 0) FROM files f
         JOIN shares s ON s.id = f.share_id WHERE s.completed = 0",
    )
    .fetch_one(&state.db)
    .await?;
    Ok(pending.max(0) as u64)
}

/// Disk status shown to signed-in users and used to accept or refuse uploads.
#[derive(Clone, Serialize)]
pub struct DiskInfo {
    pub free: u64,
    pub total: u64,
    /// Kept free on purpose (`SHARE_MIN_FREE_MB`).
    pub reserve: u64,
    /// Already promised to uploads in progress.
    pub pending: u64,
    /// What a new upload may still use: free − reserve − pending.
    pub usable: u64,
    pub free_text: String,
    pub total_text: String,
    pub usable_text: String,
    /// Percentage of the disk in use (0–100).
    pub used_pct: u8,
    /// Less than 10 % or 2 Go left for new uploads.
    pub low: bool,
}

impl DiskInfo {
    pub fn new(space: Space, reserve: u64, pending: u64) -> Self {
        let usable = space.free.saturating_sub(reserve).saturating_sub(pending);
        let used_pct = if space.total > 0 {
            (space.total.saturating_sub(space.free) as f64 / space.total as f64 * 100.0).round().min(100.0) as u8
        } else {
            0
        };
        DiskInfo {
            free: space.free,
            total: space.total,
            reserve,
            pending,
            usable,
            free_text: format_size(space.free as i64),
            total_text: format_size(space.total as i64),
            usable_text: format_size(usable as i64),
            used_pct,
            low: usable < space.total / 10 || usable < 2 * 1024 * 1024 * 1024,
        }
    }
}

/// Current disk status, or `None` when the platform cannot tell.
pub async fn info(state: &AppState) -> AppResult<Option<DiskInfo>> {
    let Some(space) = space(&state.cfg.data_dir) else {
        return Ok(None);
    };
    Ok(Some(DiskInfo::new(space, state.cfg.min_free_bytes, pending_bytes(state).await?)))
}

/// Marker file an external disk must hold. Without it (disk unplugged, so only the
/// empty mount point is left) nothing is written there.
const DISK_MARKER: &str = ".share-disque";

/// Names of the external disks plugged in right now (`SHARE_DISKS_DIR`).
pub fn external(state: &AppState) -> Vec<String> {
    let Some(entries) = state.cfg.disks_dir.as_ref().and_then(|d| std::fs::read_dir(d).ok()) else {
        return Vec::new();
    };
    let mut names: Vec<String> =
        entries.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| connected(state, n)).collect();
    names.sort();
    names
}

pub fn connected(state: &AppState, disk: &str) -> bool {
    state.cfg.disks_dir.as_ref().is_some_and(|d| d.join(disk).join(DISK_MARKER).is_file())
}

/// Status of the disk used by a folder of the shared cloud: `None` is the internal
/// one. An unplugged disk has no status.
pub async fn plain_info(state: &AppState, disk: Option<&str>) -> AppResult<Option<DiskInfo>> {
    let Some(name) = disk else { return info(state).await };
    if !connected(state, name) {
        return Ok(None);
    }
    let dir = state.cfg.plain_dir(disk);
    Ok(dir.parent().and_then(space).map(|s| DiskInfo::new(s, state.cfg.min_free_bytes, 0)))
}

/// `GET /api/disk`: refreshed by the pages every few seconds.
pub async fn api_disk(State(state): State<AppState>, AuthUser(_): AuthUser) -> AppResult<Json<Option<DiskInfo>>> {
    Ok(Json(info(&state).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn usable_subtracts_reserve_and_pending() {
        let d = DiskInfo::new(Space { free: 10 * GB, total: 100 * GB }, GB, 3 * GB);
        assert_eq!(d.usable, 6 * GB);
        assert_eq!(d.used_pct, 90);
        assert!(d.low); // 6 Go < 10 % of 100 Go
        let nearly_full = DiskInfo::new(Space { free: GB / 2, total: 100 * GB }, GB, 0);
        assert_eq!(nearly_full.usable, 0);
        let roomy = DiskInfo::new(Space { free: 80 * GB, total: 100 * GB }, GB, 0);
        assert!(!roomy.low);
    }

    #[test]
    fn reads_this_machine() {
        let s = space(Path::new(".")).expect("statvfs");
        assert!(s.total > 0 && s.free <= s.total);
    }
}
