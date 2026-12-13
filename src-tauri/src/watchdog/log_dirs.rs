use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

type CachedLogDirs = (Option<Instant>, Vec<PathBuf>);

/// 缓存本机 Claude 日志目录列表（60s TTL），避免反复遍历 Windows `LocalAppData\Packages` 上百个 UWP 目录
fn discover_claude_log_dirs_with_refresh(force_refresh: bool) -> Vec<PathBuf> {
    static CACHED_DIRS: OnceLock<Mutex<CachedLogDirs>> = OnceLock::new();
    let lock = CACHED_DIRS.get_or_init(|| Mutex::new((None, Vec::new())));
    if !force_refresh {
        if let Ok(guard) = lock.lock() {
            if let Some(ts) = guard.0 {
                if ts.elapsed() < Duration::from_secs(60) {
                    return guard.1.clone();
                }
            }
        }
    }

    let mut dirs_to_check = Vec::new();
    if let Some(local) = dirs::data_local_dir() {
        dirs_to_check.push(local.join("Claude").join("logs"));
        // 兼容 MSIX 新版 Claude 桌面端（%LOCALAPPDATA%\Claude-Data\claude_*\logs）
        let claude_data = local.join("Claude-Data");
        if crate::config::ensure_no_reparse_point_in_path(&claude_data, "扫描日志目录").is_ok() { // 候选目录不存在/含重解析点则跳过；重解析点拒绝在 discover_claude_log_files 统一留痕
            if let Ok(entries) = fs::read_dir(&claude_data) {
                for e in entries.flatten().take(256) {
                    let p = e.path();
                    if fs::symlink_metadata(&p)
                        .map(|m| m.is_dir() && !crate::config::is_reparse_or_symlink_meta(&m))
                        .unwrap_or(false)
                    {
                        dirs_to_check.push(p.join("logs"));
                    }
                }
            }
        }
        let packages = local.join("Packages");
        if crate::config::ensure_no_reparse_point_in_path(&packages, "扫描 MSIX 目录").is_ok() { // 非 MSIX 安装无此目录，属常态
            if let Ok(entries) = fs::read_dir(&packages) {
                for e in entries.flatten().take(1024) {
                    let p = e.path();
                    if fs::symlink_metadata(&p)
                        .map(|m| crate::config::is_reparse_or_symlink_meta(&m))
                        .unwrap_or(true)
                    {
                        continue;
                    }
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.contains("claude") || n.contains("anthropic") {
                        dirs_to_check.push(
                            p.join("LocalCache")
                                .join("Roaming")
                                .join("Claude")
                                .join("logs"),
                        );
                        dirs_to_check.push(
                            p.join("LocalCache")
                                .join("Local")
                                .join("Claude")
                                .join("logs"),
                        );
                    }
                }
            }
        }
    }
    if let Some(roaming) = dirs::config_dir() {
        dirs_to_check.push(roaming.join("Claude").join("logs"));
    }
    dirs_to_check.sort();
    dirs_to_check.dedup();

    if let Ok(mut guard) = lock.lock() {
        *guard = (Some(Instant::now()), dirs_to_check.clone());
    }
    dirs_to_check
}

pub(super) fn discover_claude_log_dirs_cached() -> Vec<PathBuf> {
    discover_claude_log_dirs_with_refresh(false)
}

/// 返回本机当前已存在且无重解析点风险的 Claude 日志目录列表，专供 Windows `FindFirstChangeNotificationW` 零轮询监听
pub fn discover_existing_claude_log_dirs(force_refresh: bool) -> Vec<PathBuf> {
    discover_claude_log_dirs_with_refresh(force_refresh)
        .into_iter()
        .filter(|dir| {
            dir.is_dir()
                && crate::config::ensure_no_reparse_point_in_path(dir, "监听 Claude 日志目录")
                    .is_ok()
        })
        .collect()
}
