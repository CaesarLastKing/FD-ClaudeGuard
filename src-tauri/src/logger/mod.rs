pub(crate) mod sanitize_ext;
mod writer;
pub use writer::flush_logger;

use crate::maintenance::sanitize_sensitive_text;
use serde::Serialize;
use serde_json::Value;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024; // 5 MB 单文件滚动上限（防止高频异常撑爆单日日志）
const RETENTION_DAYS: i64 = 30;
const DEDUP_WINDOW_SECS: i64 = 10;

/// 结构化运行日志记录（JSON Lines，严禁包含任何明文 Token / 邮箱 / 口令）
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredLogEntry {
    pub ts: String,
    pub level: String,
    pub module: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

/// 运行诊断日志目录：`%LOCALAPPDATA%\FDClaudeGuard\logs`
pub fn guard_logs_dir() -> PathBuf {
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("FDClaudeGuard")
        .join("logs")
}

/// 当日结构化日志文件路径：`%LOCALAPPDATA%\FDClaudeGuard\logs\guard-runtime-YYYYMMDD.jsonl`
pub fn today_log_file_in(dir: &Path) -> PathBuf {
    let date = chrono::Local::now().format("%Y%m%d");
    dir.join(format!("guard-runtime-{date}.jsonl"))
}

/// 递归脱敏 JSON Value 中的全部键名与字符串字段（含敏感键名强制兜底）
fn sanitize_json_value(v: Value) -> Value {
    sanitize_ext::sanitize_json_value_with(v, sanitize_sensitive_text)
}

/// 写入一条结构化运行事件日志（非阻塞投递至专用写线程，带事件名、耗时与扩展字段，自动全量脱敏）
pub fn log_event(
    level: &str,
    module: &str,
    event: &str,
    duration_ms: Option<u64>,
    message: impl AsRef<str>,
    meta: Option<Value>,
) {
    // 单元测试环境下不污染宿主机真实运行日志目录（显式路径单测请直接调用 write_structured_to_dir）
    #[cfg(test)]
    {
        let _ = (level, module, event, duration_ms, message.as_ref(), meta);
    }
    #[cfg(not(test))]
    {
        writer::send_async(writer::LogRecordPayload {
            dir: guard_logs_dir(),
            level: level.to_string(),
            module: module.to_string(),
            event: event.to_string(),
            duration_ms,
            message: message.as_ref().to_string(),
            meta,
        });
    }
}

/// 便捷日志写入（自动生成 event="log"，非阻塞投递至专用写线程）
pub fn write_log(level: &str, module: &str, message: &str) {
    #[cfg(test)]
    {
        let _ = (level, module, message);
    }
    #[cfg(not(test))]
    {
        writer::send_async(writer::LogRecordPayload {
            dir: guard_logs_dir(),
            level: level.to_string(),
            module: module.to_string(),
            event: "log".to_string(),
            duration_ms: None,
            message: message.to_string(),
            meta: None,
        });
    }
}

pub fn log_info(module: &str, message: impl AsRef<str>) {
    write_log("INFO", module, message.as_ref());
}

pub fn log_warn(module: &str, message: impl AsRef<str>) {
    write_log("WARN", module, message.as_ref());
}

pub fn log_error(module: &str, message: impl AsRef<str>) {
    write_log("ERROR", module, message.as_ref());
}

/// 「吞错但留痕」统一入口（AGENTS.md 第 5 节）：替代 `.ok()` / `let _ =` 静默丢弃 `Result` 的写法。
/// `event` 用稳定的蛇形事件名（如 `flushdns_failed`），错误文本自动脱敏。
pub fn log_swallow(module: &str, event: &str, err: &dyn std::fmt::Display) {
    log_event("WARN", module, event, None, err.to_string(), None);
}

/// 带原因码与耗时的失败日志（`reason` 如 timeout / io_error / parse_error / not_ready）。
pub fn log_failure(
    module: &str,
    event: &str,
    reason: &str,
    duration_ms: Option<u64>,
    message: impl AsRef<str>,
    meta: Option<Value>,
) {
    let mut m = serde_json::json!({ "reason": reason });
    if let (Some(extra), Some(obj)) = (meta, m.as_object_mut()) {
        obj.insert("detail".into(), extra);
    }
    log_event("WARN", module, event, duration_ms, message, Some(m));
}

/// 写入指定目录（JSONL 格式，自动脱敏 + 单文件超 5MB 自动归档滚动；通过专用写线程复用文件句柄落盘）
pub fn write_structured_to_dir(
    dir: &Path,
    level: &str,
    module: &str,
    event: &str,
    duration_ms: Option<u64>,
    message: &str,
    meta: Option<Value>,
) -> Result<(), String> {
    writer::send_sync(writer::LogRecordPayload {
        dir: dir.to_path_buf(),
        level: level.to_string(),
        module: module.to_string(),
        event: event.to_string(),
        duration_ms,
        message: message.to_string(),
        meta,
    })
}

/// 清理超过 30 天的历史运行日志
pub fn cleanup_old_logs() {
    let dir = guard_logs_dir();
    let _ = cleanup_old_logs_in(&dir, RETENTION_DAYS);
}

pub fn cleanup_old_logs_in(dir: &Path, retention_days: i64) -> usize {
    cleanup_old_logs_in_at(dir, retention_days, chrono::Local::now())
}

pub(super) fn cleanup_old_logs_in_at(
    dir: &Path,
    retention_days: i64,
    now_dt: chrono::DateTime<chrono::Local>,
) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let cutoff = now_dt - chrono::Duration::days(retention_days);
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str());
        if ext != Some("jsonl") && ext != Some("log") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if crate::config::is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
            continue;
        }
        if let Ok(modified) = meta.modified() {
            let dt: chrono::DateTime<chrono::Local> = modified.into();
            if dt < cutoff && crate::config::remove_file_safe(&path).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// 读取当日最近 N 行脱敏 JSONL 运行日志（行数不足时按时间倒序续读当日归档文件，受总字节上限约束）
pub fn read_recent_logs(max_lines: usize) -> Vec<String> {
    flush_logger();
    read_recent_logs_in(&guard_logs_dir(), max_lines)
}

pub fn read_recent_logs_in(dir: &Path, max_lines: usize) -> Vec<String> {
    let max_total_bytes = ((max_lines as u64).saturating_mul(2048)).clamp(32 * 1024, 512 * 1024);
    read_recent_logs_in_with_budget(dir, max_lines, max_total_bytes)
}

/// 解析当日归档日志名后缀 `{HHMMSS}-{mmm}[-{seq}]` 以进行精确时间倒序排序（避免 `"10" < "2"` 词法偏差）
fn parse_archive_sort_key(file_name: &str, archive_prefix: &str) -> Option<(String, u32)> {
    let rest = file_name
        .strip_prefix(archive_prefix)?
        .strip_suffix(".jsonl")?;
    let mut parts = rest.split('-');
    let hms = parts.next()?;
    let ms = parts.next()?;
    if hms.len() != 6 || ms.len() != 3 || !hms.bytes().all(|b| b.is_ascii_digit()) || !ms.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = match parts.next() {
        Some(s) => s.parse::<u32>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((format!("{hms}-{ms}"), seq))
}

/// 从单个常规日志文件尾部读取最多 `byte_budget` 字节并解析非空行（返回 `(行列表, 实际读取字节数)`）
fn read_tail_lines_bounded(path: &Path, byte_budget: u64) -> Option<(Vec<String>, u64)> {
    if byte_budget == 0 {
        return None;
    }
    let sym_meta = fs::symlink_metadata(path).ok()?;
    if crate::config::is_reparse_or_symlink_meta(&sym_meta) || !sym_meta.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let start_offset = file_len.saturating_sub(byte_budget);
    if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
        return None;
    }
    let mut buf = Vec::new();
    if file.take(byte_budget).read_to_end(&mut buf).is_err() {
        return None;
    }
    let bytes_read = buf.len() as u64;
    let raw = String::from_utf8_lossy(&buf);
    let mut iter = raw.trim_start_matches('\u{FEFF}').lines();
    if start_offset > 0 {
        // 丢弃可能截断的首行残片
        let _ = iter.next();
    }
    let lines: Vec<String> = iter
        .filter(|l| !l.trim().is_empty())
        .map(ToString::to_string)
        .collect();
    Some((lines, bytes_read))
}

pub(crate) fn read_recent_logs_in_with_budget(
    dir: &Path,
    max_lines: usize,
    max_total_bytes: u64,
) -> Vec<String> {
    if max_lines == 0 || max_total_bytes == 0 {
        return Vec::new();
    }
    let date = chrono::Local::now().format("%Y%m%d").to_string();
    let today_stem = format!("guard-runtime-{date}");
    let active_path = dir.join(format!("{today_stem}.jsonl"));
    let archive_prefix = format!("{today_stem}-");

    // 按时间从新到旧排列候选文件：当日活动文件最先，其次当日归档文件按时间戳/序号倒序
    let mut candidates: Vec<PathBuf> = Vec::new();
    if active_path.exists() {
        candidates.push(active_path);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        type ArchiveEntry = (Option<(String, u32)>, Option<std::time::SystemTime>, String, PathBuf);
        let mut archives: Vec<ArchiveEntry> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.starts_with(&archive_prefix) || !fname.ends_with(".jsonl") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if crate::config::is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
                continue;
            }
            let parsed_key = parse_archive_sort_key(&fname, &archive_prefix);
            let mtime = meta.modified().ok();
            archives.push((parsed_key, mtime, fname, path));
        }
        archives.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        candidates.extend(archives.into_iter().map(|(_, _, _, p)| p));
    }

    let mut remaining_lines = max_lines;
    let mut remaining_bytes = max_total_bytes;
    let mut reverse_chunks: Vec<Vec<String>> = Vec::new();

    for path in candidates {
        if remaining_lines == 0 || remaining_bytes == 0 {
            break;
        }
        let Some((lines, bytes_read)) = read_tail_lines_bounded(&path, remaining_bytes) else {
            continue;
        };
        remaining_bytes = remaining_bytes.saturating_sub(bytes_read);
        if lines.is_empty() {
            continue;
        }
        let take_slice = if lines.len() > remaining_lines {
            lines[lines.len() - remaining_lines..].to_vec()
        } else {
            lines
        };
        remaining_lines = remaining_lines.saturating_sub(take_slice.len());
        reverse_chunks.push(take_slice);
    }

    reverse_chunks.reverse();
    reverse_chunks.into_iter().flatten().collect()
}

/// 采集最近 N 天（默认 7 天）的脱敏 `guard-runtime-*.jsonl` 文件，供诊断包自动打包
pub fn collect_recent_jsonl_files(days: i64) -> Vec<(String, String)> {
    flush_logger();
    collect_recent_jsonl_files_in(&guard_logs_dir(), days)
}

pub fn collect_recent_jsonl_files_in(dir: &Path, days: i64) -> Vec<(String, String)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let cutoff = chrono::Local::now() - chrono::Duration::days(days);
    let mut files: Vec<(String, String)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().to_string();
        if !file_name.starts_with("guard-runtime-") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if crate::config::is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
            continue;
        }
        if let Ok(modified) = meta.modified() {
            let dt: chrono::DateTime<chrono::Local> = modified.into();
            if dt < cutoff {
                continue;
            }
        }
        if let Ok(raw) = crate::config::read_text_bounded_safe(&path, 8 * 1024 * 1024) {
            // 二次保险结构化 JSONL 强脱敏：逐行按 JSON 值递归脱敏再序列化，确保 100% 合法 JSONL 语法零损坏
            let sanitized = raw
                .lines()
                .map(|line| {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                        let clean = crate::maintenance::sanitize_json_value_for_telemetry(val);
                        serde_json::to_string(&clean)
                            .unwrap_or_else(|_| crate::maintenance::sanitize_for_telemetry(line))
                    } else {
                        crate::maintenance::sanitize_for_telemetry(line)
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            files.push((file_name, sanitized));
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    files
}

/// 在资源管理器中打开运行日志目录
pub fn open_logs_directory() -> Result<String, String> {
    let dir = guard_logs_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("创建日志目录失败: {e}"))?;
    let dir_str = dir.to_string_lossy().to_string();

    #[cfg(windows)]
    {
        crate::config::system_command("explorer")
            .arg(&dir_str)
            .spawn()
            .map_err(|e| format!("打开日志目录失败: {e}"))?;
    }

    Ok(dir_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn writes_sanitized_jsonl_logs_and_collects_recent_7d() {
        let dir = tempdir().unwrap();
        write_structured_to_dir(
            dir.path(),
            "INFO",
            "preflight",
            "audit_done",
            Some(321),
            "user alice@example.com token Bearer eyJhbGci1234567890 ip 104.28.192.44",
            Some(serde_json::json!({ "email": "bob@test.org", "failed": ["sys_ipv6"] })),
        )
        .unwrap();
        write_structured_to_dir(
            dir.path(),
            "WARN",
            "mihomo",
            "pipe_retry",
            Some(25),
            "pipe busy retry=1",
            None,
        )
        .unwrap();

        let lines = read_recent_logs_in(dir.path(), 10);
        assert_eq!(lines.len(), 2);
        let parsed0: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(parsed0["module"], "preflight");
        assert_eq!(parsed0["event"], "audit_done");
        assert_eq!(parsed0["durationMs"], 321);
        let msg0 = parsed0["message"].as_str().unwrap();
        assert!(!msg0.contains("alice@example.com"));
        assert!(!msg0.contains("eyJhbGci1234567890"));
        assert!(!msg0.contains("104.28.192.44"));
        assert!(msg0.contains(crate::protocol::REDACT_PLACEHOLDER));
        assert_eq!(parsed0["meta"]["email"], crate::protocol::REDACT_PLACEHOLDER);

        let collected = collect_recent_jsonl_files_in(dir.path(), 7);
        assert_eq!(collected.len(), 1);
        assert!(collected[0].0.starts_with("guard-runtime-"));
        assert!(collected[0].0.ends_with(".jsonl"));
    }

    #[test]
    fn throttles_identical_high_frequency_warn_logs_within_window() {
        let dir = tempdir().unwrap();
        for _ in 0..8 {
            write_structured_to_dir(
                dir.path(),
                "WARN",
                "updater",
                "log",
                None,
                "经本机代理检查更新失败，自动回退直连重试",
                None,
            )
            .unwrap();
        }
        write_structured_to_dir(
            dir.path(),
            "WARN",
            "updater",
            "log",
            None,
            "直连检查恢复正常",
            None,
        )
        .unwrap();

        let lines = read_recent_logs_in(dir.path(), 20);
        assert_eq!(lines.len(), 3, "8 次相同高频 WARN 应压缩为首条 + 1 条合并汇总 + 新日志");
        assert!(lines[1].contains("[高频重复日志已合并 ×7]"), "实得: {}", lines[1]);
    }

    #[test]
    fn cleanup_old_logs_removes_expired_regular_files_and_skips_dirs() {
        let dir = tempdir().unwrap();
        let old_log = dir.path().join("guard-runtime-20200101.jsonl");
        let keep_txt = dir.path().join("notes.txt");
        let fake_dir = dir.path().join("subdir.jsonl");
        fs::write(&old_log, "{\"msg\":\"old\"}\n").unwrap();
        fs::write(&keep_txt, "keep").unwrap();
        fs::create_dir(&fake_dir).unwrap();

        // retention_days = -1 使得 cutoff 在未来（now + 1 day），刚创建的普通日志文件即视为已过期
        let removed = cleanup_old_logs_in(dir.path(), -1);
        assert_eq!(removed, 1, "仅应安全删除过期的普通 .jsonl/.log 文件");
        assert!(!old_log.exists(), "过期日志文件应已被 remove_file_safe 删除");
        assert!(keep_txt.exists(), "非日志后缀文件必须保留");
        assert!(fake_dir.exists(), "同名 .jsonl 目录必须跳过不得误删");
    }
}

#[cfg(test)]
#[path = "domain_f_tests.rs"]
mod domain_f_tests;
