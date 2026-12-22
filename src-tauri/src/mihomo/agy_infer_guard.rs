//! AGY 推理 400 被动哨兵与同出口 IP 推理受限持久化模块（方案 A1）。
//!
//! 职责边界：
//! - 增量扫描本机 `%APPDATA%\orca\agy-sessions\*\log\acp-server-*.log`（支持测试注入任意根目录）；
//! - 仅扫描最近 24 小时内有写入的最多 48 个日志，按 `(path, offset)` 增量读尾部（单次 ≤ 256KB）；
//! - 捕获 `FAILED_PRECONDITION (code 400): User location is not supported` / `LOCATION_NOT_ELIGIBLE` 后按「当前锁点 + 15s 切点宽限 + 非批量核验」防误判归因；
//! - 原子持久化至 `~/.fd-claude-guard/agy-infer-restricted.json`，同 `exit_ip` 节点自动关联 72h，IP 变更或过期自动失效。

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use chrono::{Datelike, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::Manager;

pub(crate) use super::agy_infer_probe::win_job::is_symlink_or_reparse_point;

/// 同出口 IP 推理受限记录有效期：72 小时
pub const AGY_INFER_RESTRICT_TTL_SECS: i64 = 72 * 3600;
/// 仅扫描最近 24 小时内修改过的日志
const LOG_ACTIVE_WINDOW_SECS: i64 = 24 * 3600;
/// 单轮最多扫描日志数
pub const MAX_SCANNED_LOGS: usize = 48;
/// 单文件单次增量读取上限（256KB）
const MAX_READ_BYTES: u64 = 256 * 1024;
/// 独立哨兵扫描周期（秒）
const GUARD_POLL_INTERVAL_SECS: u64 = 15;
/// Mihomo 实时节点不可用时的暂缓告警节流间隔（秒）
const DEFERRED_WARN_THROTTLE_SECS: u64 = 300;
/// 去重分钟桶保留窗口（分钟）
const BUCKET_RETENTION_MINUTES: i64 = 10;
/// 游标缓存上限（超出后淘汰最旧游标，防长期运行内存增长）
const MAX_TRACKED_CURSORS: usize = 128;
/// 仅归因距离当前时间 ≤ 5 分钟的新鲜 400 报错（防止冷启动或历史旧日志错嫁给当前节点）
pub const INFER_400_FRESH_WINDOW_SECS: i64 = 300;

/// 单条 AGY 推理 400 限区持久化记录（按节点名与脱敏出口 IP 双索引）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyInferRestrictionRecord {
    pub node_name: String,
    pub exit_ip: String,
    pub reason: String,
    pub last_seen_unix: i64,
    pub hit_count: u32,
}

/// 持久化索引结构（保存于 `~/.fd-claude-guard/agy-infer-restricted.json`）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyInferRestrictionStore {
    #[serde(default)]
    pub by_ip: HashMap<String, AgyInferRestrictionRecord>,
    #[serde(default)]
    pub by_node: HashMap<String, AgyInferRestrictionRecord>,
}

/// 单次日志增量扫描命中的 400 推理限区事件
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyInfer400Hit {
    pub seen_unix: i64,
    pub reason: String,
    pub source_file: String,
}

/// 日志增量读取游标状态（跨轮复用，绝不重复全量扫旧日志）
#[derive(Debug, Default)]
pub struct LogScanCursorState {
    pub initialized: bool,
    pub cursors: HashMap<PathBuf, (u64, u64)>,
    pub cursor_last_seen_unix: HashMap<PathBuf, i64>,
    pub seen_minute_buckets: HashSet<(PathBuf, i64)>,
}

fn restriction_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("agy-infer-restricted.json"))
}

fn restriction_store_lock() -> &'static RwLock<AgyInferRestrictionStore> {
    static STORE: OnceLock<RwLock<AgyInferRestrictionStore>> = OnceLock::new();
    STORE.get_or_init(|| {
        let loaded = restriction_store_path()
            .and_then(|p| {
                if matches!(fs::symlink_metadata(&p), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
                    return None;
                }
                match crate::config::read_text_bounded_safe(&p, 4 * 1024 * 1024) {
                    Ok(raw) => Some(raw),
                    Err(e) => {
                        crate::logger::log_swallow("agy_infer_guard", "restriction_store_read_failed", &e);
                        None
                    }
                }
            })
            .and_then(|raw| {
                serde_json::from_str::<AgyInferRestrictionStore>(raw.trim_start_matches('\u{feff}'))
                    .inspect_err(|e| crate::logger::log_swallow("agy_infer_guard", "restriction_store_parse_failed", e))
                    .ok() // swallow-ok: 已通过 inspect_err 留痕，损坏文件回退空索引
            })
            .unwrap_or_default();
        RwLock::new(loaded)
    })
}

fn cursor_state_lock() -> &'static Mutex<LogScanCursorState> {
    static STATE: OnceLock<Mutex<LogScanCursorState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(LogScanCursorState::default()))
}

fn persist_restriction_store(store: &mut AgyInferRestrictionStore) {
    prune_expired_restrictions_in_store(store, Utc::now().timestamp());
    let Some(path) = restriction_store_path() else { return; };
    match serde_json::to_string_pretty(store) {
        Ok(text) => {
            if let Err(e) = crate::config::atomic_write_text_safe(&path, &text, "写入 AGY 推理受限缓存失败") {
                crate::logger::log_failure(
                    "agy_infer_guard", "restriction_store_write_failed", "io_error",
                    None, format!("写入 AGY 推理受限缓存失败：{e}"), None,
                );
            }
        }
        Err(e) => crate::logger::log_swallow("agy_infer_guard", "restriction_store_serialize_failed", &e),
    }
}

/// 纯函数：清理超过 72h（`AGY_INFER_RESTRICT_TTL_SECS`）有效期的推理受限索引条目
pub fn prune_expired_restrictions_in_store(store: &mut AgyInferRestrictionStore, now_unix: i64) -> usize {
    let before = store.by_ip.len() + store.by_node.len();
    store
        .by_ip
        .retain(|_, r| now_unix.saturating_sub(r.last_seen_unix) <= AGY_INFER_RESTRICT_TTL_SECS);
    store
        .by_node
        .retain(|_, r| now_unix.saturating_sub(r.last_seen_unix) <= AGY_INFER_RESTRICT_TTL_SECS);
    before.saturating_sub(store.by_ip.len() + store.by_node.len())
}

/// 纯函数：判断当前状态是否满足防误判归因条件
pub fn can_attribute_infer_400(
    current_node: &str,
    recent_intentional_switch: bool,
    deep_audit_or_in_place_running: bool,
) -> bool {
    let node = current_node.trim();
    if node.is_empty()
        || node.eq_ignore_ascii_case("DIRECT")
        || node.eq_ignore_ascii_case("REJECT")
        || node.eq_ignore_ascii_case("REJECT-DROP")
        || node.eq_ignore_ascii_case("COMPATIBLE")
    {
        return false;
    }
    !recent_intentional_switch && !deep_audit_or_in_place_running
}

/// 纯函数：判定 ISO-8601 行及其前 8 词内的日志级别（`None`=非 ISO；`Some(Some(true))`=明确错误级；`Some(Some(false))`=非错误级；`Some(None)`=无级别标签）
fn inspect_iso_line_level(line: &str) -> Option<Option<bool>> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?.trim_matches(|c| matches!(c, '(' | ')' | '<' | '>' | '[' | ']' | ','));
    let b = first.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-'
        || !b[0..4].iter().chain(&b[5..7]).chain(&b[8..10]).all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let strip = |s: &str| {
        s.trim_matches(|c| matches!(c, '(' | ')' | '<' | '>' | '[' | ']' | ',' | ':' | '"' | '\''))
            .to_ascii_uppercase()
    };
    for tok in parts.take(8) {
        let clean = strip(tok);
        let val = match clean.split_once('=') {
            Some(("LEVEL" | "LVL" | "SEVERITY" | "LOG_LEVEL", v)) => strip(v),
            Some(_) => continue,
            None => clean,
        };
        match val.as_str() {
            "ERROR" | "ERR" | "FATAL" | "CRIT" | "CRITICAL" => return Some(Some(true)),
            "INFO" | "INF" | "WARN" | "WARNING" | "WRN" | "DEBUG" | "DBG" | "TRACE" | "TRC" | "VERBOSE" | "NOTICE" => {
                return Some(Some(false));
            }
            _ => {}
        }
    }
    Some(None)
}

/// 纯函数：判断单行日志是否带有明确的非错误级前缀（glog `I`/`W`/`D`/`T` 或 ISO-8601 后前 8 词内的 `INFO`/`WARN`/`DEBUG`/`TRACE` 等变体）
fn has_non_error_log_level(line: &str) -> bool {
    let bytes = line.trim_start().as_bytes();
    if bytes.len() >= 6 && matches!(bytes[0], b'I' | b'W' | b'D' | b'T') && bytes[1..5].iter().all(|b| b.is_ascii_digit()) && bytes[5] == b' ' {
        return true;
    }
    inspect_iso_line_level(line) == Some(Some(false))
}

/// 纯函数：校验行内是否具备结构化服务端错误上下文（防无错误级的 ISO 行或裸关键词误杀）
fn has_structured_error_context(low: &str) -> bool {
    const CTX_MARKERS: [&str; 14] = [
        "failed_precondition", "code 400", "status 400", "\"code\":400", "\"code\": 400", "http 400",
        "rejected request", "aicode", "streamgeneratecontent", "rpc error", "grpc", "error:", "\"error\"", "err:",
    ];
    CTX_MARKERS.iter().any(|m| low.contains(m))
}

/// 纯函数：识别明显属于用户对话/模型回显/工具输出载荷的行，防止对话文案反杀误封健康节点
fn is_echo_or_conversation_payload(low: &str) -> bool {
    const ECHO_MARKERS: [&str; 10] = [
        "\"role\":\"user\"", "\"role\": \"user\"", "\"role\":\"assistant\"", "\"role\": \"assistant\"",
        "\"role\":\"model\"", "user_prompt", "tool_output", "chat_message", "assistant_response", "conversation_turn",
    ];
    ECHO_MARKERS.iter().any(|m| low.contains(m))
}

/// 纯函数：识别单行日志是否命中 AGY 推理 400 地区不支持错误（严禁 `I`/`W` 级 INFO/WARN 行、无上下文 ISO 行或对话回显反杀）
pub fn is_agy_infer_400_line(line: &str) -> bool {
    if has_non_error_log_level(line) { return false; }
    let low = line.to_ascii_lowercase();
    if is_echo_or_conversation_payload(&low) { return false; }
    let iso_level = inspect_iso_line_level(line);
    let has_ctx = has_structured_error_context(&low);
    if matches!(iso_level, Some(None)) && !has_ctx { return false; }
    if low.contains("location_not_eligible") {
        if has_ctx { return true; }
        if iso_level.is_some() { return iso_level == Some(Some(true)); }
        let body = line.split_once("] ").map(|(_, rest)| rest.trim()).unwrap_or_else(|| line.trim());
        return body.eq_ignore_ascii_case("location_not_eligible");
    }
    if !low.contains("user location is not supported") && !low.contains("location is not supported") {
        return false;
    }
    ["failed_precondition", "code 400", "status 400", "\"code\":400", "\"code\": 400", "http 400"]
        .iter()
        .any(|k| low.contains(k))
}

/// 纯函数：从日志文件名提取 4 位年份（如 `acp-server-20261221-102600.log`）
pub fn extract_year_from_log_filename(filename: &str, fallback_year: i32) -> i32 {
    let bytes = filename.as_bytes();
    for i in 0..bytes.len().saturating_sub(7) {
        if bytes[i..i + 8].iter().all(|b| b.is_ascii_digit()) {
            if let Ok(year_str) = std::str::from_utf8(&bytes[i..i + 4]) {
                if let Ok(y) = year_str.parse::<i32>() {
                    if (2020..=2100).contains(&y) {
                        return y;
                    }
                }
            }
        }
    }
    fallback_year
}

fn resolve_glog_local_timestamp(year: i32, mm: u32, dd: u32, hh: u32, mi: u32, ss: u32) -> Option<i64> {
    let dt = NaiveDate::from_ymd_opt(year, mm, dd)?.and_hms_opt(hh, mi, ss)?;
    // glog 行首为本机本地时间，优先按 Local 时区换算为 Unix 秒，避免跨时区偏移 7~8 小时
    Some(Local.from_local_datetime(&dt).earliest().map(|t| t.timestamp()).unwrap_or_else(|| Utc.from_utc_datetime(&dt).timestamp()))
}

fn local_naive_to_unix(ndt: &NaiveDateTime) -> i64 {
    Local
        .from_local_datetime(ndt)
        .earliest()
        .map(|t| t.timestamp())
        .unwrap_or_else(|| Utc.from_utc_datetime(ndt).timestamp())
}

/// 纯函数：解析错误/致命级 glog 行首时间戳（仅放行 `E`/`F`，严禁 `I`/`W`）或非低级别 ISO-8601 前缀
pub fn parse_glog_line_timestamp(line: &str, year: i32, now_unix: i64) -> Option<i64> {
    if has_non_error_log_level(line) {
        return None;
    }
    let trimmed = line.trim_start();
    let bytes = trimmed.as_bytes();
    let now_year = Local
        .timestamp_opt(now_unix, 0)
        .single()
        .map(|dt| dt.year())
        .or_else(|| chrono::DateTime::from_timestamp(now_unix, 0).map(|dt| dt.year()))
        .unwrap_or(year);
    if bytes.len() >= 14
        && matches!(bytes[0], b'E' | b'F')
        && bytes[1..5].iter().all(|b| b.is_ascii_digit())
        && bytes[5] == b' '
        && bytes[6..8].iter().all(|b| b.is_ascii_digit())
        && bytes[8] == b':'
        && bytes[9..11].iter().all(|b| b.is_ascii_digit())
        && bytes[11] == b':'
        && bytes[12..14].iter().all(|b| b.is_ascii_digit())
    {
        let mm = trimmed[1..3].parse::<u32>().unwrap_or(0);
        let dd = trimmed[3..5].parse::<u32>().unwrap_or(0);
        let hh = trimmed[6..8].parse::<u32>().unwrap_or(99);
        let mi = trimmed[9..11].parse::<u32>().unwrap_or(99);
        let ss = trimmed[12..14].parse::<u32>().unwrap_or(99);
        if let Some(ts) = resolve_glog_local_timestamp(year, mm, dd, hh, mi, ss) {
            // 跨年补偿：仅当当前已进入次年（now_year > year）且旧年时间早于当前超 180 天，
            // 且 year + 1 落入 (-60s..=180d) 合理区间时才补偿，防止同年 01-01 旧日志在 12-31 被误算成未来新鲜 400
            if now_year > year && now_unix.saturating_sub(ts) > 180 * 86_400 {
                if let Some(next_ts) = resolve_glog_local_timestamp(year + 1, mm, dd, hh, mi, ss) {
                    let delta = now_unix.saturating_sub(next_ts);
                    if (-60..=180 * 86_400).contains(&delta) {
                        return Some(next_ts);
                    }
                }
            }
            return Some(ts);
        }
        // 非闰年启动的跨年日志在闰年 02/29 写入时，`year` 无 02/29，仅在 now_year > year 且合理区间内补查 `year + 1`
        if mm == 2 && dd == 29 && now_year > year {
            if let Some(next_ts) = resolve_glog_local_timestamp(year + 1, mm, dd, hh, mi, ss) {
                let delta = now_unix.saturating_sub(next_ts);
                if (-60..=180 * 86_400).contains(&delta) {
                    return Some(next_ts);
                }
            }
        }
    }
    // 兼容 ISO-8601 前缀（清理常见首尾 `[` `]` `,` 包裹；带时区按 RFC3339，无时区按本机 Local 时区解释并兼容小数秒）
    let mut parts = trimmed.split_whitespace();
    if let Some(raw_tok) = parts.next() {
        let tok = raw_tok.trim_matches(|c| matches!(c, '[' | ']' | ','));
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(tok) {
            return Some(dt.timestamp());
        }
        for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
            if let Ok(ndt) = NaiveDateTime::parse_from_str(tok, fmt) {
                return Some(local_naive_to_unix(&ndt));
            }
        }
        // 兼容空格分隔无时区时间（如 `2026-12-21 10:26:24.123`）
        if tok.len() == 10 && tok.as_bytes().get(4) == Some(&b'-') && tok.as_bytes().get(7) == Some(&b'-') {
            if let Some(raw_time) = parts.next() {
                let time_tok = raw_time.trim_matches(|c| matches!(c, '[' | ']' | ','));
                let combined = format!("{tok} {time_tok}");
                for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
                    if let Ok(ndt) = NaiveDateTime::parse_from_str(&combined, fmt) {
                        return Some(local_naive_to_unix(&ndt));
                    }
                }
            }
        }
    }
    None
}

/// 纯函数：将 400 推理限区原始行浓缩为脱敏简明摘要（绝不存储敏感 token 或用户正文）
pub fn summarize_infer_400_reason(line: &str) -> String {
    let low = line.to_ascii_lowercase();
    if low.contains("location_not_eligible") {
        "AGY 推理接口返回 400（LOCATION_NOT_ELIGIBLE：出口地区不支持推理）".to_string()
    } else if low.contains("user location is not supported") {
        "AGY 推理接口返回 FAILED_PRECONDITION (400)：User location is not supported".to_string()
    } else {
        "AGY 推理接口返回 400 地区不支持（FAILED_PRECONDITION）".to_string()
    }
}

/// 在指定根目录集合中收集最近 24h 内活跃的最多 48 个 `acp-server-*.log` 文件（拒绝根目录及子项符号链接/Junction）
fn collect_recent_acp_logs(roots: &[PathBuf], now_unix: i64) -> Vec<(i64, PathBuf)> {
    let mut found: Vec<(i64, PathBuf)> = Vec::new();
    for root in roots {
        let root_meta = match fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    crate::logger::log_swallow("agy_infer_guard", "scan_root_symlink_meta_failed", &e);
                }
                continue;
            }
        };
        if is_symlink_or_reparse_point(&root_meta) {
            crate::logger::log_event("WARN", "agy_infer_guard", "log_root_symlink_rejected", None, "跳过符号链接/Junction 扫描根目录以防任意目录遍历", None);
            continue;
        }
        if !root_meta.is_dir() { continue; }
        let entries = match fs::read_dir(root) {
            Ok(rd) => rd,
            Err(e) => { crate::logger::log_swallow("agy_infer_guard", "scan_root_read_dir_failed", &e); continue; }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => { crate::logger::log_swallow("agy_infer_guard", "entry_symlink_meta_failed", &e); continue; }
            };
            if is_symlink_or_reparse_point(&meta) {
                crate::logger::log_event("WARN", "agy_infer_guard", "log_symlink_rejected", None, "跳过符号链接/Junction 日志路径以防任意文件读取", None);
                continue;
            }
            if meta.is_file() {
                maybe_push_acp_log(&path, now_unix, &mut found);
            } else if meta.is_dir() {
                let log_dir = path.join("log");
                let target_dir = match fs::symlink_metadata(&log_dir) {
                    Ok(m) if is_symlink_or_reparse_point(&m) => {
                        crate::logger::log_event("WARN", "agy_infer_guard", "log_symlink_rejected", None, "跳过符号链接/Junction log 子目录", None);
                        continue;
                    }
                    Ok(m) if m.is_dir() => log_dir,
                    Ok(_) => path,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => path,
                    Err(e) => { crate::logger::log_swallow("agy_infer_guard", "dir_symlink_meta_failed", &e); continue; }
                };
                match fs::read_dir(&target_dir) {
                    Ok(sub_rd) => for sub in sub_rd.flatten() { maybe_push_acp_log(&sub.path(), now_unix, &mut found); },
                    Err(e) => crate::logger::log_swallow("agy_infer_guard", "scan_subdir_read_dir_failed", &e),
                }
            }
        }
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    found.truncate(MAX_SCANNED_LOGS);
    found
}

fn maybe_push_acp_log(path: &Path, now_unix: i64, out: &mut Vec<(i64, PathBuf)>) {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else { return; };
    if !name.starts_with("acp-server-") || !name.ends_with(".log") { return; }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "log_metadata_failed", &e); return; }
    };
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        crate::logger::log_event(
            "WARN", "agy_infer_guard", "log_symlink_rejected", None,
            format!("拒绝扫描非普通文件或符号链接日志：{name}"), None,
        );
        return;
    }
    let mtime_unix = meta
        .modified()
        .ok() // swallow-ok: 系统时钟或文件系统不支持 mtime 时回退 now_unix
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok()) // swallow-ok: 早于 UNIX_EPOCH 时回退 now_unix
        .map(|d| d.as_secs() as i64)
        .unwrap_or(now_unix);
    if now_unix.saturating_sub(mtime_unix) <= LOG_ACTIVE_WINDOW_SECS {
        out.push((mtime_unix, path.to_path_buf()));
    }
}

/// 纯函数：判定命中的 400 事件是否属于当前窗口内的新鲜报错（避免历史日志错嫁给当前节点）
pub fn is_fresh_infer_400_hit(seen_unix: i64, now_unix: i64) -> bool {
    let delta = now_unix.saturating_sub(seen_unix);
    (-60..=INFER_400_FRESH_WINDOW_SECS).contains(&delta)
}

/// 淘汰超过保留窗口的旧去重桶，并裁剪超过上限的旧游标，防止长期运行内存无限增长
fn prune_cursor_and_bucket_state(state: &mut LogScanCursorState, now_unix: i64) {
    let min_bucket = (now_unix / 60).saturating_sub(BUCKET_RETENTION_MINUTES);
    state.seen_minute_buckets.retain(|(_, b)| *b >= min_bucket);
    if state.cursors.len() > MAX_TRACKED_CURSORS {
        let mut entries: Vec<(i64, PathBuf)> = state
            .cursors
            .keys()
            .map(|p| (state.cursor_last_seen_unix.get(p).copied().unwrap_or(0), p.clone()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, old_path) in entries.into_iter().take(state.cursors.len() - MAX_TRACKED_CURSORS) {
            state.cursors.remove(&old_path);
            state.cursor_last_seen_unix.remove(&old_path);
        }
    }
}

/// 冷启动预热游标：将已存在日志文件的游标定位至当前 EOF，避免程序重启或首次扫描把历史旧节点的 400 错嫁给当前节点
pub fn prime_cursors_to_eof(roots: &[PathBuf], state: &mut LogScanCursorState, now_unix: i64) {
    for (_mtime, path) in collect_recent_acp_logs(roots, now_unix) {
        match fs::symlink_metadata(&path) {
            Ok(meta) if !is_symlink_or_reparse_point(&meta) && meta.is_file() => {
                let len = meta.len();
                state.cursors.insert(path.clone(), (len, len));
                state.cursor_last_seen_unix.insert(path, now_unix);
            }
            Ok(_) => {}
            Err(e) => crate::logger::log_swallow("agy_infer_guard", "prime_cursor_meta_failed", &e),
        }
    }
    prune_cursor_and_bucket_state(state, now_unix);
    state.initialized = true;
}

/// 将已确认落盘的命中分钟去重桶提交到状态（延后消费，防二次复核失败丢弃时吞掉同分钟紧随真实 400）
pub fn commit_seen_minute_buckets(state: &mut LogScanCursorState, buckets: &[(PathBuf, i64)], now_unix: i64) {
    state.seen_minute_buckets.extend(buckets.iter().cloned());
    prune_cursor_and_bucket_state(state, now_unix);
}

/// 增量扫描指定根目录下的 AGY 日志，仅暂存候选去重桶而不提前写入 `seen_minute_buckets`
pub fn scan_agy_logs_staged_in_roots(roots: &[PathBuf], state: &mut LogScanCursorState, now_unix: i64) -> Vec<(AgyInfer400Hit, (PathBuf, i64))> {
    prune_cursor_and_bucket_state(state, now_unix);
    let fallback_year = Local.timestamp_opt(now_unix, 0).single().map(|dt| dt.year())
        .or_else(|| chrono::DateTime::from_timestamp(now_unix, 0).map(|dt| dt.year()))
        .unwrap_or(2026);
    let (mut hits, mut batch_buckets) = (Vec::new(), HashSet::new());

    for (_mtime, path) in collect_recent_acp_logs(roots, now_unix) {
        match fs::symlink_metadata(&path) {
            Ok(m) if !is_symlink_or_reparse_point(&m) && m.is_file() => {}
            Ok(_) => continue,
            Err(e) => { crate::logger::log_swallow("agy_infer_guard", "log_symlink_recheck_failed", &e); continue; }
        }
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) => { crate::logger::log_swallow("agy_infer_guard", "log_open_failed", &e); continue; }
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(e) => { crate::logger::log_swallow("agy_infer_guard", "log_len_failed", &e); continue; }
        };
        let prev_offset = state.cursors.get(&path).map(|(off, _)| *off).unwrap_or(0);
        let mut start_offset = if file_len < prev_offset { 0 } else { prev_offset };
        if file_len == start_offset {
            state.cursors.insert(path.clone(), (file_len, file_len));
            state.cursor_last_seen_unix.insert(path, now_unix);
            continue;
        }
        let truncated_skip = file_len - start_offset > MAX_READ_BYTES;
        if truncated_skip { start_offset = file_len - MAX_READ_BYTES; }
        if let Err(e) = file.seek(SeekFrom::Start(start_offset)) {
            crate::logger::log_swallow("agy_infer_guard", "log_seek_failed", &e);
            continue;
        }
        let mut buf = vec![0u8; (file_len - start_offset) as usize];
        let n = match file.read(&mut buf) {
            Ok(n) => { buf.truncate(n); n }
            Err(e) => { crate::logger::log_swallow("agy_infer_guard", "log_read_failed", &e); continue; }
        };
        // 末尾游标仅推进到最后一个 '\n' 位置，防止流式半行漏检；256KB 跳读时跳过首个 '\n' 前的残片
        let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
            let next_off = if truncated_skip { start_offset + n as u64 } else { start_offset };
            state.cursors.insert(path.clone(), (next_off, file_len));
            state.cursor_last_seen_unix.insert(path, now_unix);
            continue;
        };
        let end_idx = last_nl + 1;
        state.cursors.insert(path.clone(), (start_offset + end_idx as u64, file_len));
        state.cursor_last_seen_unix.insert(path.clone(), now_unix);
        let parse_start = if truncated_skip {
            buf[..end_idx].iter().position(|&b| b == b'\n').map(|p| p + 1).unwrap_or(end_idx)
        } else { 0 };
        if parse_start >= end_idx { continue; }
        let filename = path.file_name().and_then(|s| s.to_str()).unwrap_or("acp-server.log");
        let log_year = extract_year_from_log_filename(filename, fallback_year);
        for line in String::from_utf8_lossy(&buf[parse_start..end_idx]).lines() {
            if !is_agy_infer_400_line(line) { continue; }
            let Some(seen_unix) = parse_glog_line_timestamp(line, log_year, now_unix) else { continue; };
            let bucket = (path.clone(), seen_unix / 60);
            if !state.seen_minute_buckets.contains(&bucket) && batch_buckets.insert(bucket.clone()) {
                hits.push((AgyInfer400Hit { seen_unix, reason: summarize_infer_400_reason(line), source_file: filename.to_string() }, bucket));
            }
        }
    }
    prune_cursor_and_bucket_state(state, now_unix);
    hits
}

/// 增量扫描指定根目录下的 AGY 日志，按 `(path, last_offset, file_len)` 仅读尾部新增字节并按 `(path, minute)` 去重
pub fn scan_agy_logs_in_roots(roots: &[PathBuf], state: &mut LogScanCursorState, now_unix: i64) -> Vec<AgyInfer400Hit> {
    let staged = scan_agy_logs_staged_in_roots(roots, state, now_unix);
    let buckets: Vec<(PathBuf, i64)> = staged.iter().map(|(_, b)| b.clone()).collect();
    commit_seen_minute_buckets(state, &buckets, now_unix);
    staged.into_iter().map(|(h, _)| h).collect()
}

const UNKNOWN_IP_HINT: &str = "（出口 IP 未知，换 IP 后需手动清除）";

fn append_unknown_ip_hint_if_needed(reason: &str, exit_ip: &str) -> String {
    if exit_ip.trim().is_empty() && !reason.contains("出口 IP 未知") {
        format!("{reason}{UNKNOWN_IP_HINT}")
    } else {
        reason.to_string()
    }
}

/// 纯函数：在内存中记录一条推理 400 限区命中（同时按 `node_name` 与 `exit_ip` 索引）
pub fn record_infer_restriction_in_store(
    store: &mut AgyInferRestrictionStore, node_name: &str, exit_ip: &str, reason: &str, seen_unix: i64,
) -> AgyInferRestrictionRecord {
    let (node, ip) = (node_name.trim().to_string(), exit_ip.trim().to_string());
    let annotated_reason = append_unknown_ip_hint_if_needed(reason, &ip);
    let prev = if !ip.is_empty() {
        store.by_ip.get(&ip).or_else(|| store.by_node.get(&node).filter(|r| r.exit_ip == ip))
    } else {
        store.by_node.get(&node)
    };
    let (last_seen_unix, merged_reason, hit_count) = match prev {
        Some(prev) => {
            // 仅当新事件时间戳不早于已有记录时才覆写 last_seen_unix 与 reason，防同轮多文件倒序覆盖更新记录
            let (ts, rsn) = if seen_unix >= prev.last_seen_unix {
                (seen_unix, annotated_reason)
            } else {
                (prev.last_seen_unix, append_unknown_ip_hint_if_needed(&prev.reason, &ip))
            };
            (ts, rsn, prev.hit_count.saturating_add(1))
        }
        None => (seen_unix, annotated_reason, 1),
    };
    let rec = AgyInferRestrictionRecord { node_name: node.clone(), exit_ip: ip.clone(), reason: merged_reason, last_seen_unix, hit_count };
    if !node.is_empty() { store.by_node.insert(node, rec.clone()); }
    if !ip.is_empty() { store.by_ip.insert(ip, rec.clone()); }
    rec
}

/// 纯函数：按节点名与当前出口 IP 查询未过期（≤ 72h）的推理 400 限区记录（同 IP 关联、72h 过期、换 IP 自动失效）
pub fn lookup_active_restriction_in_store(
    store: &AgyInferRestrictionStore, node_name: &str, current_exit_ip: &str, now_unix: i64,
) -> Option<AgyInferRestrictionRecord> {
    let ip = current_exit_ip.trim();
    if !ip.is_empty() {
        if let Some(rec) = store.by_ip.get(ip).filter(|r| now_unix.saturating_sub(r.last_seen_unix) <= AGY_INFER_RESTRICT_TTL_SECS) {
            return Some(rec.clone());
        }
    }
    let node = node_name.trim();
    if let Some(rec) = (!node.is_empty()).then(|| store.by_node.get(node)).flatten() {
        if now_unix.saturating_sub(rec.last_seen_unix) <= AGY_INFER_RESTRICT_TTL_SECS {
            if !ip.is_empty() && !rec.exit_ip.is_empty() && ip != rec.exit_ip { return None; }
            let mut out = rec.clone();
            out.reason = append_unknown_ip_hint_if_needed(&out.reason, &out.exit_ip);
            return Some(out);
        }
    }
    None
}

/// 纯函数：仅清除目标节点自身的 `by_node` 推理受限记录（绝不反查 `old.exit_ip` 清除 `by_ip` 或同 IP 兄弟节点）
pub fn clear_node_only_infer_restriction_in_store(store: &mut AgyInferRestrictionStore, node_name: &str) -> bool {
    let node = node_name.trim();
    !node.is_empty() && store.by_node.remove(node).is_some()
}

/// 纯函数：清除指定节点/出口 IP 的推理受限标记（用于用户手动重置重测），同步清理同 IP 兄弟节点残留
pub fn clear_infer_restriction_in_store(store: &mut AgyInferRestrictionStore, node_name: &str, exit_ip: &str) -> bool {
    let (mut removed, node, ip) = (false, node_name.trim(), exit_ip.trim());
    let mut target_ip = (!ip.is_empty()).then(|| ip.to_string());
    if !node.is_empty() {
        if let Some(old) = store.by_node.remove(node) {
            removed = true;
            if target_ip.is_none() && !old.exit_ip.is_empty() { target_ip = Some(old.exit_ip); }
        }
    }
    if let Some(target_ip) = target_ip {
        if store.by_ip.remove(&target_ip).is_some() { removed = true; }
        let before_nodes = store.by_node.len();
        store.by_node.retain(|_, r| r.exit_ip != target_ip);
        if store.by_node.len() != before_nodes { removed = true; }
    }
    removed
}

/// 查询全局持久化缓存中某节点/出口 IP 是否命中未过期的 AGY 推理 400 限区
pub fn get_active_infer_restriction(node_name: &str, current_exit_ip: &str) -> Option<AgyInferRestrictionRecord> {
    let now_unix = Utc::now().timestamp();
    match restriction_store_lock().read() {
        Ok(guard) => lookup_active_restriction_in_store(&guard, node_name, current_exit_ip, now_unix),
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "restriction_store_read_lock_poisoned", &e); None }
    }
}

/// 显式记录指定节点或出口 IP 的 AGY 推理限区 400 实锤并原子落盘（供事前最小推理验真直连写入）
pub fn record_active_infer_restriction(node_name: &str, exit_ip: &str, reason: &str) -> Option<AgyInferRestrictionRecord> {
    let now_unix = Utc::now().timestamp();
    let rec = match restriction_store_lock().write() {
        Ok(mut guard) => {
            let rec = record_infer_restriction_in_store(&mut guard, node_name, exit_ip, reason, now_unix);
            persist_restriction_store(&mut guard);
            Some(rec)
        }
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "restriction_store_write_lock_poisoned", &e); None }
    };
    if rec.is_some() {
        super::agy_auth_verify::invalidate_agy_auth_infer_verified_for_node_or_ip(node_name, (!exit_ip.trim().is_empty()).then_some(exit_ip.trim()));
    }
    rec
}

/// 显式清除指定节点或出口 IP 的 AGY 推理限区标记并落盘，同时失效对应缓存的 `infer_verified`
pub fn clear_active_infer_restriction(node_name: &str, exit_ip: &str) -> bool {
    let (changed, resolved_ip) = match restriction_store_lock().write() {
        Ok(mut guard) => {
            let mut ip = exit_ip.trim().to_string();
            if ip.is_empty() {
                if let Some(old) = guard.by_node.get(node_name.trim()) { ip = old.exit_ip.clone(); }
            }
            let changed = clear_infer_restriction_in_store(&mut guard, node_name, exit_ip);
            if changed { persist_restriction_store(&mut guard); }
            (changed, ip)
        }
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "restriction_store_write_lock_poisoned", &e); (false, exit_ip.trim().to_string()) }
    };
    super::agy_auth_verify::invalidate_agy_auth_infer_verified_for_node_or_ip(node_name, (!resolved_ip.is_empty()).then_some(resolved_ip.as_str()));
    changed
}

/// 仅清除目标节点自身的 `by_node` 推理限区标记并落盘（绝不反查 `old.exit_ip` 清除 `by_ip` 或同 IP 兄弟节点）
pub fn clear_node_only_infer_restriction(node_name: &str) -> bool {
    let changed = match restriction_store_lock().write() {
        Ok(mut guard) => {
            let changed = clear_node_only_infer_restriction_in_store(&mut guard, node_name);
            if changed { persist_restriction_store(&mut guard); }
            changed
        }
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "restriction_store_write_lock_poisoned", &e); false }
    };
    if changed { super::agy_auth_verify::invalidate_agy_auth_infer_verified_for_node_or_ip(node_name, None); }
    changed
}

fn default_agy_session_roots() -> Vec<PathBuf> {
    std::env::var_os("APPDATA")
        .map(|a| PathBuf::from(a).join("orca").join("agy-sessions"))
        .filter(|p| p.is_dir())
        .into_iter()
        .collect()
}

/// 纯函数：从快照 `exit_ip_masked` 中筛选真实可用的脱敏 IP（过滤 `"待探测出口 IP"` 等占位文案）
pub fn extract_usable_snapshot_exit_ip(raw: &str) -> Option<String> {
    let t = raw.trim();
    let ok = !t.is_empty()
        && t.bytes().any(|b| b.is_ascii_digit())
        && (t.contains('.') || t.contains(':'))
        && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'*' | b'-'));
    ok.then(|| t.to_string())
}

/// 解析当前节点脱敏出口 IP：仅采信明确绑定 `current_node` 的已核验持久化记录或内存地理缓存，未命中返回空串
fn resolve_exit_ip_for_infer_hit(current_node: &str) -> String {
    if let Some(ip) = super::get_fresh_verified_record(current_node).map(|r| r.masked_ip).filter(|s| !s.trim().is_empty()) {
        return ip;
    }
    match super::verified_geo_cache().read() {
        Ok(guard) => guard
            .get(current_node)
            .filter(|g| g.updated_at.elapsed().as_secs() < super::VERIFIED_GEO_CACHE_TTL_SECS)
            .map(|g| g.masked_ip.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_default(),
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "verified_geo_cache_read_poisoned", &e); String::new() }
    }
}

/// 纯函数：核验快照节点与 Mihomo 实时 `Claude-Fixed` 选定节点一致（Fail-Closed：未取到或不一致均拒绝归因）
pub fn is_live_node_consistent_for_infer_attribution(snapshot_node: &str, live_selected: Option<&str>) -> bool {
    let snap = snapshot_node.trim();
    !snap.is_empty() && live_selected.map(str::trim).filter(|s| !s.is_empty()).map(|live| live == snap).unwrap_or(false)
}

/// 阻塞线程池内只读增量扫描新鲜 AGY 400 命中（不提前消费去重桶也不落盘，交由二次复核一致后再确认提交）
fn run_blocking_infer_scan_only() -> Vec<(AgyInfer400Hit, (PathBuf, i64))> {
    let now_unix = Utc::now().timestamp();
    let roots = default_agy_session_roots();
    if roots.is_empty() { return Vec::new(); }
    let staged = match cursor_state_lock().lock() {
        Ok(mut cursor) => {
            if !cursor.initialized {
                prime_cursors_to_eof(&roots, &mut cursor, now_unix);
                return Vec::new();
            }
            scan_agy_logs_staged_in_roots(&roots, &mut cursor, now_unix)
        }
        Err(e) => { crate::logger::log_swallow("agy_infer_guard", "cursor_lock_poisoned", &e); return Vec::new(); }
    };
    staged.into_iter().filter(|(h, _)| is_fresh_infer_400_hit(h.seen_unix, now_unix)).collect()
}

/// 阻塞线程池内落盘已复核通过的新鲜 400 命中、提交去重桶并写入结构化告警日志，返回 `(告警去重作用域键, 告警正文)`
fn persist_verified_infer_hits(current_node: &str, staged_hits: Vec<(AgyInfer400Hit, (PathBuf, i64))>) -> Option<(String, String)> {
    if staged_hits.is_empty() { return None; }
    let (hits, buckets): (Vec<AgyInfer400Hit>, Vec<(PathBuf, i64)>) = staged_hits.into_iter().unzip();
    let exit_ip = resolve_exit_ip_for_infer_hit(current_node);
    let latest_hit = &hits[hits.len() - 1];
    let saved_rec = match restriction_store_lock().write() {
        Ok(mut guard) => {
            let mut last = AgyInferRestrictionRecord::default();
            for h in &hits {
                last = record_infer_restriction_in_store(&mut guard, current_node, &exit_ip, &h.reason, h.seen_unix);
            }
            persist_restriction_store(&mut guard);
            Some(last)
        }
        Err(e) => {
            crate::logger::log_swallow("agy_infer_guard", "restriction_store_write_lock_poisoned", &e);
            None
        }
    };

    if saved_rec.is_some() {
        match cursor_state_lock().lock() {
            Ok(mut cursor) => commit_seen_minute_buckets(&mut cursor, &buckets, Utc::now().timestamp()),
            Err(e) => crate::logger::log_swallow("agy_infer_guard", "cursor_commit_lock_poisoned", &e),
        }
        let ip_opt = (!exit_ip.is_empty()).then_some(exit_ip.as_str());
        super::agy_auth_verify::invalidate_agy_auth_infer_verified_for_node_or_ip(current_node, ip_opt);
    }

    let ip_disp = if exit_ip.is_empty() { "未知出口 IP" } else { exit_ip.as_str() };
    let scope_key = if exit_ip.is_empty() { current_node.to_string() } else { exit_ip.clone() };
    let msg = format!("当前出口 IP（{ip_disp} / 节点 {current_node}）触发 Google 推理限区 400，非本地分流泄漏，建议切换其他 IP 段节点");
    crate::logger::log_event(
        "WARN", "agy_infer_guard", "infer_400_detected", None, &msg,
        Some(json!({
            "node": current_node,
            "exitIp": exit_ip,
            "hitCount": saved_rec.as_ref().map(|r| r.hit_count).unwrap_or(hits.len() as u32),
            "sourceFile": latest_hit.source_file,
        })),
    );
    Some((scope_key, msg))
}

async fn fast_forward_cursors_blocking() {
    let skip_res = tokio::task::spawn_blocking(|| {
        let roots = default_agy_session_roots();
        if roots.is_empty() { return; }
        match cursor_state_lock().lock() {
            Ok(mut cursor) => advance_cursors_without_attribution_in_roots(&roots, &mut cursor, Utc::now().timestamp()),
            Err(e) => crate::logger::log_swallow("agy_infer_guard", "cursor_skip_lock_poisoned", &e),
        }
    }).await;
    if let Err(e) = skip_res {
        crate::logger::log_swallow("agy_infer_guard", "cursor_skip_join_failed", &e);
    }
}

fn is_guard_busy_or_switching(st: &crate::state::AppState) -> (bool, bool) {
    let recent_switch = crate::engines::node_lock::is_any_recent_intentional_node_switch();
    let busy_probe = st.preflight_gate.try_lock().is_err()
        || super::is_deep_audit_running()
        || super::is_in_place_probe_running()
        || super::is_agy_auth_verify_running();
    (recent_switch, busy_probe)
}

/// 非归因窗口（切点 18s 宽限 / 深度核验 / DIRECT）快进游标至最新 EOF：
/// 彻底消费窗口期内写入的旧节点或被测节点 400，严禁在宽限结束后延迟嫁祸给纯净新节点 72h。
pub fn advance_cursors_without_attribution_in_roots(
    roots: &[PathBuf],
    state: &mut LogScanCursorState,
    now_unix: i64,
) {
    prime_cursors_to_eof(roots, state, now_unix);
    prune_cursor_and_bucket_state(state, now_unix);
}

/// 纯函数：Mihomo 实时锁点发生过断联（`had_live_unavailable == true`）后，恢复首轮无条件快进游标跳过断联期未知日志，
/// 彻底堵死 `NodeA → 断联外部切 B 触发 400 → 切回 NodeA` 的错嫁漏洞。
pub fn should_fast_forward_on_live_recovery(
    had_live_unavailable: bool, _last_confirmed_live_node: Option<&str>, _current_live_node: &str,
) -> bool {
    had_live_unavailable
}

/// 启动独立的 AGY 推理 400 哨兵后台任务：
/// - 启动即刻在 `spawn_blocking` 中预热游标至 EOF，消除启动前 90s 盲窗；
/// - 随后每 15s 在 `spawn_blocking` 中执行增量扫描，并在扫描前后双重复核 `preflight_gate` / 探测单飞锁 / Mihomo 实时 `Claude-Fixed` 锁点一致后才归因落盘。
pub fn spawn_agy_infer_guard_task(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let prime_res = tokio::task::spawn_blocking(|| {
            let roots = default_agy_session_roots();
            if roots.is_empty() { return; }
            match cursor_state_lock().lock() {
                Ok(mut cursor) if !cursor.initialized => prime_cursors_to_eof(&roots, &mut cursor, Utc::now().timestamp()),
                Ok(_) => {}
                Err(e) => crate::logger::log_swallow("agy_infer_guard", "cursor_prime_lock_poisoned", &e),
            }
        }).await;
        if let Err(e) = prime_res {
            crate::logger::log_swallow("agy_infer_guard", "cursor_prime_join_failed", &e);
        }

        let mut ticker = tokio::time::interval(Duration::from_secs(GUARD_POLL_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let mut last_unattr_node: Option<String> = None;
        let mut last_deferred_warn_at: Option<Instant> = None;
        let mut last_confirmed_live_node: Option<String> = None;
        let mut had_live_unavailable = false;
        loop {
            ticker.tick().await;
            let Some(st) = app.try_state::<crate::state::AppState>() else { continue; };
            let current_node = match st.snapshot.read() {
                Ok(s) => s.current_node.clone(),
                Err(e) => { crate::logger::log_swallow("agy_infer_guard", "snapshot_read_failed", &e); continue; }
            };
            let (recent_switch, busy_probe) = is_guard_busy_or_switching(&st);
            if !can_attribute_infer_400(&current_node, recent_switch, busy_probe) {
                let reason = if recent_switch { "switch_grace" } else if busy_probe { "probe_busy" } else { "node_not_attributable" };
                if reason != "node_not_attributable" || last_unattr_node.as_deref() != Some(current_node.as_str()) {
                    crate::logger::log_event(
                        "INFO", "agy_infer_guard", "infer_400_scan_skipped", None,
                        format!("跳过本轮 AGY 推理 400 归因并快进游标：reason={reason} node={current_node}"),
                        Some(json!({ "reason": reason, "node": current_node, "recentSwitch": recent_switch, "busyProbe": busy_probe })),
                    );
                }
                last_unattr_node = (reason == "node_not_attributable").then(|| current_node.clone());
                had_live_unavailable = false;
                fast_forward_cursors_blocking().await;
                continue;
            }
            last_unattr_node = None;
            let live_before = super::fetch_current_claude_fixed_selected_node().await;
            if live_before.is_none() {
                had_live_unavailable = true;
                // Mihomo 管道临时超时且非宽限/探测忙态：保留游标待下一轮重扫（仍受 5 分钟新鲜度兜底），WARN 按 300s 节流防刷屏
                let should_warn = last_deferred_warn_at
                    .map(|t| t.elapsed() >= Duration::from_secs(DEFERRED_WARN_THROTTLE_SECS))
                    .unwrap_or(true);
                if should_warn {
                    last_deferred_warn_at = Some(Instant::now());
                    crate::logger::log_event(
                        "WARN", "agy_infer_guard", "infer_400_scan_deferred", None,
                        format!("暂缓本轮 AGY 推理 400 归因（保留游标待重试）：reason=live_node_unavailable node={current_node}"),
                        Some(json!({ "reason": "live_node_unavailable", "node": current_node })),
                    );
                }
                continue;
            }
            last_deferred_warn_at = None;
            let live_node_str = live_before.as_deref().unwrap_or("");
            if !is_live_node_consistent_for_infer_attribution(&current_node, live_before.as_deref()) {
                crate::logger::log_event(
                    "WARN", "agy_infer_guard", "infer_400_scan_skipped", None,
                    format!("跳过本轮 AGY 推理 400 归因并快进游标：reason=live_node_mismatch snapshot={current_node} live={live_node_str}"),
                    Some(json!({ "reason": "live_node_mismatch", "snapshotNode": current_node, "liveNode": live_before })),
                );
                had_live_unavailable = false;
                last_confirmed_live_node = live_before.clone();
                fast_forward_cursors_blocking().await;
                continue;
            }
            if should_fast_forward_on_live_recovery(had_live_unavailable, last_confirmed_live_node.as_deref(), live_node_str) {
                crate::logger::log_event(
                    "WARN", "agy_infer_guard", "infer_400_scan_skipped", None,
                    format!("Mihomo 断联恢复，无条件快进游标跳过断联期未知日志：prev={} live={live_node_str}", last_confirmed_live_node.as_deref().unwrap_or("")),
                    Some(json!({ "reason": "live_recovered_after_unavailable", "prevLiveNode": last_confirmed_live_node, "liveNode": live_before })),
                );
                had_live_unavailable = false;
                last_confirmed_live_node = live_before.clone();
                fast_forward_cursors_blocking().await;
                continue;
            }
            had_live_unavailable = false;
            last_confirmed_live_node = live_before.clone();
            let hits = match tokio::task::spawn_blocking(run_blocking_infer_scan_only).await {
                Ok(h) if !h.is_empty() => h,
                Ok(_) => continue,
                Err(e) => { crate::logger::log_swallow("agy_infer_guard", "scan_blocking_join_failed", &e); continue; }
            };
            // 扫描完成后二次复核：防止扫描窗口内发生切节点或预检/外切导致错嫁给旧节点
            let (recent_after, busy_after) = is_guard_busy_or_switching(&st);
            let live_after = super::fetch_current_claude_fixed_selected_node().await;
            if !can_attribute_infer_400(&current_node, recent_after, busy_after)
                || !is_live_node_consistent_for_infer_attribution(&current_node, live_after.as_deref())
            {
                let reason = if recent_after { "switch_grace" } else if busy_after { "probe_busy" } else if live_after.is_none() { "live_node_unavailable" } else { "live_node_mismatch" };
                crate::logger::log_event(
                    "WARN", "agy_infer_guard", "infer_400_hits_discarded", None,
                    format!("二次复核未通过，已丢弃 {} 条 AGY 推理 400 命中：reason={reason} snapshot={current_node} live={}", hits.len(), live_after.as_deref().unwrap_or("")),
                    Some(json!({ "reason": reason, "snapshotNode": current_node, "liveNode": live_after, "discardedCount": hits.len() })),
                );
                continue;
            }
            let persist_res = tokio::task::spawn_blocking(move || {
                persist_verified_infer_hits(&current_node, hits)
            }).await;
            match persist_res {
                Ok(Some((scope_key, msg))) => {
                    let alert_key = format!("agy_infer:400:{scope_key}");
                    crate::dispatch_native_alert(&app, &st, &alert_key, false, "AGY 推理限区告警", &msg);
                }
                Ok(None) => {}
                Err(e) => crate::logger::log_swallow("agy_infer_guard", "persist_blocking_join_failed", &e),
            }
        }
    });
}
