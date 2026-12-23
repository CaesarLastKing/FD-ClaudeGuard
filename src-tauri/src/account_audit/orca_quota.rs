//! Orca 聊天模式 Claude 额度零子进程纯只读文件采集模块：
//! - 严禁启动任何外部进程、读取外部执行路径环境变量或遍历进程快照（彻底消除 LPE 与并发惊群）；
//! - 纯只读解析 `%APPDATA%\orca\orca-usage-readings.json` 及 `%APPDATA%\orca\claude-profiles\<id>\home\.claude.json`；
//! - 所有文件读取均经过全链路重解析点校验 + 共享只读打开 + 2 MiB 硬上限防 OOM；
//! - 每个 `<account_id>` 强制校验合法字符集防路径穿越，并强绑定独立 `org_prefix8`，归属不明一律丢弃绝不串账。

use super::local_scan::{open_shared_readonly, CachedUsageSummary};
use super::obs;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const ORCA_READINGS_FILE: &str = "orca-usage-readings.json";
const ORCA_PROFILES_DIR: &str = "claude-profiles";
const ORCA_SELECTED_HOST_FILE: &str = "selected-host";
const ORCA_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const ORCA_SELECTED_HOST_MAX_BYTES: u64 = 16 * 1024;
const ORCA_MAX_ACCOUNT_ID_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileReadError {
    NotFound,
    ReparsePoint,
    TooLarge,
    NotRegularFile,
    Io(ErrorKind),
}

impl FileReadError {
    fn reason_and_msg(self) -> (&'static str, &'static str) {
        match self {
            Self::NotFound => ("not_ready", "Orca 文件不存在"),
            Self::ReparsePoint => ("permission", "拒绝跟随 Orca 路径中的符号链接或重解析点"),
            Self::TooLarge => ("invalid_data", "Orca 文件体积超出 2 MiB 安全上限"),
            Self::NotRegularFile => ("invalid_data", "Orca 目标路径非普通文件"),
            Self::Io(ErrorKind::PermissionDenied) => ("permission", "无权读取 Orca 文件"),
            Self::Io(_) => ("io_error", "读取 Orca 文件发生 IO 异常"),
        }
    }
}

#[derive(Debug, Clone)]
struct SeriesPoint {
    fetched_at_ms: i64,
    used_pct: f64,
    resets_at: Option<String>,
}

#[derive(Debug, Default)]
struct RawAccountReading {
    session: Option<SeriesPoint>,
    weekly: Option<SeriesPoint>,
}

impl RawAccountReading {
    fn latest_fetched_at_ms(&self) -> Option<i64> {
        match (&self.session, &self.weekly) {
            (Some(s), Some(w)) => Some(s.fetched_at_ms.max(w.fetched_at_ms)),
            (Some(s), None) => Some(s.fetched_at_ms),
            (None, Some(w)) => Some(w.fetched_at_ms),
            (None, None) => None,
        }
    }
}

fn log_orca_read_failure(reason: &str, msg: &str, file_tag: &str, extra: Value) {
    let mut meta = match extra {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    meta.insert("file".into(), json!(file_tag));
    obs::fail("orca_quota_read_failed", reason, None, msg, Value::Object(meta));
}

fn default_orca_data_dir() -> Option<PathBuf> {
    Some(dirs::config_dir()?.join("orca"))
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

/// 严格校验 `<account_id>`：仅允许 ASCII 字母数字、`-`、`_`，长度 1..=128，彻底杜绝路径穿越
pub(crate) fn is_valid_account_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ORCA_MAX_ACCOUNT_ID_LEN
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_percent(v: f64) -> bool {
    v.is_finite() && (0.0..=100.0).contains(&v)
}

fn sec_to_ms(sec: i64) -> Option<i64> {
    (sec > 0).then(|| sec.checked_mul(1000)).flatten()
}

fn ms_to_rfc3339(ms: i64) -> Option<String> {
    (ms > 0)
        .then(|| DateTime::<Utc>::from_timestamp_millis(ms))
        .flatten()
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn extract_org_prefix8_from_uuid(raw: &str) -> Option<String> {
    let hex: String = raw.trim().chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    if hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// 零重解析点、共享只读、带硬上限的文件读取原语（不存在返回 `NotFound` 不记噪音日志）
fn read_file_bounded_no_reparse(path: &Path, max_bytes: u64) -> Result<Vec<u8>, FileReadError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(FileReadError::NotFound),
        Err(e) => return Err(FileReadError::Io(e.kind())),
    };
    if crate::config::is_reparse_or_symlink_meta(&meta)
        || crate::config::ensure_no_reparse_point_in_path(path, "读取 Orca 文件安全校验").is_err()
    {
        return Err(FileReadError::ReparsePoint);
    }
    if !meta.is_file() {
        return Err(FileReadError::NotRegularFile);
    }
    let file = match open_shared_readonly(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(FileReadError::NotFound),
        Err(e) => return Err(FileReadError::Io(e.kind())),
    };
    match file.metadata() {
        Ok(opened) if !opened.is_file() => return Err(FileReadError::NotRegularFile),
        Ok(_) => {}
        Err(e) => return Err(FileReadError::Io(e.kind())),
    }
    let mut buf = Vec::with_capacity((meta.len().min(max_bytes) as usize).min(64 * 1024));
    if let Err(e) = file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf) {
        return Err(FileReadError::Io(e.kind()));
    }
    if buf.len() as u64 > max_bytes {
        return Err(FileReadError::TooLarge);
    }
    Ok(buf)
}

/// 从单个 series 的 `points` 数组中提取时间戳最大的合法点 `[fetched_at_sec, used_percent, resets_at_sec?]`
fn parse_latest_valid_point(series_entry: &Value) -> Option<SeriesPoint> {
    let points = series_entry.get("points")?.as_array()?;
    let mut best: Option<SeriesPoint> = None;
    for item in points {
        let Some(arr) = item.as_array() else { continue };
        if arr.len() < 2 {
            continue;
        }
        let Some(fetched_at_ms) = arr[0].as_i64().and_then(sec_to_ms) else { continue };
        let Some(used_pct) = arr[1].as_f64().filter(|&v| is_valid_percent(v)) else { continue };
        let resets_at = arr.get(2).and_then(Value::as_i64).and_then(sec_to_ms).and_then(ms_to_rfc3339);
        if best.as_ref().map(|cur| fetched_at_ms >= cur.fetched_at_ms).unwrap_or(true) {
            best = Some(SeriesPoint { fetched_at_ms, used_pct, resets_at });
        }
    }
    best
}

/// 解析 `orca-usage-readings.json` 字节流，按合法 `<account_id>` 聚合 Claude `session` / `weekly` 最新读数
fn parse_orca_readings_by_account(raw_bytes: &[u8]) -> Result<BTreeMap<String, RawAccountReading>, &'static str> {
    let val: Value = serde_json::from_slice(strip_utf8_bom(raw_bytes)).map_err(|_| "parse_error")?;
    let Some(series) = val.get("series").and_then(Value::as_object) else {
        return Err("parse_error");
    };
    let mut accounts: BTreeMap<String, RawAccountReading> = BTreeMap::new();
    for (key, entry) in series {
        let mut parts = key.split('|');
        let (Some(scope), Some(provider), Some(account_id), Some(window), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if scope != "local" || provider != "claude" || !is_valid_account_id(account_id) {
            continue;
        }
        if window != "session" && window != "weekly" {
            continue;
        }
        let Some(pt) = parse_latest_valid_point(entry) else { continue };
        let slot = accounts.entry(account_id.to_string()).or_default();
        if window == "session" {
            slot.session = Some(pt);
        } else {
            slot.weekly = Some(pt);
        }
    }
    Ok(accounts)
}

/// 解析 `claude-profiles/selected-host` 文本（形态 `<...>\claude-profiles\<account_id>\home`）中的合法 `<account_id>`
fn parse_selected_host_account_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return None;
    }
    let segs: Vec<&str> = trimmed.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    let len = segs.len();
    let cand = if len >= 3
        && segs[len - 1].eq_ignore_ascii_case("home")
        && segs[len - 3].eq_ignore_ascii_case(ORCA_PROFILES_DIR)
    {
        segs[len - 2]
    } else if len >= 2 && segs[len - 2].eq_ignore_ascii_case(ORCA_PROFILES_DIR) {
        segs[len - 1]
    } else {
        return None;
    };
    is_valid_account_id(cand).then(|| cand.to_string())
}

fn read_selected_host_account_id(orca_dir: &Path) -> Option<String> {
    let path = orca_dir.join(ORCA_PROFILES_DIR).join(ORCA_SELECTED_HOST_FILE);
    match read_file_bounded_no_reparse(&path, ORCA_SELECTED_HOST_MAX_BYTES) {
        Ok(bytes) => parse_selected_host_account_id(&String::from_utf8_lossy(strip_utf8_bom(&bytes))),
        Err(FileReadError::NotFound) => None,
        Err(err) => {
            let (reason, msg) = err.reason_and_msg();
            log_orca_read_failure(reason, msg, ORCA_SELECTED_HOST_FILE, json!({}));
            None
        }
    }
}

/// 严格解析单个 `<account_id>` 的组织归属前 8 位（归属不明直接返回 `None`，绝不回退其他账号）
fn resolve_account_org_prefix8(
    orca_dir: &Path,
    account_id: &str,
    system_claude_json: Option<&Path>,
) -> Option<String> {
    if !is_valid_account_id(account_id) {
        return None;
    }
    let (target_path, file_tag): (PathBuf, &str) = if account_id == "default" {
        (system_claude_json?.to_path_buf(), "system:.claude.json")
    } else {
        (orca_dir.join(ORCA_PROFILES_DIR).join(account_id).join("home").join(".claude.json"), "profile:.claude.json")
    };
    let bytes = match read_file_bounded_no_reparse(&target_path, ORCA_MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(FileReadError::NotFound) => return None,
        Err(err) => {
            let (reason, msg) = err.reason_and_msg();
            log_orca_read_failure(reason, msg, file_tag, json!({}));
            return None;
        }
    };
    let val: Value = match serde_json::from_slice(strip_utf8_bom(&bytes)) {
        Ok(v) => v,
        Err(_) => {
            log_orca_read_failure("parse_error", "Orca 档案 .claude.json 解析失败", file_tag, json!({}));
            return None;
        }
    };
    val.get("oauthAccount")
        .and_then(|oa| oa.get("organizationUuid"))
        .and_then(Value::as_str)
        .and_then(extract_org_prefix8_from_uuid)
}

fn build_summary(org_prefix8: String, raw: &RawAccountReading) -> Option<CachedUsageSummary> {
    Some(CachedUsageSummary {
        fetched_at_ms: Some(raw.latest_fetched_at_ms()?),
        five_hour_fetched_at_ms: raw.session.as_ref().map(|p| p.fetched_at_ms),
        seven_day_fetched_at_ms: raw.weekly.as_ref().map(|p| p.fetched_at_ms),
        org_prefix8: Some(org_prefix8),
        five_hour_pct: raw.session.as_ref().map(|p| p.used_pct),
        five_hour_resets_at: raw.session.as_ref().and_then(|p| p.resets_at.clone()),
        five_hour_locked_reason: None,
        seven_day_pct: raw.weekly.as_ref().map(|p| p.used_pct),
        seven_day_resets_at: raw.weekly.as_ref().and_then(|p| p.resets_at.clone()),
        seven_day_locked_reason: None,
        cached_extra_usage_disabled_reason: None,
    })
}

/// 可测试核心入口：从指定 `orca_dir` 只读解析并与 `active_org_prefix` 精确隔离匹配
pub(crate) fn probe_orca_claude_usage_from_dir(
    orca_dir: &Path,
    active_org_prefix: Option<&str>,
    system_claude_json: Option<&Path>,
) -> Option<CachedUsageSummary> {
    let readings_path = orca_dir.join(ORCA_READINGS_FILE);
    let raw_bytes = match read_file_bounded_no_reparse(&readings_path, ORCA_MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(FileReadError::NotFound) => return None,
        Err(err) => {
            let (reason, msg) = err.reason_and_msg();
            log_orca_read_failure(reason, msg, ORCA_READINGS_FILE, json!({}));
            return None;
        }
    };
    let parsed_map = match parse_orca_readings_by_account(&raw_bytes) {
        Ok(m) => m,
        Err(reason) => {
            log_orca_read_failure(reason, "解析 orca-usage-readings.json 结构失败", ORCA_READINGS_FILE, json!({ "bytesLen": raw_bytes.len() }));
            return None;
        }
    };
    let mut attributed: Vec<(String, CachedUsageSummary)> = Vec::new();
    for (account_id, raw_reading) in &parsed_map {
        let Some(org_prefix8) = resolve_account_org_prefix8(orca_dir, account_id, system_claude_json) else { continue };
        if let Some(summary) = build_summary(org_prefix8, raw_reading) {
            attributed.push((account_id.clone(), summary));
        }
    }
    if attributed.is_empty() {
        return None;
    }

    let selected_id = read_selected_host_account_id(orca_dir);
    if let Some(want_org) = active_org_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        return attributed
            .into_iter()
            .filter(|(_, s)| s.org_prefix8.as_deref().map(|got| got.eq_ignore_ascii_case(want_org)).unwrap_or(false))
            .max_by(|(id_a, a), (id_b, b)| {
                a.fetched_at_ms.unwrap_or(0).cmp(&b.fetched_at_ms.unwrap_or(0)).then_with(|| {
                    (selected_id.as_deref() == Some(id_a.as_str())).cmp(&(selected_id.as_deref() == Some(id_b.as_str())))
                })
            })
            .map(|(_, s)| s);
    }
    if let Some(sel) = selected_id.as_deref() {
        if let Some((_, matched)) = attributed.iter().find(|(id, _)| id == sel) {
            return Some(matched.clone());
        }
    }
    attributed.into_iter().max_by_key(|(_, s)| s.fetched_at_ms.unwrap_or(0)).map(|(_, s)| s)
}

/// 生产入口：纯只读读取本机 `%APPDATA%\orca\orca-usage-readings.json`（零子进程、零外网、多号零串账）
pub fn probe_orca_claude_usage_for_org(
    active_org_prefix: Option<&str>,
    system_claude_json: Option<&Path>,
) -> Option<CachedUsageSummary> {
    if cfg!(test) {
        return None;
    }
    let orca_dir = default_orca_data_dir()?;
    probe_orca_claude_usage_from_dir(&orca_dir, active_org_prefix, system_claude_json)
}

/// 可测试入口：仅当 `orca_dir` 存在、无重解析点且含 `orca-usage-readings.json` 或 `claude-profiles` 时返回单目录句柄
pub(crate) fn collect_orca_claude_watch_dirs_from(orca_dir: &Path) -> Vec<PathBuf> {
    let Ok(meta) = fs::symlink_metadata(orca_dir) else { return Vec::new() };
    if crate::config::is_reparse_or_symlink_meta(&meta)
        || !meta.is_dir()
        || crate::config::ensure_no_reparse_point_in_path(orca_dir, "监听 Orca 目录安全校验").is_err()
    {
        return Vec::new();
    }
    let has_readings = fs::symlink_metadata(orca_dir.join(ORCA_READINGS_FILE)).is_ok();
    let has_profiles = fs::symlink_metadata(orca_dir.join(ORCA_PROFILES_DIR)).is_ok();
    if has_readings || has_profiles { vec![orca_dir.to_path_buf()] } else { Vec::new() }
}

/// 收集 Orca 额度监控目录（O(1) 单目录句柄，不再无序截断遍历子目录）
pub fn collect_orca_claude_watch_dirs() -> Vec<PathBuf> {
    if cfg!(test) {
        return Vec::new();
    }
    default_orca_data_dir().map(|dir| collect_orca_claude_watch_dirs_from(&dir)).unwrap_or_default()
}

/// 可测试入口：对 `orca-usage-readings.json` 单次 `symlink_metadata` 计算 O(1) 指纹
pub(crate) fn orca_claude_activity_fingerprint_from(orca_dir: &Path) -> String {
    let path = orca_dir.join(ORCA_READINGS_FILE);
    let Ok(meta) = fs::symlink_metadata(&path) else { return String::new() };
    if crate::config::is_reparse_or_symlink_meta(&meta)
        || !meta.is_file()
        || crate::config::ensure_no_reparse_point_in_path(&path, "指纹校验 Orca 额度文件").is_err()
    {
        return String::new();
    }
    let mtime_ms = match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis(),
            Err(_) => 0,
        },
        Err(_) => 0,
    };
    format!("orca_readings:{}:{mtime_ms}", meta.len())
}

/// 计算 `%APPDATA%\orca\orca-usage-readings.json` 的 O(1) 活动指纹（不存在返回空串）
pub fn orca_claude_activity_fingerprint() -> String {
    if cfg!(test) {
        return String::new();
    }
    default_orca_data_dir().map(|dir| orca_claude_activity_fingerprint_from(&dir)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_profile_org(orca_dir: &Path, account_id: &str, org_uuid: &str) {
        let home = orca_dir.join(ORCA_PROFILES_DIR).join(account_id).join("home");
        fs::create_dir_all(&home).expect("create profile home");
        fs::write(home.join(".claude.json"), json!({ "oauthAccount": { "organizationUuid": org_uuid } }).to_string())
            .expect("write profile .claude.json");
    }

    #[test]
    fn parses_single_account_latest_points_and_filters_invalid_values() {
        let dir = tempdir().expect("tempdir");
        write_profile_org(dir.path(), "acct_1", "A4722EA6-5260-4b99-b90e-184c66adb1d7");
        let raw = r#"{"version":1,"series":{
            "local|claude|acct_1|session":{"windowMinutes":300,"points":[[1797286000,12.5,1797304000],[1797286335,18.0,1797304200],[1797286999,105.0,1797304900],[1797287000,-1.0,1797305000],[0,50.0,1797305000],[1797286100,9.0,null]]},
            "local|claude|acct_1|weekly":{"windowMinutes":10080,"points":[[1797281618,40.5,null],[1797287500,42.0,1797616800]]},
            "local|codex|acct_1|session":{"points":[[1797299999,99,1797399999]]}
        }}"#;
        fs::write(dir.path().join(ORCA_READINGS_FILE), raw).expect("write");

        let res = probe_orca_claude_usage_from_dir(dir.path(), Some("a4722ea6"), None).expect("valid");
        assert_eq!(res.org_prefix8.as_deref(), Some("a4722ea6"));
        assert_eq!(res.five_hour_pct, Some(18.0));
        assert_eq!(res.seven_day_pct, Some(42.0));
        assert_eq!(res.fetched_at_ms, Some(1_797_287_500_000));
        assert!(res.five_hour_resets_at.as_deref().unwrap_or("").ends_with('Z'));
        assert!(res.seven_day_resets_at.as_deref().unwrap_or("").ends_with('Z'));

        let null_reset = r#"{"version":1,"series":{"local|claude|acct_1|session":{"points":[[1797286335,0,null]]}}}"#;
        fs::write(dir.path().join(ORCA_READINGS_FILE), null_reset).expect("write");
        let res2 = probe_orca_claude_usage_from_dir(dir.path(), Some("a4722ea6"), None).expect("null reset ok");
        assert_eq!(res2.five_hour_pct, Some(0.0));
        assert_eq!(res2.five_hour_resets_at, None);
        assert_eq!(res2.seven_day_pct, None);
        assert!(!is_valid_percent(f64::NAN) && !is_valid_percent(f64::INFINITY));
    }

    #[test]
    fn isolates_multiple_accounts_by_org_and_default_system_claude_json() {
        let dir = tempdir().expect("tempdir");
        write_profile_org(dir.path(), "acct-a", "aaaa1111-0000-4000-8000-000000000001");
        write_profile_org(dir.path(), "acct-b", "bbbb2222-0000-4000-8000-000000000002");
        let sys_claude = dir.path().join("sys-claude.json");
        fs::write(&sys_claude, r#"{"oauthAccount":{"organizationUuid":"dddd4444-0000-4000-8000-000000000004"}}"#).expect("sys");
        fs::write(
            dir.path().join(ORCA_PROFILES_DIR).join(ORCA_SELECTED_HOST_FILE),
            r"C:\Users\demo\AppData\Roaming\orca\claude-profiles\acct-b\home",
        ).expect("selected-host");
        let raw = r#"{"version":1,"series":{
            "local|claude|acct-a|session":{"points":[[1797289000,11,1797300000]]},
            "local|claude|acct-b|session":{"points":[[1797288000,22,1797300000]]},
            "local|claude|default|session":{"points":[[1797287000,33,1797300000]]}
        }}"#;
        fs::write(dir.path().join(ORCA_READINGS_FILE), raw).expect("write");

        let a = probe_orca_claude_usage_from_dir(dir.path(), Some("AAAA1111"), Some(&sys_claude)).expect("acct-a");
        assert_eq!((a.org_prefix8.as_deref(), a.five_hour_pct), (Some("aaaa1111"), Some(11.0)));
        let b = probe_orca_claude_usage_from_dir(dir.path(), Some("bbbb2222"), Some(&sys_claude)).expect("acct-b");
        assert_eq!((b.org_prefix8.as_deref(), b.five_hour_pct), (Some("bbbb2222"), Some(22.0)));
        let d = probe_orca_claude_usage_from_dir(dir.path(), Some("dddd4444"), Some(&sys_claude)).expect("default");
        assert_eq!((d.org_prefix8.as_deref(), d.five_hour_pct), (Some("dddd4444"), Some(33.0)));
        assert!(probe_orca_claude_usage_from_dir(dir.path(), Some("cccc3333"), Some(&sys_claude)).is_none());

        let sel = probe_orca_claude_usage_from_dir(dir.path(), None, Some(&sys_claude)).expect("selected-host");
        assert_eq!((sel.org_prefix8.as_deref(), sel.five_hour_pct), (Some("bbbb2222"), Some(22.0)));
    }

    #[test]
    fn drops_unattributed_accounts_without_falling_back_to_other_accounts() {
        let dir = tempdir().expect("tempdir");
        let no_org_home = dir.path().join(ORCA_PROFILES_DIR).join("acct-no-org").join("home");
        fs::create_dir_all(&no_org_home).expect("mkdir");
        fs::write(no_org_home.join(".claude.json"), r#"{"oauthAccount":{}}"#).expect("write");
        write_profile_org(dir.path(), "acct-other", "eeee5555-0000-4000-8000-000000000005");
        let sys_claude = dir.path().join("sys.json");
        fs::write(&sys_claude, r#"{"oauthAccount":{"organizationUuid":"ffff6666-0000-4000-8000-000000000006"}}"#).expect("sys");

        let raw = r#"{"version":1,"series":{
            "local|claude|acct-missing|session":{"points":[[1797288000,55,1797300000]]},
            "local|claude|acct-no-org|session":{"points":[[1797288100,66,1797300000]]}
        }}"#;
        fs::write(dir.path().join(ORCA_READINGS_FILE), raw).expect("write");
        assert!(probe_orca_claude_usage_from_dir(dir.path(), None, Some(&sys_claude)).is_none());
        assert!(probe_orca_claude_usage_from_dir(dir.path(), Some("ffff6666"), Some(&sys_claude)).is_none());

        let def_only = r#"{"version":1,"series":{"local|claude|default|session":{"points":[[1797288200,77,1797300000]]}}}"#;
        fs::write(dir.path().join(ORCA_READINGS_FILE), def_only).expect("write");
        assert!(probe_orca_claude_usage_from_dir(dir.path(), None, None).is_none());
    }

    #[test]
    fn rejects_path_traversal_account_ids_and_oversized_files() {
        for bad in ["", ".", "..", "../evil", "..\\evil", "a/b", "a\\b", "id with space", "acct$1"] {
            assert!(!is_valid_account_id(bad), "must reject {bad:?}");
        }
        assert!(!is_valid_account_id(&"a".repeat(ORCA_MAX_ACCOUNT_ID_LEN + 1)));
        assert!(is_valid_account_id(&"a".repeat(ORCA_MAX_ACCOUNT_ID_LEN)));
        assert!(is_valid_account_id("acct_01-AZ"));
        assert!(parse_selected_host_account_id(r"C:\orca\claude-profiles\..\evil\home").is_none());
        assert_eq!(parse_selected_host_account_id(r"C:\orca\claude-profiles\acct_1\home\").as_deref(), Some("acct_1"));

        let dir = tempdir().expect("tempdir");
        let raw = r#"{"version":1,"series":{"local|claude|../evil|session":{"points":[[1797288000,50,1797300000]]},"local|claude|a\\b|weekly":{"points":[[1797288000,50,1797300000]]}}}"#;
        assert!(parse_orca_readings_by_account(raw.as_bytes()).expect("ok").is_empty());

        let big_path = dir.path().join(ORCA_READINGS_FILE);
        fs::write(&big_path, vec![b' '; (ORCA_MAX_FILE_BYTES + 1) as usize]).expect("write big");
        assert_eq!(read_file_bounded_no_reparse(&big_path, ORCA_MAX_FILE_BYTES), Err(FileReadError::TooLarge));
        assert!(probe_orca_claude_usage_from_dir(dir.path(), None, None).is_none());
    }

    #[test]
    fn watch_dir_and_activity_fingerprint_are_o1_single_target() {
        let dir = tempdir().expect("tempdir");
        let orca_dir = dir.path().join("orca");
        fs::create_dir_all(&orca_dir).expect("mkdir");
        assert!(collect_orca_claude_watch_dirs_from(&orca_dir).is_empty());
        assert!(orca_claude_activity_fingerprint_from(&orca_dir).is_empty());

        fs::write(orca_dir.join(ORCA_READINGS_FILE), r#"{"version":1,"series":{}}"#).expect("w");
        assert_eq!(collect_orca_claude_watch_dirs_from(&orca_dir), vec![orca_dir.clone()]);
        let fp = orca_claude_activity_fingerprint_from(&orca_dir);
        assert!(fp.starts_with("orca_readings:25:"), "unexpected fp: {fp}");
    }
}
