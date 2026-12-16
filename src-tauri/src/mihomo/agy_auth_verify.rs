//! Google Antigravity (AGY) 真实登录准入核验 + Mihomo `/connections` 出口对账模块。
//! - 独立缓存 `~/.fd-claude-guard/agy-auth-cache.json`（仅持久化终态 `verified_ok`/`verified_restricted`），
//!   匿名重测绝不覆盖；非终态仅存内存会话态，绝不覆写磁盘历史终态。
//! - 启动 `agy.exe usage --json`（独立临时目录、隐藏窗口、25s 硬超时）并 120ms 并发采样 Mihomo `/connections`。

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;

/// 同节点同出口 30 分钟缓存复用窗口（秒）
pub const AGY_AUTH_CACHE_TTL_SECS: i64 = 1800;
const AGY_CLI_TIMEOUT_SECS: u64 = 25;
const CHILD_CLEANUP_TIMEOUT_SECS: u64 = 2;
const TASK_JOIN_TIMEOUT_SECS: u64 = 2;
const MIHOMO_CONN_POLL_INTERVAL_MS: u64 = 120;
const MAX_CLI_STREAM_BYTES: usize = 2 * 1024 * 1024;

/// AGY 真实登录核验记录（camelCase 序列化，持久化于 `~/.fd-claude-guard/agy-auth-cache.json`）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyAuthRecord {
    /// "" | "verified_ok" | "verified_restricted" | "unauthenticated" | "exit_unconfirmed" | "cli_missing" | "error"
    #[serde(default)] pub status: String,
    #[serde(default)] pub region: String,
    #[serde(default)] pub detail: String,
    #[serde(default)] pub exit_chain: String,
    #[serde(default)] pub verified_at_unix: i64,
    #[serde(default)] pub exit_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliVerdict {
    Authorized { summary: String },
    LocationRestricted { region_code: String, detail: String },
    Unauthenticated { detail: String },
    Error { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MihomoConnSample {
    pub id: String,
    pub host: String,
    pub process: String,
    pub process_path: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub start_ms: Option<i64>,
    pub seen_new_in_window: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteEvidence {
    pub confirmed_expected_node: bool,
    pub matched_host: String,
    pub exit_chain: String,
    pub rule_summary: String,
    pub detail: String,
}

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0) {
            if err.kind() != std::io::ErrorKind::NotFound {
                crate::logger::log_swallow("mihomo", "agy_verify_tmpdir_cleanup_failed", &err);
            }
        }
    }
}

fn agy_auth_disk_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("agy-auth-cache.json"))
}

fn is_terminal_status(status: &str) -> bool {
    matches!(status, "verified_ok" | "verified_restricted")
}

fn agy_auth_disk_cache() -> &'static RwLock<HashMap<String, AgyAuthRecord>> {
    static CACHE: OnceLock<RwLock<HashMap<String, AgyAuthRecord>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let loaded = agy_auth_disk_store_path()
            .and_then(|p| match std::fs::read_to_string(&p) {
                Ok(raw) => Some(raw),
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        crate::logger::log_swallow("mihomo", "agy_auth_cache_read_failed", &e);
                    }
                    None
                }
            })
            .and_then(|raw| {
                serde_json::from_str::<HashMap<String, AgyAuthRecord>>(raw.trim_start_matches('\u{feff}'))
                    .inspect_err(|e| crate::logger::log_swallow("mihomo", "agy_auth_cache_parse_failed", e))
                    .ok()
            })
            .map(|mut m| { m.retain(|_, r| is_terminal_status(&r.status)); m })
            .unwrap_or_default();
        RwLock::new(loaded)
    })
}

fn agy_auth_session_overrides() -> &'static RwLock<HashMap<String, AgyAuthRecord>> {
    static OVERRIDES: OnceLock<RwLock<HashMap<String, AgyAuthRecord>>> = OnceLock::new();
    OVERRIDES.get_or_init(|| RwLock::new(HashMap::new()))
}

fn get_disk_agy_auth_record(node_name: &str) -> Option<AgyAuthRecord> {
    agy_auth_disk_cache().read().ok().and_then(|m| m.get(node_name).cloned())
}

fn save_agy_auth_result(node_name: &str, record: &AgyAuthRecord) {
    if is_terminal_status(&record.status) {
        if let Ok(mut ov) = agy_auth_session_overrides().write() { ov.remove(node_name); }
        if let Ok(mut disk) = agy_auth_disk_cache().write() {
            disk.insert(node_name.to_string(), record.clone());
            if let Some(path) = agy_auth_disk_store_path() {
                match serde_json::to_string_pretty(&*disk) {
                    Ok(json_text) => super::atomic_write_json(&path, &json_text),
                    Err(e) => crate::logger::log_swallow("mihomo", "agy_auth_cache_serialize_failed", &e),
                }
            }
        }
        return;
    }
    let mut session_rec = record.clone();
    if let Some(prev) = get_disk_agy_auth_record(node_name) {
        if prev.status == "verified_restricted" && !session_rec.detail.contains("磁盘历史记录") {
            let tag = if prev.region.is_empty() { "地区受限".into() } else { format!("地区受限 {}", prev.region) };
            session_rec.detail = format!("{}（保留磁盘历史记录：{tag}）", session_rec.detail);
        }
    }
    if let Ok(mut ov) = agy_auth_session_overrides().write() { ov.insert(node_name.to_string(), session_rec); }
}

/// 读取节点的 AGY 实测记录（优先本会话非终态，其次持久化磁盘终态）
pub fn get_agy_auth_record(node_name: &str) -> Option<AgyAuthRecord> {
    agy_auth_session_overrides()
        .read().ok().and_then(|m| m.get(node_name).cloned())
        .or_else(|| get_disk_agy_auth_record(node_name))
}

/// 出口 IP 漂移时保留历史记录并在 detail 附注提醒
pub fn annotate_record_for_current_ip(mut rec: AgyAuthRecord, current_masked_ip: &str) -> AgyAuthRecord {
    if !current_masked_ip.is_empty() && !rec.exit_ip.is_empty() && current_masked_ip != rec.exit_ip && !rec.detail.contains("出口 IP 已变更") {
        let note = format!("（出口 IP 已变更：{} → {}，建议重新验 AGY）", rec.exit_ip, current_masked_ip);
        rec.detail = if rec.detail.is_empty() { note } else { format!("{} {note}", rec.detail) };
    }
    rec
}

/// 将节点 AGY 实测记录合并写入 `NodeItem`（供 `build_node_report_with_options` 调用）
pub(super) fn with_agy_auth(mut item: super::NodeItem) -> super::NodeItem {
    let rec = get_agy_auth_record(&item.name)
        .map(|r| annotate_record_for_current_ip(r, &item.masked_ip))
        .unwrap_or_default();
    item.agy_auth_status = rec.status;
    item.agy_auth_region = rec.region;
    item.agy_auth_detail = rec.detail;
    item.agy_auth_exit_chain = rec.exit_chain;
    item.agy_auth_verified_at_unix = rec.verified_at_unix;
    item.agy_auth_exit_ip = rec.exit_ip;
    item
}

/// 纯函数：判定 30 分钟同出口缓存是否可复用（`force == true`、空 IP 或 IP 漂移均强制重验）
pub fn should_reuse_cached_agy_auth(record: &AgyAuthRecord, now_unix: i64, current_masked_ip: &str, force: bool) -> bool {
    if force || !is_terminal_status(&record.status) { return false; }
    if record.verified_at_unix <= 0 || now_unix < record.verified_at_unix || now_unix - record.verified_at_unix >= AGY_AUTH_CACHE_TTL_SECS {
        return false;
    }
    !current_masked_ip.is_empty() && !record.exit_ip.is_empty() && current_masked_ip == record.exit_ip
}

/// 纯函数：仅在官方安装目录中定位 `agy.exe`（禁用末位 `PATH` 回退，防止劫持凭据环境）
pub fn find_agy_executable_in(local_app_data: Option<&Path>, user_profile: Option<&Path>, _path_env: Option<&OsStr>) -> Option<PathBuf> {
    let mut candidates = Vec::with_capacity(4);
    if let Some(lad) = local_app_data { candidates.push(lad.join("agy").join("bin").join("agy.exe")); }
    if let Some(up) = user_profile { candidates.push(up.join("AppData").join("Local").join("agy").join("bin").join("agy.exe")); }
    if let Some(lad) = local_app_data {
        candidates.push(lad.join("Programs").join("Antigravity").join("bin").join("agy.exe"));
        candidates.push(lad.join("Antigravity").join("bin").join("agy.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn find_agy_executable() -> Option<PathBuf> {
    let (lad, up, path_env) = (std::env::var_os("LOCALAPPDATA").map(PathBuf::from), std::env::var_os("USERPROFILE").map(PathBuf::from), std::env::var_os("PATH"));
    find_agy_executable_in(lad.as_deref(), up.as_deref(), path_env.as_deref())
}

/// 纯函数：判断是否 AGY 核心域（CloudCode / AICode）
pub fn is_agy_core_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(h.as_str(), "daily-cloudcode-pa.googleapis.com" | "daily-cloudcode-pa.sandbox.googleapis.com" | "cloudcode-pa.googleapis.com" | "aicode.googleapis.com")
        || h.ends_with(".cloudcode-pa.googleapis.com")
        || h.ends_with(".aicode.googleapis.com")
}

/// 纯函数：判断是否 AGY / Google 关联核验域
pub fn is_agy_google_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    !h.is_empty() && (is_agy_core_host(&h) || matches!(h.as_str(), "generativelanguage.googleapis.com" | "oauth2.googleapis.com" | "accounts.google.com") || h.ends_with(".googleapis.com"))
}

/// 纯函数：判断连接上报的进程信息是否精确指向 `agy` / `agy.exe`（禁止 Antigravity IDE 或其他进程冒充）
pub fn is_agy_process_info(process: &str, process_path: &str) -> bool {
    let hit = |s: &str| s == "agy" || s == "agy.exe";
    let p = process.trim().to_ascii_lowercase();
    hit(&p) || process_path.trim().to_ascii_lowercase().rsplit(['\\', '/']).next().map(hit).unwrap_or(false)
}

/// 纯函数：判断 Mihomo 策略链是否被规则主动拦截（REJECT / REJECT-DROP）
pub fn is_rejected_chain(chains: &[String]) -> bool {
    chains.iter().any(|c| matches!(c.trim().to_ascii_uppercase().as_str(), "REJECT" | "REJECT-DROP"))
}

/// 纯函数：判断 Mihomo 代理节点类型是否属于嵌套策略组或非代理类型（不可作为最终落地节点）
pub fn is_non_leaf_proxy_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type.trim().to_ascii_lowercase().as_str(),
        "selector"
            | "urltest"
            | "fallback"
            | "loadbalance"
            | "relay"
            | "direct"
            | "reject"
            | "rejectdrop"
            | "reject-drop"
            | "compatible"
    )
}

/// 纯函数：判断 Mihomo 策略链是否确认落地出口为预期节点且流经 `Claude-Fixed`（禁 DIRECT / REJECT / COMPATIBLE）
pub fn chain_confirms_expected_node(chains: &[String], expected_node: &str) -> bool {
    let target = expected_node.trim();
    if target.is_empty() || chains.is_empty() { return false; }
    let has_forbidden = chains.iter().any(|c| {
        matches!(c.trim().to_ascii_uppercase().as_str(), "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE")
    });
    !has_forbidden
        && chains.first().map(|s| s.trim()) == Some(target)
        && chains.iter().any(|c| c.trim() == "Claude-Fixed")
}

/// 纯函数：统一按 Mihomo 原始逆序格式化为「策略组 → 落地节点」展示串
pub fn format_exit_chain(chains: &[String]) -> String {
    chains.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).rev().collect::<Vec<_>>().join(" → ")
}

/// 纯函数：解析 Mihomo `/connections` JSON 响应体
pub fn parse_mihomo_connections_body(body: &str, baseline_old_ids: &HashSet<String>) -> Vec<MihomoConnSample> {
    let Ok(val) = serde_json::from_str::<Value>(body) else { return Vec::new(); };
    let Some(arr) = val.get("connections").and_then(|v| v.as_array()) else { return Vec::new(); };
    let sfield = |obj: Option<&Value>, k: &str| -> String {
        obj.and_then(|o| o.get(k)).and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
    };
    arr.iter().map(|conn| {
        let (id, meta) = (sfield(Some(conn), "id"), conn.get("metadata"));
        let h = sfield(meta, "host");
        let host = if h.is_empty() { sfield(meta, "sniffHost") } else { h };
        let chains = conn.get("chains").and_then(|v| v.as_array())
            .map(|xs| xs.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let start_ms = conn.get("start").and_then(|v| v.as_str())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|dt| dt.timestamp_millis());
        let seen_new_in_window = !id.is_empty() && !baseline_old_ids.contains(&id);
        MihomoConnSample {
            id, host, process: sfield(meta, "process"), process_path: sfield(meta, "processPath"),
            chains, rule: sfield(Some(conn), "rule"), rule_payload: sfield(Some(conn), "rulePayload"),
            start_ms, seen_new_in_window,
        }
    }).collect()
}

fn classify_candidate_priority(sample: &MihomoConnSample, window_start_ms: i64) -> Option<u8> {
    if !is_agy_google_host(&sample.host) { return None; }
    let in_window = if !sample.id.is_empty() {
        sample.seen_new_in_window
            && sample.start_ms.map(|ms| ms >= window_start_ms - 5_000).unwrap_or(true)
    } else {
        sample.start_ms.map(|ms| ms >= window_start_ms).unwrap_or(false)
    };
    if !in_window { return None; }
    let has_proc = !sample.process.is_empty() || !sample.process_path.is_empty();
    let is_agy = is_agy_process_info(&sample.process, &sample.process_path);
    if has_proc && !is_agy { return None; }
    let is_core = is_agy_core_host(&sample.host);
    // 非核心域且被本产品规则主动 REJECT（如 play.googleapis.com / businessaicode.googleapis.com 遥测拦截）直接排除出候选集与否决集
    if !is_core && is_rejected_chain(&sample.chains) { return None; }
    match (is_agy, is_core) {
        (true, true) => Some(4),
        (false, true) => Some(2),
        // 非核心域（如 oauth2.googleapis.com / accounts.google.com）仅作辅证，绝不能在无核心域时单独产出绿勾
        (true, false) => Some(1),
        (false, false) => None,
    }
}

/// 纯函数：汇总采样期内 Mihomo 连接并裁定是否确认经由 `expected_node`（仅核心域决定通过/否决，非核心域仅作辅证）
pub fn analyze_mihomo_route_evidence(samples: &[MihomoConnSample], expected_node: &str, window_start_ms: i64) -> RouteEvidence {
    let matched: Vec<(u8, &MihomoConnSample)> = samples.iter()
        .filter_map(|s| classify_candidate_priority(s, window_start_ms).map(|p| (p, s))).collect();
    let mut core: Vec<(u8, &MihomoConnSample)> = matched.iter().copied().filter(|(p, _)| *p >= 2).collect();
    if core.is_empty() {
        if let Some((_, aux)) = matched.first() {
            return RouteEvidence {
                confirmed_expected_node: false,
                matched_host: aux.host.clone(),
                exit_chain: format_exit_chain(&aux.chains),
                detail: format!("仅捕获到非核心域 {}，未捕获到 AGY 核心域连接，无法确认经由 {expected_node}", aux.host),
                ..Default::default()
            };
        }
        return RouteEvidence { detail: format!("Mihomo /connections 未捕获到本次 AGY 核心域连接，无法确认经由 {expected_node}"), ..Default::default() };
    }
    if core.iter().any(|(p, _)| *p == 4) { core.retain(|(p, _)| *p == 4); }
    core.sort_by_key(|a| std::cmp::Reverse(a.0));
    let fmt_rule = |s: &MihomoConnSample| match (s.rule.is_empty(), s.rule_payload.is_empty()) {
        (true, _) => String::new(),
        (false, true) => s.rule.clone(),
        (false, false) => format!("{}({})", s.rule, s.rule_payload),
    };
    if let Some((_, bad)) = core.iter().find(|(_, s)| !chain_confirms_expected_node(&s.chains, expected_node)) {
        let chain = format_exit_chain(&bad.chains);
        let disp = if chain.is_empty() { "未知链路" } else { &chain };
        return RouteEvidence {
            confirmed_expected_node: false, matched_host: bad.host.clone(), exit_chain: chain.clone(), rule_summary: fmt_rule(bad),
            detail: format!("Mihomo 对账未命中预期节点 {expected_node}：{} 实际走 {disp}", bad.host),
        };
    }
    let (_, best) = core[0];
    let chain = format_exit_chain(&best.chains);
    RouteEvidence {
        confirmed_expected_node: true, matched_host: best.host.clone(), exit_chain: chain.clone(), rule_summary: fmt_rule(best),
        detail: format!("Mihomo 确认 {} 经由 {chain}", best.host),
    }
}

fn try_parse_json_from_text(raw: &str) -> Option<Value> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() { return None; }
    serde_json::from_str::<Value>(trimmed).ok().or_else(|| {
        let (start, end) = (trimmed.find('{')?, trimmed.rfind('}')?);
        (end > start).then(|| serde_json::from_str::<Value>(&trimmed[start..=end]).ok()).flatten()
    })
}

fn normalize_iso_cc(raw: &str) -> Option<String> {
    let t = raw.trim();
    (t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic())).then(|| t.to_ascii_uppercase())
}

fn extract_cc_from_json(val: &Value) -> Option<String> {
    const KEYS: [&str; 8] = ["region", "regionCode", "region_code", "country_code", "countryCode", "detected_location", "detectedLocation", "location"];
    match val {
        Value::Object(map) => KEYS.iter().find_map(|k| map.get(*k).and_then(|v| v.as_str()).and_then(normalize_iso_cc))
            .or_else(|| map.values().find_map(extract_cc_from_json)),
        Value::Array(arr) => arr.iter().find_map(extract_cc_from_json),
        _ => None,
    }
}

/// 纯函数：从 `agy.exe` 输出文本或 JSON 提取两字国码（如 `CN` / `HK`）
pub fn extract_detected_location_code(combined_text: &str, json_val: Option<&Value>) -> String {
    if let Some(cc) = json_val.and_then(extract_cc_from_json) { return cc; }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:detected\s+location|country[_\s-]*code|region[_\s-]*code|region)\s*[:=]\s*["']?((?-i:[A-Z]{2}))\b"#).expect("static regex valid")
    });
    re.captures(combined_text).and_then(|c| c.get(1)).and_then(|m| normalize_iso_cc(m.as_str())).unwrap_or_default()
}

fn json_indicates_authorized_usage(val: &Value) -> bool {
    let non_empty = |v: &Value| match v {
        Value::Null => false, Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(), Value::Object(o) => !o.is_empty(), _ => true,
    };
    if !val.get("status").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("SUCCESS")).unwrap_or(false) { return false; }
    val.pointer("/command/name").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("usage")).unwrap_or(false)
        || val.pointer("/command/data/groups").map(non_empty).unwrap_or(false)
        || val.get("response").map(non_empty).unwrap_or(false)
}

fn extract_minimal_json_error_text(val: &Value) -> String {
    let scalar = |v: &Value| match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    let mut parts = Vec::new();
    let push_fields = |obj: &serde_json::Map<String, Value>, parts: &mut Vec<String>| {
        for key in ["code", "error", "message"] {
            if let Some(v) = obj.get(key).and_then(scalar) {
                parts.push(format!("{key}={v}"));
            }
        }
    };
    if let Some(obj) = val.as_object() {
        push_fields(obj, &mut parts);
        if let Some(err_obj) = obj.get("error").and_then(|v| v.as_object()) {
            push_fields(err_obj, &mut parts);
        }
    }
    if parts.is_empty() { "JSON 响应未含有效错误信息".into() } else { parts.join("; ") }
}

/// 纯函数：解析 `agy.exe usage --json` 输出为结构化结论
pub fn parse_agy_usage_output(stdout: &str, stderr: &str, exit_code: Option<i32>, timed_out: bool) -> CliVerdict {
    if timed_out {
        return CliVerdict::Error { detail: format!("执行 agy.exe usage --json 超时（>{AGY_CLI_TIMEOUT_SECS}s）") };
    }
    let (combined, json_val) = (format!("{stdout}\n{stderr}"), try_parse_json_from_text(stdout).or_else(|| try_parse_json_from_text(stderr)));
    let lower = combined.to_ascii_lowercase();

    const RESTRICTED_KEYS: [&str; 8] = [
        "location_not_eligible", "region_not_eligible", "unsupported_country", "country_not_supported",
        "not available in your country", "not available in your region", "region is not supported", "unsupported location",
    ];
    if RESTRICTED_KEYS.iter().any(|k| lower.contains(k)) {
        let region_code = extract_detected_location_code(&combined, json_val.as_ref());
        let detail = if region_code.is_empty() { "Google 判定当前地区不可用（LOCATION_NOT_ELIGIBLE）".into() }
            else { format!("Google 识别地区为 {region_code}（LOCATION_NOT_ELIGIBLE）") };
        return CliVerdict::LocationRestricted { region_code, detail };
    }
    if exit_code == Some(0) {
        if let Some(ref val) = json_val {
            if json_indicates_authorized_usage(val) {
                let cnt = val.pointer("/command/data/groups").and_then(|g| g.as_array()).map(|a| a.len()).unwrap_or(0);
                let summary = if cnt > 0 { format!("已获取 AGY 配额快照（{cnt} 组）") } else { "AGY 配额接口返回 SUCCESS".into() };
                return CliVerdict::Authorized { summary };
            }
        }
    }
    const UNAUTH_KEYS: [&str; 9] = [
        "not logged in", "login required", "unauthenticated", "credentials_missing",
        "please run agy login", "no credentials", "token expired", "invalid_grant", "not authenticated",
    ];
    let has_word_407 = lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "407");
    let is_proxy_auth_err = lower.contains("proxy authentication required")
        || (has_word_407 && (lower.contains("proxy") || lower.contains("http") || lower.contains("status")));
    if !is_proxy_auth_err && UNAUTH_KEYS.iter().any(|k| lower.contains(k)) {
        return CliVerdict::Unauthenticated { detail: "本机 AGY CLI 未登录或凭证失效，请先在终端运行 `agy login` 后重试".into() };
    }
    let code_lbl = exit_code.map(|c| format!("退出码 {c}")).unwrap_or_else(|| "异常退出".into());
    let raw_err = if let Some(ref val) = json_val {
        extract_minimal_json_error_text(val)
    } else if !stderr.trim().is_empty() {
        stderr.to_string()
    } else {
        stdout.to_string()
    };
    let clean = crate::maintenance::sanitize_sensitive_text(&raw_err).split_whitespace().collect::<Vec<_>>().join(" ");
    let mut it = clean.chars();
    let head: String = it.by_ref().take(180).collect();
    let snippet = if it.next().is_none() { head } else { format!("{head}…") };
    let detail = if snippet.is_empty() { format!("agy.exe usage --json 执行失败（{code_lbl}，无输出）") }
        else { format!("agy.exe usage --json 执行失败（{code_lbl}）：{snippet}") };
    CliVerdict::Error { detail }
}

/// 纯函数：融合 CLI 结论、Mihomo 出口对账证据与节点一致性，产出最终裁决记录
pub fn adjudicate_agy_auth(
    cli_verdict: &CliVerdict, route_evidence: &RouteEvidence, node_changed_during_probe: bool,
    expected_node: &str, exit_ip: &str, now_unix: i64,
) -> AgyAuthRecord {
    let mk = |status: &str, region: String, detail: String| AgyAuthRecord {
        status: status.into(), region, detail,
        exit_chain: route_evidence.exit_chain.clone(), verified_at_unix: now_unix, exit_ip: exit_ip.into(),
    };
    match cli_verdict {
        CliVerdict::Unauthenticated { detail } => mk("unauthenticated", String::new(), detail.clone()),
        CliVerdict::Error { detail } => mk("error", String::new(), detail.clone()),
        CliVerdict::Authorized { summary } if node_changed_during_probe => mk(
            "exit_unconfirmed", String::new(), format!("探测期间 Claude-Fixed 节点发生切换（不再锁定 {expected_node}），已拒绝落盘通过（CLI：{summary}）")),
        CliVerdict::Authorized { summary } if route_evidence.confirmed_expected_node => mk("verified_ok", String::new(), format!("{summary}；{}", route_evidence.detail)),
        CliVerdict::Authorized { summary } => mk("exit_unconfirmed", String::new(), format!("CLI 返回通过但出口未确认（{}；CLI：{summary}）", route_evidence.detail)),
        CliVerdict::LocationRestricted { region_code, detail } if node_changed_during_probe => mk(
            "exit_unconfirmed", region_code.clone(), format!("探测期间 Claude-Fixed 节点发生切换（不再锁定 {expected_node}），已拒绝落盘限区（CLI：{detail}）")),
        CliVerdict::LocationRestricted { region_code, detail } if route_evidence.confirmed_expected_node => mk(
            "verified_restricted", region_code.clone(), format!("{detail}；{}", route_evidence.detail)),
        CliVerdict::LocationRestricted { region_code, detail } => mk(
            "exit_unconfirmed", region_code.clone(), format!("CLI 返回地区受限但出口未确认（{}；CLI：{detail}）", route_evidence.detail)),
    }
}

fn current_masked_ip_for_node(node_name: &str) -> String {
    super::get_fresh_verified_record(node_name).map(|r| r.masked_ip).filter(|s| !s.is_empty())
        .or_else(|| super::verified_geo_cache().read().ok().and_then(|m| {
            m.get(node_name).filter(|g| g.updated_at.elapsed().as_secs() < super::VERIFIED_GEO_CACHE_TTL_SECS).map(|g| g.masked_ip.clone())
        }).filter(|s| !s.is_empty()))
        .unwrap_or_default()
}

async fn read_capped_stream<R: tokio::io::AsyncRead + Unpin>(mut reader: R) -> Vec<u8> {
    let (mut buf, mut chunk) = (Vec::with_capacity(4096), [0u8; 4096]);
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let remain = MAX_CLI_STREAM_BYTES.saturating_sub(buf.len());
                if remain > 0 { buf.extend_from_slice(&chunk[..n.min(remain)]); }
            }
            Err(err) => { crate::logger::log_swallow("mihomo", "agy_cli_stream_read_failed", &err); break; }
        }
    }
    buf
}

fn merge_connection_samples(store: &mut HashMap<String, MihomoConnSample>, incoming: Vec<MihomoConnSample>) {
    for (idx, s) in incoming.into_iter().enumerate() {
        let key = if s.id.is_empty() { format!("anon:{}:{idx}", s.host) } else { s.id.clone() };
        store.entry(key).and_modify(|e| {
            e.seen_new_in_window |= s.seen_new_in_window;
            if e.chains.is_empty() && !s.chains.is_empty() { e.chains = s.chains.clone(); }
            if e.process.is_empty() && !s.process.is_empty() { e.process = s.process.clone(); }
            if e.process_path.is_empty() && !s.process_path.is_empty() { e.process_path = s.process_path.clone(); }
        }).or_insert(s);
    }
}

async fn fetch_baseline_connection_ids(ep: &super::MihomoEndpoint) -> Result<HashSet<String>, String> {
    let (status, body) = super::mihomo_request(ep, "GET", "/connections", None)
        .await
        .map_err(|e| format!("采集 Mihomo /connections 基线失败：{e}"))?;
    if status != 200 {
        return Err(format!("采集 Mihomo /connections 基线返回 HTTP {status}"));
    }
    let val = serde_json::from_str::<Value>(&body)
        .map_err(|e| format!("解析 Mihomo /connections 基线 JSON 失败：{e}"))?;
    let arr = val
        .get("connections")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Mihomo /connections 基线响应缺少 connections 数组".to_string())?;
    Ok(arr
        .iter()
        .filter_map(|c| c.get("id").and_then(|v| v.as_str()).map(|s| s.trim().to_string()))
        .filter(|id| !id.is_empty())
        .collect())
}

async fn sample_mihomo_connections_once(ep: &super::MihomoEndpoint, baseline: &HashSet<String>) -> Vec<MihomoConnSample> {
    match super::mihomo_request(ep, "GET", "/connections", None).await {
        Ok((200, body)) => parse_mihomo_connections_body(&body, baseline),
        _ => Vec::new(),
    }
}

/// Windows 下静默清理 `agy.exe` 可能遗留的孙进程树（自然退出路径与超时路径共用）
async fn cleanup_residual_process_tree(pid: Option<u32>, is_timeout_path: bool) {
    #[cfg(windows)]
    if let Some(pid) = pid.filter(|p| *p > 0) {
        let mut kill_cmd = tokio::process::Command::from(crate::config::system_command("taskkill"));
        kill_cmd.kill_on_drop(true).args(["/PID", &pid.to_string(), "/T", "/F"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x0800_0000);
        match tokio::time::timeout(Duration::from_secs(CHILD_CLEANUP_TIMEOUT_SECS), kill_cmd.status()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if is_timeout_path => crate::logger::log_swallow("mihomo", "agy_cli_taskkill_failed", &e),
            Ok(Err(e)) => crate::logger::log_swallow("mihomo", "agy_cli_residual_cleanup_failed", &e),
            Err(_) => crate::logger::log_failure("mihomo", "agy_cli_taskkill_timeout", "timeout", Some(CHILD_CLEANUP_TIMEOUT_SECS * 1000), "taskkill 清理 agy.exe 进程树超时", Some(json!({ "pid": pid }))),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, is_timeout_path);
    }
}

/// 终止 `agy.exe` 及其派生孙进程树（仅针对本次启动的 `agy.exe` PID，避免孙进程继承管道导致 EOF 挂起）
async fn terminate_process_tree(pid: Option<u32>, child: &mut tokio::process::Child) {
    cleanup_residual_process_tree(pid, true).await;
    if let Err(e) = child.kill().await {
        if e.kind() != std::io::ErrorKind::InvalidInput { crate::logger::log_swallow("mihomo", "agy_cli_timeout_kill_failed", &e); }
    }
    match tokio::time::timeout(Duration::from_secs(CHILD_CLEANUP_TIMEOUT_SECS), child.wait()).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => crate::logger::log_swallow("mihomo", "agy_cli_timeout_wait_failed", &e),
        Err(_) => crate::logger::log_failure("mihomo", "agy_cli_wait_cleanup_timeout", "timeout", Some(CHILD_CLEANUP_TIMEOUT_SECS * 1000), "等待 agy.exe 退出清理超时", Some(json!({ "pid": pid }))),
    }
}

async fn await_task_with_timeout<T>(handle: tokio::task::JoinHandle<T>, timeout_event: &str, join_err_event: &str, fallback: T) -> T {
    let abort_handle = handle.abort_handle();
    match tokio::time::timeout(Duration::from_secs(TASK_JOIN_TIMEOUT_SECS), handle).await {
        Ok(Ok(val)) => val,
        Ok(Err(e)) => { crate::logger::log_swallow("mihomo", join_err_event, &e); fallback }
        Err(_) => {
            abort_handle.abort();
            crate::logger::log_failure("mihomo", timeout_event, "timeout", Some(TASK_JOIN_TIMEOUT_SECS * 1000), format!("等待后台子任务收尾超时（>{TASK_JOIN_TIMEOUT_SECS}s），已强制 abort"), None);
            fallback
        }
    }
}

async fn run_agy_cli_with_mihomo_sampling(
    agy_exe: &Path, ep: &super::MihomoEndpoint, mixed_port: u16, baseline_old_ids: Arc<HashSet<String>>,
) -> Result<(String, String, Option<i32>, bool, Vec<MihomoConnSample>), String> {
    let tmp_dir = std::env::temp_dir().join(format!("fd-agy-verify-{}-{}", std::process::id(), TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建 AGY 核验临时目录失败: {e}"))?;
    let _tmp_guard = TempDirGuard(tmp_dir.clone());

    let mut cmd = tokio::process::Command::new(agy_exe);
    cmd.args(["usage", "--json"]).current_dir(&tmp_dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // 双保险：除前置硬校验 TUN 外，若 Mihomo mixed_port 可用则显式注入代理环境变量并移除 NO_PROXY，防子进程绕过代理直连
    if mixed_port > 0 {
        let proxy_url = format!("http://127.0.0.1:{mixed_port}");
        cmd.env("HTTPS_PROXY", &proxy_url)
            .env("HTTP_PROXY", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
    }
    #[cfg(windows)] { cmd.creation_flags(0x0800_0000); }
    let mut child = cmd.spawn().map_err(|e| format!("启动 agy.exe 失败（{}）: {e}", agy_exe.display()))?;
    let child_pid = child.id();
    let (stdout_pipe, stderr_pipe) = (child.stdout.take(), child.stderr.take());
    let stdout_task = tokio::spawn(async move { match stdout_pipe { Some(r) => read_capped_stream(r).await, None => Vec::new() } });
    let stderr_task = tokio::spawn(async move { match stderr_pipe { Some(r) => read_capped_stream(r).await, None => Vec::new() } });

    let stop_flag = Arc::new(AtomicBool::new(false));
    let (stop_poll, ep_poll, base_poll) = (Arc::clone(&stop_flag), ep.clone(), Arc::clone(&baseline_old_ids));
    let poll_task = tokio::spawn(async move {
        let mut merged = HashMap::new();
        while !stop_poll.load(Ordering::Acquire) {
            merge_connection_samples(&mut merged, sample_mihomo_connections_once(&ep_poll, &base_poll).await);
            tokio::time::sleep(Duration::from_millis(MIHOMO_CONN_POLL_INTERVAL_MS)).await;
        }
        merged
    });

    let (exit_code, timed_out) = match tokio::time::timeout(Duration::from_secs(AGY_CLI_TIMEOUT_SECS), child.wait()).await {
        Ok(Ok(status)) => (status.code(), false),
        Ok(Err(err)) => {
            stop_flag.store(true, Ordering::Release);
            terminate_process_tree(child_pid, &mut child).await;
            poll_task.abort(); stdout_task.abort(); stderr_task.abort();
            return Err(format!("等待 agy.exe 退出失败: {err}"));
        }
        Err(_) => { terminate_process_tree(child_pid, &mut child).await; (None, true) }
    };
    stop_flag.store(true, Ordering::Release);
    let mut merged = await_task_with_timeout(poll_task, "agy_conn_poll_timeout", "agy_conn_poll_join_failed", HashMap::new()).await;
    merge_connection_samples(&mut merged, sample_mihomo_connections_once(ep, &baseline_old_ids).await);
    let out_bytes = await_task_with_timeout(stdout_task, "agy_stdout_eof_timeout", "agy_stdout_join_failed", Vec::new()).await;
    let err_bytes = await_task_with_timeout(stderr_task, "agy_stderr_eof_timeout", "agy_stderr_join_failed", Vec::new()).await;
    Ok((
        crate::startup_audit::decode_windows_cmd_output(&out_bytes),
        crate::startup_audit::decode_windows_cmd_output(&err_bytes),
        exit_code, timed_out, merged.into_values().collect(),
    ))
}

/// 纯函数：前置硬校验（拦截 DIRECT/GLOBAL、强校验 TUN 已启用防 agy.exe 绕过代理直连暴露真实 IP、校验锁定叶子节点）
pub fn validate_preconditions_from_state(
    mode: &str,
    tun_enable: bool,
    expected_node: &str,
    proxy_type: Option<&str>,
) -> Result<(), String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "direct" => return Err("当前代理处于全局直连（DIRECT）模式，已拦截 AGY 实测以防暴露本机直连 IP".into()),
        "global" => return Err("当前代理处于全局（GLOBAL）模式，请先切换为规则（Rule）模式并锁定 Claude-Fixed 后再验 AGY".into()),
        _ => {}
    }
    if !tun_enable {
        return Err("当前未开启 TUN 模式，agy.exe 可能绕过系统代理直连 Google 暴露真实 IP，已拦截 AGY 实测（请先开启 TUN 模式后重试）".into());
    }
    let expected = expected_node.trim();
    if expected.is_empty()
        || expected.eq_ignore_ascii_case("DIRECT")
        || expected.eq_ignore_ascii_case("REJECT")
        || expected.eq_ignore_ascii_case("REJECT-DROP")
        || expected.eq_ignore_ascii_case("COMPATIBLE")
    {
        return Err(format!("Claude-Fixed 当前未指向有效代理节点（当前为「{}」），已拦截 AGY 实测", if expected.is_empty() { "空" } else { expected }));
    }
    if let Some(pt) = proxy_type {
        if is_non_leaf_proxy_type(pt) {
            return Err(format!("Claude-Fixed 当前指向嵌套策略组或非代理类型「{expected}」（type={pt}），请锁定具体落地节点后再验 AGY"));
        }
    }
    Ok(())
}

async fn validate_preconditions() -> Result<(super::MihomoEndpoint, String, u16), String> {
    let ep = super::discover_endpoint().await.ok_or_else(|| "未检测到在线的 Mihomo 内核实例，无法核验 AGY 出口".to_string())?;
    let cfg = super::fetch_configs(&ep).await.map_err(|e| format!("读取 Mihomo 运行配置失败：{e}"))?;
    let proxies = super::fetch_proxies_raw(&ep).await.map_err(|e| format!("读取 Mihomo 策略组失败：{e}"))?;
    let group = super::extract_proxy_group(&proxies, "Claude-Fixed")
        .ok_or_else(|| "未找到 Claude-Fixed 策略组，请先完成规则同步并锁定海外节点".to_string())?;
    let expected = group.now.trim().to_string();
    let proxy_type = proxies.get(&expected).and_then(|p| p.get("type")).and_then(|v| v.as_str());
    validate_preconditions_from_state(&cfg.mode, cfg.tun_enable, &expected, proxy_type)?;
    Ok((ep, expected, cfg.mixed_port))
}

fn env_var_present(upper: &str, lower: &str) -> bool {
    std::env::var_os(upper).filter(|v| !v.is_empty()).is_some()
        || std::env::var_os(lower).filter(|v| !v.is_empty()).is_some()
}

fn finish_non_terminal(node: &str, status: &str, event: &str, reason: &str, detail: String, ip: String, started: Instant) -> AgyAuthRecord {
    crate::logger::log_failure("mihomo", event, reason, Some(started.elapsed().as_millis() as u64), &detail, Some(json!({ "node": node })));
    let rec = AgyAuthRecord {
        status: status.into(), region: String::new(), detail, exit_chain: String::new(),
        verified_at_unix: chrono::Utc::now().timestamp(), exit_ip: ip,
    };
    save_agy_auth_result(node, &rec);
    rec
}

/// 对当前 `Claude-Fixed` 锁定节点执行「AGY 真实登录准入核验 + Mihomo `/connections` 出口对账」
pub async fn verify_current_node_agy_auth(force: bool) -> Result<AgyAuthRecord, String> {
    let Some(_guard) = super::try_acquire_agy_auth_lock() else {
        return Err(if super::is_agy_auth_verify_running() { "AGY 真实登录核验正在执行中，请勿重复发起" }
            else if super::is_deep_audit_running() { "节点批量深度核验正在运行中，请稍候完成后再验 AGY" }
            else if super::is_in_place_probe_running() { "当前锁定节点原地单测正在运行中，请稍候完成后再验 AGY" }
            else { "节点探测单飞锁正被占用，请稍候重试 AGY 核验" }.into());
    };
    let started = Instant::now();
    let (ep, expected_node, mixed_port) = validate_preconditions().await?;
    let (now_unix, current_ip) = (chrono::Utc::now().timestamp(), current_masked_ip_for_node(&expected_node));

    if let Some(cached) = get_disk_agy_auth_record(&expected_node) {
        if !force {
            let session_ov = agy_auth_session_overrides().read().ok().and_then(|m| m.get(&expected_node).cloned());
            if let Some(ov) = session_ov.filter(|r| r.status == "exit_unconfirmed" && r.verified_at_unix >= cached.verified_at_unix) {
                crate::logger::log_event("WARN", "mihomo", "agy_auth_verify_keep_unconfirmed", Some(started.elapsed().as_millis() as u64),
                    format!("AGY 实测保留本会话未确认状态，禁止回退旧磁盘缓存：node={expected_node}"),
                    Some(json!({ "node": expected_node, "sessionTs": ov.verified_at_unix, "diskTs": cached.verified_at_unix })));
                return Ok(ov);
            }
        }
        if should_reuse_cached_agy_auth(&cached, now_unix, &current_ip, force) {
            if let Ok(mut ov) = agy_auth_session_overrides().write() { ov.remove(&expected_node); }
            crate::logger::log_event("INFO", "mihomo", "agy_auth_verify_cache_hit", Some(started.elapsed().as_millis() as u64),
                format!("AGY 实测命中 30 分钟同出口缓存：node={expected_node} status={}", cached.status),
                Some(json!({ "node": expected_node, "status": cached.status })));
            return Ok(cached);
        }
    }
    let Some(agy_exe) = find_agy_executable() else {
        return Ok(finish_non_terminal(&expected_node, "cli_missing", "agy_auth_cli_missing", "not_ready",
            "本机未检测到 agy.exe，请先安装 Google Antigravity CLI".into(), current_ip, started));
    };

    let window_start_ms = chrono::Utc::now().timestamp_millis();
    let baseline_ids = match fetch_baseline_connection_ids(&ep).await {
        Ok(ids) => ids,
        Err(err) => {
            return Ok(finish_non_terminal(
                &expected_node,
                "exit_unconfirmed",
                "agy_auth_baseline_failed",
                "io_error",
                format!("{err}，已按 Fail-Closed 终止对账以防历史长连接复活误判"),
                current_ip,
                started,
            ));
        }
    };
    let (stdout_text, stderr_text, exit_code, timed_out, samples) =
        match run_agy_cli_with_mihomo_sampling(&agy_exe, &ep, mixed_port, Arc::new(baseline_ids)).await {
            Ok(res) => res,
            Err(err) => return Ok(finish_non_terminal(&expected_node, "error", "agy_auth_cli_spawn_failed", "io_error", err, current_ip, started)),
        };

    let after_node = super::fetch_proxy_group_now(&ep, "Claude-Fixed").await;
    let node_changed = after_node.as_deref().map(|n| n.trim() != expected_node).unwrap_or(true);
    let cli_verdict = parse_agy_usage_output(&stdout_text, &stderr_text, exit_code, timed_out);
    let route_evidence = analyze_mihomo_route_evidence(&samples, &expected_node, window_start_ms);
    let record = adjudicate_agy_auth(&cli_verdict, &route_evidence, node_changed, &expected_node, &current_ip, chrono::Utc::now().timestamp());
    save_agy_auth_result(&expected_node, &record);
    let mut meta = json!({
        "node": expected_node, "status": record.status, "region": record.region,
        "exitChain": record.exit_chain, "matchedHost": route_evidence.matched_host,
        "nodeChanged": node_changed, "sampleCount": samples.len(),
    });
    if record.status != "verified_ok" {
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("hasHttpProxy".into(), json!(env_var_present("HTTP_PROXY", "http_proxy")));
            obj.insert("hasHttpsProxy".into(), json!(env_var_present("HTTPS_PROXY", "https_proxy")));
            obj.insert("hasNoProxy".into(), json!(env_var_present("NO_PROXY", "no_proxy")));
        }
    }
    crate::logger::log_event(if record.status == "verified_ok" { "INFO" } else { "WARN" }, "mihomo", "agy_auth_verify_done",
        Some(started.elapsed().as_millis() as u64),
        format!("AGY 实测完成：node={expected_node} status={} region={} chain={} changed={} | {}", record.status, record.region, record.exit_chain, node_changed, record.detail),
        Some(meta));
    Ok(record)
}

/// 命令层封装：`auto_silent == true` 时对 `preflight_gate` 使用非阻塞 `try_lock`，拿不到立即跳过绝不阻塞一键修复/切节点/安全启动
pub async fn run_verify_agy_command(
    preflight_gate: &tokio::sync::Mutex<()>,
    force: bool,
    auto_silent: bool,
) -> Result<super::NodeReport, String> {
    let _gate = if auto_silent {
        match preflight_gate.try_lock() {
            Ok(g) => g,
            Err(_) => {
                crate::logger::log_event(
                    "INFO",
                    "mihomo",
                    "agy_auth_verify_skipped_gate_busy",
                    None,
                    "启动自动静默 AGY 核验跳过：preflight_gate 正被占用",
                    None,
                );
                return Err("preflight_busy_skipped".into());
            }
        }
    } else {
        preflight_gate.lock().await
    };
    verify_current_node_agy_auth(force)
        .await
        .map_err(|e| crate::cmd_obs::err("verify_agy_for_current_node", e))?;
    Ok(super::build_node_report_with_options(false).await)
}

/// 批量深度核验抢占单飞锁失败时的统一冲突处理（下沉自 `lib.rs` 以严守文件体积红线）
pub fn reject_deep_audit_lock_busy(auto_silent: bool) -> Result<super::DeepAuditProgress, String> {
    if super::is_in_place_probe_running() {
        crate::engines::current_node_probe::reject_deep_audit_while_in_place_busy(auto_silent)
    } else if super::is_agy_auth_verify_running() {
        let msg = "AGY 真实登录核验正在执行中，请稍候完成后再启动批量核验。".to_string();
        if auto_silent {
            crate::logger::log_info("node_audit", &msg);
            Ok(super::DeepAuditProgress { running: false, phase: "blocked".into(), message: msg, ..Default::default() })
        } else {
            Err(crate::cmd_obs::err("spawn_deep_node_audit_task", msg))
        }
    } else {
        Ok(super::get_deep_audit_progress())
    }
}
