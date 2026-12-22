//! T-302 / T-303：FDtools 客户机低频高价值匿名遥测与一键上报排障单号模块
//!
//! 分层原则（L1 / L2 / L3）：
//! - L1（纯本地记录，绝不主动发网）：全部常规体检、业务日志与所有 Claude `warn` 风险提醒
//!   （含 Free/KYC 403 `len=164/156`、`OAuth v2 鉴权`、529 官方过载、普通网络断连）；
//! - L2（静默低频高价值遥测）：仅在用户开启对应开关且发生真实故障（修复实测失败、4 层热熔断/防裸奔拦截）
//!   或 Claude 高危实锤事件（`level == "fail"`：账号封禁/验证受限/地区封锁/账号连坐/带凭证 403/退出回传 403）时触发；
//!   具备跨重启持久化去重（7 天 TTL、上限 500 条）、单机每日硬上限（10 条事件 / 3 批请求），且仅 HTTP 2xx 成功后落盘去重；
//! - L3（人工一键匿名排障单号）：由用户在环境维护页主动触发，返回唯一 `FD-YYYYMMDD-XXXXXXXX` 单号。
//!
//! 隐私红线：
//! - 绝不采集任何聊天内容、Prompt、本地代码、明文邮箱、Cookie/Token、机场订阅 URL、真实公网 IP 或完整 orgId；
//! - 所有出站字符串与嵌套 JSON 均经 `maintenance::sanitize_json_value_for_telemetry` 递归强脱敏。

use crate::config::AppConfig;
use crate::maintenance::{sanitize_for_telemetry, sanitize_json_value_for_telemetry};
use crate::state::{CheckStatus, GuardSnapshot, PreflightReport};
use crate::watchdog::{audit_claude_logs_for_accounts, build_ban_attribution_snapshot, LogEvent};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// 跨重启持久化去重保留天数（7 天）
const DEDUP_RETENTION_SECS: i64 = 7 * 24 * 3600;
/// 持久化去重表最大容量（防止无限膨胀）
const DEDUP_MAX_ENTRIES: usize = 500;
/// 单机每日 L2 主动遥测最大事件数硬上限
const DAILY_MAX_EVENTS: u32 = 10;
/// 单机每日 L2 主动遥测最大请求批次数硬上限
const DAILY_MAX_BATCHES: u32 = 3;
/// DIAG-02：单机每日故障恢复回执（`fix_incident_resolved`）独立事件数上限（不受失败配额耗尽影响）
const DAILY_MAX_RESOLVE_EVENTS: u32 = 10;
/// DIAG-02：单机每日故障恢复回执独立批次数上限
const DAILY_MAX_RESOLVE_BATCHES: u32 = 5;
/// 主动一键排障工单最小间隔（秒），防止短时间连点产生重复工单
pub const FEEDBACK_SUBMIT_COOLDOWN_SECS: i64 = 60;

pub mod diag_trail;
pub mod incidents;

static FEEDBACK_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static LAST_FEEDBACK_SUCCESS: OnceLock<Mutex<Option<(i64, String)>>> = OnceLock::new();
/// 本次进程生命周期内是否已成功送达过 start 心跳（避免重复发 start）
static START_HEARTBEAT_SENT: AtomicBool = AtomicBool::new(false);
/// start 心跳并发互斥标志（防止多路自检同时并发双发）
static START_HEARTBEAT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
pub(crate) mod direct_fallback;
/// 实时连接雷达最近一次观测到各端核心 Claude 活跃流量的 Unix 秒时间戳（零锁共享）
static LAST_WEB_SURFACE_SEEN_UNIX: AtomicI64 = AtomicI64::new(0);
static LAST_DESKTOP_SURFACE_SEEN_UNIX: AtomicI64 = AtomicI64::new(0);
static LAST_CLI_SURFACE_SEEN_UNIX: AtomicI64 = AtomicI64::new(0);

fn last_feedback_success_mutex() -> &'static Mutex<Option<(i64, String)>> {
    LAST_FEEDBACK_SUCCESS.get_or_init(|| Mutex::new(None))
}

/// 并发上报互斥 RAII 守卫，保证异常或提前返回时可靠释放
struct FeedbackInFlightGuard;

impl FeedbackInFlightGuard {
    fn try_acquire() -> Option<Self> {
        FEEDBACK_IN_FLIGHT
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok() // CAS 失败即已有上报在途，属正常互斥，调用方返回友好提示
            .map(|_| Self)
    }
}

impl Drop for FeedbackInFlightGuard {
    fn drop(&mut self) {
        FEEDBACK_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

/// 校验主动排障工单是否处于冷却期，若仍在冷却期内则返回剩余秒数
pub fn check_feedback_cooldown(last_unix: Option<i64>, now_unix: i64) -> Option<u64> {
    let last = last_unix?;
    let elapsed = now_unix.saturating_sub(last);
    if elapsed < FEEDBACK_SUBMIT_COOLDOWN_SECS {
        Some((FEEDBACK_SUBMIT_COOLDOWN_SECS - elapsed).max(1) as u64)
    } else {
        None
    }
}

/// 构造修复项实测失败的 L2 遥测签名：
/// 优先把复测项真实失败摘要（`failed_summary`，含错误码与具体卡点）置前，
/// 避免仅上报“已执行动作”成功文案而掩盖真正的复测失败根因；整体经脱敏并截断至 180 字符。
pub fn build_fix_failed_telemetry_signature(
    failed_summary: Option<&str>,
    action_message: &str,
) -> String {
    let clean_failed = failed_summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_for_telemetry)
        .unwrap_or_default();
    let clean_action = sanitize_for_telemetry(action_message.trim());

    let combined = match (!clean_failed.is_empty(), !clean_action.is_empty()) {
        (true, true) if clean_failed != clean_action => {
            format!("复测未通过: {clean_failed} | 动作: {clean_action}")
        }
        (true, _) => format!("复测未通过: {clean_failed}"),
        (false, true) => clean_action,
        (false, false) => "复测未通过（无摘要）".to_string(),
    };

    combined.chars().take(180).collect()
}

/// 判定单条结构化运行日志是否属于应收入工单 `recentToolErrors` 的有效工具报错
/// - 收录 `ERROR` 与非巡检/瞬态网络抖动类的 `WARN`
/// - 排除 `module == "node_probe"`、瞬态 `exit_trace_failed` 与 `probe_cf_body_read_failed` WARN，防止全绿工单被误标为异常
pub fn is_actionable_tool_error_log(line: &str) -> bool {
    if let Ok(val) = serde_json::from_str::<Value>(line) {
        let level = val.get("level").and_then(|v| v.as_str()).unwrap_or("").to_ascii_uppercase();
        if level == "ERROR" { return true; }
        if level == "WARN" {
            let module = val.get("module").and_then(|v| v.as_str()).unwrap_or("");
            let event = val.get("event").and_then(|v| v.as_str()).unwrap_or("");
            return module != "node_probe"
                && !matches!(event, "exit_trace_failed" | "probe_cf_body_read_failed");
        }
        return false;
    }
    if line.contains("\"ERROR\"") { return true; }
    if line.contains("\"WARN\"") {
        return !line.contains("\"module\":\"node_probe\"")
            && !line.contains("\"event\":\"exit_trace_failed\"")
            && !line.contains("\"event\":\"probe_cf_body_read_failed\"");
    }
    false
}

/// 生成匿名短安装标识（纯本地 FNV-1a 哈希，不采集任何硬件/个人明文信息，完全脱离商业授权）
pub fn anonymous_install_short_id() -> String {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let base = dirs::data_local_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("FDClaudeGuard");
            let id_path = base.join("inst.id");
            let seed = fs::read_to_string(&id_path)
                .ok() // 首次运行文件不存在属正常，随后生成并落盘
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let now = chrono::Local::now().timestamp_nanos_opt().unwrap_or(0);
                    let pid = std::process::id();
                    let generated = format!("oss-{now:x}-{pid:x}");
                    crate::cmd_obs::swallow("telemetry", "anonymous_install_short_id", "写入匿名安装 ID 失败", crate::config::atomic_write_text_safe(&id_path, &generated, "写入匿名安装 ID 失败"));
                    generated
                });
            let mut hash: u64 = 0xcbf29ce484222325;
            for b in seed.as_bytes() {
                hash ^= *b as u64;
                hash = hash.wrapping_mul(0x100000001b3);
            }
            format!("{hash:016x}")[..8].to_string()
        })
        .clone()
}

/// 校验并归一化匿名设备标识（严格对齐服务端 `^[0-9a-f]{8,64}$`，非法/空串返回 None 绝不兜底 "anonymous"）
pub fn resolve_valid_install_id_hash(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    ((8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(s)
}

/// 统一规范化遥测幂等键 `client_event_id`（严格对齐服务端 `^[A-Za-z0-9:._-]{3,96}$`，非法字符/超长折叠为 `{prefix}:h-{fnv1a:016x}`）
pub fn normalize_client_event_id(raw: &str) -> String {
    let t = raw.trim();
    let valid = (3..=96).contains(&t.len())
        && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'));
    if valid {
        return t.to_string();
    }
    let prefix = t
        .split_once(':')
        .map(|(p, _)| p)
        .filter(|p| {
            (1..=24).contains(&p.len())
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        .unwrap_or("ev");
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in if t.is_empty() { b"empty".as_slice() } else { t.as_bytes() } {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{prefix}:h-{hash:016x}")
}

/// 官方默认脱敏诊断日志与排障单号接收服务（Cloudflare Worker + D1，强脱敏长期留存，随时可一键关闭）
pub const DEFAULT_DIAG_TELEMETRY_API_URL: &str = "https://diag.rookiebird.org";

/// 脱敏遥测/排障服务端点：
/// - 优先读取环境变量 `FD_TELEMETRY_API_URL`（方便自托管覆盖，设为 `off`/`none`/`disabled` 可彻底禁发）；
/// - 未显式覆写时指向官方脱敏诊断服务 `https://diag.rookiebird.org`（仍严格受用户开关与二次强脱敏约束）。
pub fn telemetry_api_endpoint() -> Option<String> {
    if let Ok(val) = std::env::var("FD_TELEMETRY_API_URL") {
        let trimmed = val.trim().to_string();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            return None;
        }
        if !is_allowed_telemetry_base_url(&trimmed) {
            crate::logger::log_warn(
                "telemetry",
                "忽略非 HTTPS 的 FD_TELEMETRY_API_URL 覆盖（仅允许 https:// 或本机回环地址）",
            );
            return None;
        }
        return Some(trimmed);
    }
    Some(DEFAULT_DIAG_TELEMETRY_API_URL.to_string())
}

/// 严格校验遥测/Worker 端点 URL：仅允许无 userinfo 的 `https://` 或精确回环主机（`http://127.0.0.1` / `http://localhost` / `http://[::1]`），
/// 彻底封堵 `http://localhost.evil.com` 与 `http://127.0.0.1@evil.com` 等前缀绕过。
pub(crate) fn is_allowed_telemetry_base_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" => matches!(
            parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
            Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
        ),
        _ => false,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TelemetryDedupStore {
    day_key: String,
    daily_events: u32,
    daily_batches: u32,
    #[serde(default)]
    daily_resolve_events: u32,
    #[serde(default)]
    daily_resolve_batches: u32,
    /// client_event_id -> 首次成功上报的 Unix 秒时间戳
    reported: HashMap<String, i64>,
}

static DEDUP_STATE: OnceLock<Mutex<TelemetryDedupStore>> = OnceLock::new();
static TELEMETRY_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static FEEDBACK_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn telemetry_http_client() -> &'static reqwest::Client {
    TELEMETRY_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

fn feedback_http_client() -> &'static reqwest::Client {
    FEEDBACK_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// TELEM-02：对拟上传云端的自由文本（`summary`、`signature`、日志 `message`）掩码当前代理节点原始名称（如自建 VPS / 专属专线名 -> `[NODE:US#a1b2]`）。
/// 对纯 ASCII 短词（`< 4` 字符，如 `"US"`/`"id"`/`"ts"`/`"log"`）或协议保留词跳过盲替，杜绝污染 JSON 枚举与结构化字段。
pub fn redact_proxy_node_name_in_telemetry(
    text: &str,
    current_node: &str,
    region_code: &str,
) -> String {
    let node = current_node.trim();
    let char_cnt = node.chars().count();
    let is_short_ascii = node.is_ascii() && char_cnt < 4;
    if char_cnt < 2
        || is_short_ascii
        || matches!(
            node.to_ascii_uppercase().as_str(),
            "DIRECT"
                | "REJECT"
                | "REJECT-DROP"
                | "GLOBAL"
                | "PASS"
                | "COMPATIBLE"
                | "CLAUDE-FIXED"
                | "FAIL"
                | "WARN"
                | "ERROR"
                | "INFO"
                | "NODE"
                | "MESSAGE"
                | "MODULE"
                | "LEVEL"
                | "EVENT"
        )
        || !text.contains(node)
    {
        return text.to_string();
    }
    let mut hash: u32 = 0x811c9dc5;
    for b in node.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    let cc_raw = region_code.trim();
    let cc = if cc_raw.len() == 2 && cc_raw.chars().all(|c| c.is_ascii_alphabetic()) {
        cc_raw.to_ascii_uppercase()
    } else {
        "XX".to_string()
    };
    let tag = format!("[NODE:{cc}#{:04x}]", (hash & 0xffff));
    text.replace(node, &tag)
}

/// 仅对工具事件或 JSONL 日志中的自由描述字段执行节点名掩码（不触碰 JSON 键名及枚举字段 `id`/`level`/`status`/`regionCode`）
fn redact_node_name_in_json_value(v: Value, current_node: &str, region_code: &str) -> Value {
    match v {
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|x| redact_node_name_in_json_value(x, current_node, region_code))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, val)| {
                    let is_free_text_key = matches!(
                        k.as_str(),
                        "summary" | "signature" | "message" | "reason" | "detail" | "error"
                    );
                    let next_val = match val {
                        Value::String(s) if is_free_text_key => Value::String(
                            redact_proxy_node_name_in_telemetry(&s, current_node, region_code),
                        ),
                        other => redact_node_name_in_json_value(other, current_node, region_code),
                    };
                    (k, next_val)
                })
                .collect(),
        ),
        other => other,
    }
}

fn dedup_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("telemetry-dedup.json"))
}

fn load_dedup_store_from(path: &Path) -> TelemetryDedupStore {
    let Ok(raw) = fs::read_to_string(path) else {
        return TelemetryDedupStore::default();
    };
    serde_json::from_str::<TelemetryDedupStore>(&raw).unwrap_or_else(|e| { crate::cmd_obs::note("telemetry", "load_dedup_store", "parse_error", &format!("遥测去重表解析失败，已重置: line {} column {}", e.line(), e.column())); Default::default() })
}

fn persist_dedup_store_to(path: &Path, store: &TelemetryDedupStore) {
    if let Ok(json_str) = serde_json::to_string_pretty(store) {
        crate::cmd_obs::swallow("telemetry", "persist_dedup_store_to", "保存遥测去重表失败", crate::config::atomic_write_text_safe(path, &json_str, "保存遥测去重表失败"));
    }
}

fn dedup_store_mutex() -> &'static Mutex<TelemetryDedupStore> {
    DEDUP_STATE.get_or_init(|| {
        let loaded = dedup_store_path()
            .map(|p| load_dedup_store_from(&p))
            .unwrap_or_default();
        Mutex::new(loaded)
    })
}

fn prune_and_roll_day(store: &mut TelemetryDedupStore, today: &str, now_unix: i64) {
    if store.day_key != today {
        store.day_key = today.to_string();
        store.daily_events = 0;
        store.daily_batches = 0;
        store.daily_resolve_events = 0;
        store.daily_resolve_batches = 0;
    }
    store
        .reported
        .retain(|_, ts| now_unix.saturating_sub(*ts) <= DEDUP_RETENTION_SECS);
    if store.reported.len() > DEDUP_MAX_ENTRIES {
        let mut pairs: Vec<(String, i64)> =
            store.reported.iter().map(|(k, v)| (k.clone(), *v)).collect();
        pairs.sort_by_key(|a| std::cmp::Reverse(a.1));
        pairs.truncate(DEDUP_MAX_ENTRIES);
        store.reported = pairs.into_iter().collect();
    }
}

/// 纯函数：从候选事件列表中按已去重集合 + 失败/恢复双隔离单机日配额筛选出允许发网的事件列表
fn filter_events_with_quota(
    store: &mut TelemetryDedupStore,
    candidates: Vec<Value>,
    today: &str,
    now_unix: i64,
) -> Vec<Value> {
    prune_and_roll_day(store, today, now_unix);
    let mut rem_fail = if store.daily_batches >= DAILY_MAX_BATCHES
        || store.daily_events >= DAILY_MAX_EVENTS
    {
        0usize
    } else {
        (DAILY_MAX_EVENTS - store.daily_events) as usize
    };
    let mut rem_resolve = if store.daily_resolve_batches >= DAILY_MAX_RESOLVE_BATCHES
        || store.daily_resolve_events >= DAILY_MAX_RESOLVE_EVENTS
    {
        0usize
    } else {
        (DAILY_MAX_RESOLVE_EVENTS - store.daily_resolve_events) as usize
    };
    if rem_fail == 0 && rem_resolve == 0 {
        return Vec::new();
    }
    let mut selected = Vec::new();
    let mut batch_seen = std::collections::HashSet::new();

    for mut ev in candidates {
        let is_resolve = incidents::is_resolution_telemetry_event(&ev);
        if is_resolve {
            if rem_resolve == 0 {
                continue;
            }
        } else if rem_fail == 0 {
            continue;
        }
        let raw_cid = ev
            .get("client_event_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let fallback_cid = if raw_cid.is_empty() {
            format!(
                "{}:{}:{}",
                ev.get("event_type").and_then(|v| v.as_str()).unwrap_or("ev"),
                ev.get("tag").and_then(|v| v.as_str()).unwrap_or(""),
                ev.get("signature").and_then(|v| v.as_str()).unwrap_or("")
            )
        } else {
            raw_cid.to_string()
        };
        let cid = normalize_client_event_id(&fallback_cid);
        if let Some(obj) = ev.as_object_mut() {
            obj.insert("client_event_id".to_string(), Value::String(cid.clone()));
        }
        if store.reported.contains_key(&cid) || !batch_seen.insert(cid) {
            continue;
        }
        if is_resolve {
            rem_resolve -= 1;
        } else {
            rem_fail -= 1;
        }
        selected.push(ev);
    }
    selected
}

/// 仅在 HTTP 2xx 确认服务端落库成功后，才提交去重指纹与失败/恢复各自独立的单机日配额
fn commit_reported_events(
    store: &mut TelemetryDedupStore,
    sent_events: &[Value],
    today: &str,
    now_unix: i64,
) {
    prune_and_roll_day(store, today, now_unix);
    let mut fail_cnt = 0u32;
    let mut resolve_cnt = 0u32;
    for ev in sent_events {
        if incidents::is_resolution_telemetry_event(ev) {
            resolve_cnt = resolve_cnt.saturating_add(1);
        } else {
            fail_cnt = fail_cnt.saturating_add(1);
        }
        if let Some(cid) = ev.get("client_event_id").and_then(|v| v.as_str()) {
            let trimmed = cid.trim();
            if !trimmed.is_empty() {
                store.reported.insert(trimmed.to_string(), now_unix);
            }
        }
    }
    if fail_cnt > 0 {
        store.daily_batches = store.daily_batches.saturating_add(1);
        store.daily_events = store.daily_events.saturating_add(fail_cnt);
    }
    if resolve_cnt > 0 {
        store.daily_resolve_batches = store.daily_resolve_batches.saturating_add(1);
        store.daily_resolve_events = store.daily_resolve_events.saturating_add(resolve_cnt);
    }
    prune_and_roll_day(store, today, now_unix);
}

/// DIAG-01 & DIAG-02 统一异步收口钩子：在预检或修复完成后评估持续失败事件与故障恢复配对回执
pub fn spawn_post_preflight_diag_and_resolution_telemetry(
    cfg: &AppConfig,
    report: &PreflightReport,
    snapshot: &GuardSnapshot,
    source: incidents::ResolutionTriggerSource,
    mut extra_tool_events: Vec<Value>,
) {
    if !cfg.telemetry_tool_diag_enabled {
        return;
    }
    let now_utc = chrono::Utc::now();
    if source.is_preflight() {
        if let Some(persist_ev) =
            diag_trail::observe_preflight_for_persistent_fail(report, snapshot, now_utc)
        {
            extra_tool_events.push(persist_ev);
        }
    }
    let cfg_owned = cfg.clone();
    let rep_owned = report.clone();
    let snap_owned = snapshot.clone();
    let api_ep = telemetry_api_endpoint();
    let inst = anonymous_install_short_id();
    tauri::async_runtime::spawn(async move {
        let now_unix = now_utc.timestamp();
        let cfg_for_ledger = cfg_owned.clone();
        let rep_for_ledger = rep_owned;
        let cur_node_for_ledger = snap_owned.current_node.clone();
        let resolved_evs = tokio::task::spawn_blocking(move || {
            incidents::collect_resolved_incident_events_on_report(
                &cfg_for_ledger,
                &rep_for_ledger,
                &cur_node_for_ledger,
                source,
                now_unix,
            )
        })
        .await
        .unwrap_or_default(); // swallow-ok: spawn_blocking 线程取消/异常时回退空列表
        extra_tool_events.extend(resolved_evs);
        if !extra_tool_events.is_empty() {
            flush_telemetry_events_if_enabled(
                &cfg_owned,
                api_ep.as_deref(),
                &inst,
                &snap_owned,
                &[],
                extra_tool_events,
            )
            .await;
        }
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedbackReportResult {
    pub ticket_id: String,
    pub created_at: String,
    pub uploaded_bytes: usize,
    pub endpoint_used: String,
    pub message: String,
}

/// 从现有授权服务 API URL（如 `https://xxx/api/v1/activate`）推导同源 Worker 根路径
/// ACC-P0-6：强制要求 HTTPS（仅回环测试地址允许 http://，防明文降级外泄）
pub fn derive_worker_base_url(activate_endpoint: Option<&str>) -> Option<String> {
    let raw = activate_endpoint?.trim();
    if raw.is_empty() || !is_allowed_telemetry_base_url(raw) {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/api/v1/activate") {
        Some(prefix.to_string())
    } else if let Some(idx) = trimmed.find("/api/v1/") {
        Some(trimmed[..idx].to_string())
    } else {
        Some(trimmed.to_string())
    }
}

/// 判断单条 Claude 日志事件是否符合 L2 后台静默遥测准入条件：
/// 仅采集非模拟的高危实锤事件（`level == "fail"`），严格排除所有 `warn`（含难以区分 Free/KYC 的 403 `len=164/156`、`OAuth v2 鉴权`、529 过载、普通网络断连）
pub fn is_eligible_for_l2_claude_telemetry(ev: &LogEvent) -> bool {
    ev.anomaly && !ev.simulated && ev.level == "fail"
}

/// 构建统一脱敏载荷（同时供前端预览 JSON 与 L3 一键匿名上报排障复用）
pub fn build_anonymized_feedback_payload(
    install_id_short: &str,
    snapshot: &GuardSnapshot,
    report: &PreflightReport,
    logs: &[LogEvent],
    tz_jump_warning: Option<&str>,
) -> Value {
    let acct_audit = audit_claude_logs_for_accounts();
    let attribution = build_ban_attribution_snapshot(
        logs,
        &acct_audit,
        tz_jump_warning,
        &snapshot.region_code,
        snapshot.node_drift_warn,
        snapshot.kill_switch_active,
    );

    let failed_checks: Vec<Value> = report
        .items
        .iter()
        .filter(|i| i.status != CheckStatus::Ok)
        .map(|i| {
            json!({
                "id": i.id,
                "status": format!("{:?}", i.status).to_lowercase(),
                "summary": sanitize_for_telemetry(&i.summary),
            })
        })
        .collect();

    // L3 人工一键排障上报：采集命中的 fail / warn 摘要（最多 20 条，绝不传 ok 与对话内容）
    let claude_error_events: Vec<Value> = logs
        .iter()
        .filter(|e| e.anomaly && !e.simulated)
        .take(20)
        .map(|e| {
            let first_line = e.context.lines().next().unwrap_or("");
            let sig = sanitize_for_telemetry(first_line);
            let compact_sig: String = sig.chars().take(180).collect();
            json!({
                "id": e.id,
                "tag": e.tag,
                "level": e.level,
                "ruleId": e.rule_id,
                "repeatCount": e.repeat_count.max(1),
                "signature": compact_sig,
            })
        })
        .collect();

    // 仅采集最近 15 条 FDtools 自身有效 WARN/ERROR 运行日志（若为 JSONL 则仅对自由文本字段掩码节点名后序列化，保护 JSON 键名完整）
    let recent_tool_errors: Vec<String> = crate::logger::read_recent_logs(60)
        .into_iter()
        .filter(|line| is_actionable_tool_error_log(line))
        .rev()
        .take(15)
        .map(|l| {
            let masked_line = if let Ok(parsed) = serde_json::from_str::<Value>(&l) {
                serde_json::to_string(&redact_node_name_in_json_value(
                    parsed,
                    &snapshot.current_node,
                    &snapshot.region_code,
                ))
                .unwrap_or(l)
            } else {
                redact_proxy_node_name_in_telemetry(&l, &snapshot.current_node, &snapshot.region_code)
            };
            sanitize_for_telemetry(&masked_line)
        })
        .collect();

    let normalized_install_id = resolve_valid_install_id_hash(install_id_short).unwrap_or_default();
    let raw_payload = json!({
        "schemaVersion": 2,
        "appVersion": env!("CARGO_PKG_VERSION"),
        "app_version": env!("CARGO_PKG_VERSION"),
        "installIdHash": normalized_install_id,
        "install_id_hash": normalized_install_id,
        "toolDiagnostics": {
            "clashVersion": sanitize_for_telemetry(&snapshot.clash_version),
            "clashPort": snapshot.clash_port,
            "clashOnline": snapshot.clash_online,
            "regionCode": snapshot.region_code,
            "killSwitchActive": snapshot.kill_switch_active,
            "mustPassed": snapshot.must_passed,
            "mustTotal": snapshot.must_total,
            "failedChecks": failed_checks,
            "recentToolErrors": recent_tool_errors,
        },
        "claudeErrorEvents": claude_error_events,
        "preBanAttribution72h": attribution,
    });

    let masked_payload = redact_node_name_in_json_value(
        raw_payload,
        &snapshot.current_node,
        &snapshot.region_code,
    );
    sanitize_json_value_for_telemetry(masked_payload)
}

/// T-303：用户主动触发「一键匿名上报排障」，POST 到 Worker `/api/v1/feedback/report` 生成唯一排障单号
pub async fn submit_anonymous_feedback_report(
    api_endpoint: Option<&str>,
    install_id_short: &str,
    snapshot: &GuardSnapshot,
    report: &PreflightReport,
    logs: &[LogEvent],
    tz_jump_warning: Option<&str>,
) -> Result<FeedbackReportResult, String> {
    let base = derive_worker_base_url(api_endpoint).ok_or_else(|| {
        "当前版本未配置云端遥测服务地址，请改用「导出脱敏 AI 诊断包」手动发送。".to_string()
    })?;
    let Some(valid_install_id) = resolve_valid_install_id_hash(install_id_short) else {
        crate::cmd_obs::note("telemetry", "submit_anonymous_feedback_report", "invalid_install_id", "匿名设备标识无效，跳过主动上报");
        return Err("匿名设备标识异常，已跳过本次上报，请重启客户端后重试。".to_string());
    };

    // 防连点与并发双发保护：同进程 60 秒内不重复生成相同排障工单（失败不锁冷却）
    let _in_flight_guard = FeedbackInFlightGuard::try_acquire()
        .ok_or_else(|| "脱敏诊断日志正在上报中，请稍候片刻再试。".to_string())?;
    let now_unix = chrono::Utc::now().timestamp();
    if let Ok(guard) = last_feedback_success_mutex().lock() {
        if let Some((last_ts, ref last_ticket)) = *guard {
            if let Some(remain) = check_feedback_cooldown(Some(last_ts), now_unix) {
                return Err(format!(
                    "刚刚已生成排障单号 {last_ticket}，请 {remain} 秒后再试，避免重复提交。"
                ));
            }
        }
    }

    let url = format!("{base}/api/v1/feedback/report");

    // 重磁盘日志扫描移入 spawn_blocking，不阻塞 async 工作线程
    let install_owned = valid_install_id;
    let snap_owned = snapshot.clone();
    let report_owned = report.clone();
    let logs_owned = logs.to_vec();
    let tz_owned = tz_jump_warning.map(|s| s.to_string());
    let payload = tokio::task::spawn_blocking(move || {
        build_anonymized_feedback_payload(
            &install_owned,
            &snap_owned,
            &report_owned,
            &logs_owned,
            tz_owned.as_deref(),
        )
    })
    .await
    .map_err(|e| crate::cmd_obs::err("submit_anonymous_feedback_report", format!("构造脱敏载荷任务异常: {e}")))?;

    let body_str =
        serde_json::to_string(&payload).map_err(|e| crate::cmd_obs::err("submit_anonymous_feedback_report", format!("序列化脱敏载荷失败: {e}")))?;
    let uploaded_bytes = body_str.len();

    // TELEM-01 三态 Fail-Closed：仅新鲜 ConfirmedOffline 允许直连，Unknown（首检未完成/状态未知/矛盾/过期）或 Online 失败绝不直连
    let route_state = direct_fallback::resolve_effective_proxy_route_state(
        snapshot.proxy_route_state,
        snapshot.proxy_state_observed_at_ms,
        crate::state::now_epoch_ms(),
    );
    let resp = match route_state {
        direct_fallback::ProxyRouteState::Unknown => {
            return Err(crate::cmd_obs::err(
                "submit_anonymous_feedback_report",
                "本机代理状态尚未确认，按隐私红线拒绝直连上报；请待自检完成后重试或改用本地导出脱敏诊断包",
            ));
        }
        direct_fallback::ProxyRouteState::Online(port) => {
            let Some(p_client) =
                direct_fallback::build_proxied_http_client(true, port, Duration::from_secs(6))
            else {
                return Err(crate::cmd_obs::err(
                    "submit_anonymous_feedback_report",
                    "经本机代理上报失败，可稍后重试或改用本地导出脱敏诊断包",
                ));
            };
            p_client
                .post(&url)
                .header("Content-Type", "application/json")
                .body(body_str)
                .send()
                .await
                .map_err(|e| {
                    crate::cmd_obs::note(
                        "telemetry",
                        "submit_feedback_report",
                        "proxy_send",
                        &format!("经本机代理上报请求失败: {e}"),
                    );
                    crate::cmd_obs::err(
                        "submit_anonymous_feedback_report",
                        "经本机代理上报失败，可稍后重试或改用本地导出脱敏诊断包",
                    )
                })?
        }
        direct_fallback::ProxyRouteState::ConfirmedOffline => feedback_http_client()
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body_str)
            .send()
            .await
            .map_err(|e| {
                crate::cmd_obs::err(
                    "submit_anonymous_feedback_report",
                    format!("连接匿名排障上报服务失败（可改用本地导出脱敏诊断包）：{e}"),
                )
            })?,
    };

    let status = resp.status();
    let resp_json: Value = resp
        .json()
        .await
        .map_err(|e| crate::cmd_obs::err("submit_anonymous_feedback_report", format!("解析上报服务响应失败 (HTTP {status}): {e}")))?;

    if !status.is_success() || resp_json.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let msg = resp_json
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("服务端拒绝或尚未升级遥测表结构");
        return Err(crate::cmd_obs::err("submit_anonymous_feedback_report", format!("匿名上报未完成 (HTTP {status})：{msg}")));
    }

    let ticket_id = resp_json
        .get("ticket_id")
        .and_then(|v| v.as_str())
        .unwrap_or("FD-UNKNOWN")
        .to_string();
    let created_at = resp_json
        .get("created_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if let Ok(mut guard) = last_feedback_success_mutex().lock() {
        *guard = Some((chrono::Utc::now().timestamp(), ticket_id.clone()));
    }

    Ok(FeedbackReportResult {
        ticket_id: ticket_id.clone(),
        created_at,
        uploaded_bytes,
        endpoint_used: url,
        message: format!("已通过统一脱敏管线匿名上报，排障单号：{ticket_id}"),
    })
}

/// T-302：L2 严格低频高价值后台静默遥测
async fn prepare_tool_diag_candidates(
    locked_node: Option<&str>,
    snapshot: &GuardSnapshot,
    tool_events: Vec<Value>,
) -> Vec<Value> {
    let needs_trail = tool_events
        .iter()
        .any(diag_trail::is_tool_failure_event_needing_trail);
    let (trail, rsnap) = if needs_trail {
        let now_utc = chrono::Utc::now();
        let cur_node = snapshot.current_node.clone();
        let cur_reg = snapshot.region_code.clone();
        let locked_owned = locked_node.map(ToString::to_string);
        let tr = tokio::task::spawn_blocking(move || {
            diag_trail::collect_recent_diag_trail_with_locked(
                now_utc,
                &cur_node,
                locked_owned.as_deref(),
                &cur_reg,
            )
        })
        .await
        .unwrap_or_default(); // swallow-ok: spawn_blocking 线程取消/异常时回退空尾迹
        (tr, diag_trail::build_compact_runtime_snap(snapshot))
    } else {
        (Vec::new(), Value::Null)
    };
    let mut out = Vec::with_capacity(tool_events.len());
    for tev in tool_events {
        let mut masked =
            redact_node_name_in_json_value(tev, &snapshot.current_node, &snapshot.region_code);
        if let Some(ln) = locked_node.filter(|s| !s.trim().is_empty()) {
            masked = redact_node_name_in_json_value(masked, ln, &snapshot.region_code);
        }
        let mut sanitized = sanitize_json_value_for_telemetry(masked);
        if diag_trail::is_tool_failure_event_needing_trail(&sanitized) {
            diag_trail::attach_diag_context_and_enforce_budget(
                &mut sanitized,
                trail.clone(),
                rsnap.clone(),
            );
        }
        out.push(sanitized);
    }
    out
}

/// 异步后台上报 L2 聚合诊断事件：
/// - 严格受双开关控制
/// - Claude 日志仅收 `level == "fail"`（严禁上报 Free/KYC 403 `warn`、`OAuth v2 鉴权`、529、普通断连）
/// - 跨重启持久化去重 + 单机每日硬上限（10 条事件 / 3 批请求）
/// - 仅 HTTP 2xx 成功后落盘去重与计数，断网不丢指纹、超时 2s 静默放弃
pub async fn flush_telemetry_events_if_enabled(
    cfg: &AppConfig,
    api_endpoint: Option<&str>,
    install_id_short: &str,
    snapshot: &GuardSnapshot,
    new_claude_events: &[LogEvent],
    tool_events: Vec<Value>,
) {
    if !cfg.telemetry_tool_diag_enabled && !cfg.telemetry_claude_summary_enabled {
        return;
    }
    let Some(base) = derive_worker_base_url(api_endpoint) else {
        return;
    };
    let Some(valid_install_id) = resolve_valid_install_id_hash(install_id_short) else {
        crate::cmd_obs::note("telemetry", "flush_telemetry_events", "invalid_install_id", "匿名设备标识无效，跳过批量遥测上报");
        return;
    };

    let mut candidates: Vec<Value> = Vec::new();

    // 1. Claude 高危实锤日志（仅 level == "fail"）
    if cfg.telemetry_claude_summary_enabled {
        let eligible_claude: Vec<LogEvent> = new_claude_events
            .iter()
            .filter(|e| is_eligible_for_l2_claude_telemetry(e))
            .cloned()
            .collect();
        if !eligible_claude.is_empty() {
            let snap_region = snapshot.region_code.clone();
            let snap_drift = snapshot.node_drift_warn;
            let snap_ks = snapshot.kill_switch_active;
            let evs_for_attr = eligible_claude.clone();
            let attr = tokio::task::spawn_blocking(move || {
                let acct_audit = audit_claude_logs_for_accounts();
                build_ban_attribution_snapshot(
                    &evs_for_attr,
                    &acct_audit,
                    None,
                    &snap_region,
                    snap_drift,
                    snap_ks,
                )
            })
            .await
            .map_err(|e| crate::cmd_obs::note("telemetry", "flush_telemetry_events", "attr_join", &format!("归因计算任务异常: {e}"))).ok();

            for ev in &eligible_claude {
                let sig = sanitize_for_telemetry(ev.context.lines().next().unwrap_or(""));
                let (factors, org_cnt) = match &attr {
                    Some(a) => (a.top_risk_factors.clone(), a.unique_org_hash_count),
                    None => (Vec::new(), 0),
                };
                candidates.push(sanitize_json_value_for_telemetry(json!({
                    "category": "claude_error",
                    "event_type": "claude_log_alert",
                    "level": ev.level,
                    "tag": ev.tag,
                    "signature": sig.chars().take(180).collect::<String>(),
                    "repeat_count": ev.repeat_count.max(1),
                    "pre_ban_factors": factors,
                    "env": {
                        "region": snapshot.region_code,
                        "clashPort": snapshot.clash_port,
                        "driftWarn": snapshot.node_drift_warn,
                        "uniqueOrgHashCount": org_cnt,
                    },
                    "client_event_id": normalize_client_event_id(&format!("claude:{}", ev.id)),
                })));
            }
        }
    }

    // 2. 工具自身高价值诊断事件（DIAG-01：自动挂载 60s 黑匣子尾迹 diagTrail + runtimeSnap 并强制执行 <= 3072B 硬门禁）
    if cfg.telemetry_tool_diag_enabled && !tool_events.is_empty() {
        candidates.extend(
            prepare_tool_diag_candidates(cfg.locked_node_for_ip.as_deref(), snapshot, tool_events)
                .await,
        );
    }

    if candidates.is_empty() {
        return;
    }

    // P2-5：L2 遥测批次发送串行化互斥锁，防止并发重复发网击穿去重与日配额
    static L2_UPLOAD_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    let _upload_guard = L2_UPLOAD_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;

    // 统一使用 UTC 日期作为日配额窗口，免疫用户切换 Windows 时区导致跨日重置与重复上报
    let today = chrono::Utc::now().format("%Y%m%d").to_string();
    let now_unix = chrono::Utc::now().timestamp();

    let batch = {
        let Ok(mut store) = dedup_store_mutex().lock() else {
            return;
        };
        filter_events_with_quota(&mut store, candidates, &today, now_unix)
    };

    if batch.is_empty() {
        return;
    }

    let url = format!("{base}/api/v1/telemetry/batch");
    let body = json!({
        "install_id_hash": valid_install_id,
        "app_version": env!("CARGO_PKG_VERSION"),
        "events": batch,
    });

    // TELEM-01：仅 HTTP 2xx 且响应体 ok==true 才落盘去重与同步事故账本；采用三态路由，Unknown / Online 失败绝不直连
    let started = std::time::Instant::now();
    let route_state = direct_fallback::resolve_effective_proxy_route_state(
        snapshot.proxy_route_state,
        snapshot.proxy_state_observed_at_ms,
        crate::state::now_epoch_ms(),
    );
    let outcome = direct_fallback::post_json_with_privacy_state(
        &url,
        &body,
        route_state,
        Duration::from_secs(5),
        Some(telemetry_http_client()),
        Duration::from_secs(2),
    )
    .await;
    direct_fallback::log_l2_batch_outcome(&outcome, batch.len(), started.elapsed().as_millis() as u64);
    if outcome.accepted {
        let store_snapshot = if let Ok(mut store) = dedup_store_mutex().lock() {
            commit_reported_events(&mut store, &batch, &today, now_unix);
            Some(store.clone())
        } else {
            None
        };
        let tool_diag_on = cfg.telemetry_tool_diag_enabled;
        let sent_for_ledger = batch.clone();
        let path_opt = dedup_store_path();
        crate::cmd_obs::swallow("telemetry", "flush_telemetry_events_if_enabled", "spawn_blocking", tokio::task::spawn_blocking(move || {
            if let (Some(snap_store), Some(path)) = (store_snapshot, path_opt) {
                persist_dedup_store_to(&path, &snap_store);
            }
            incidents::sync_ledger_after_batch_2xx(tool_diag_on, &sent_for_ledger, now_unix);
        })
        .await);
    }
}

/// 当前采样周期各端 Claude 活跃标记（网页端 / 桌面客户端 / CLI）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaudeSurfaceActive {
    pub web: bool,
    pub desktop: bool,
    pub cli: bool,
}

impl ClaudeSurfaceActive {
    /// 任一端处于活跃状态即计入总守护时长
    pub fn any(&self) -> bool {
        self.web || self.desktop || self.cli
    }
}

/// 当日多维度活跃分钟数快照（总常驻 + 总守护 + 网页/客户端/CLI 独立分钟数）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActivityMinutesSnapshot {
    pub guard_minutes: u32,
    pub claude_minutes: u32,
    pub web_minutes: u32,
    pub desktop_minutes: u32,
    pub cli_minutes: u32,
}

/// 纯函数：判断实时连接是否属于计入活跃守护的核心 Claude 业务连接（排除 REJECT 拦截与纯遥测域名）
pub fn is_core_claude_activity_conn(domain_category: &str, host: &str, action: &str) -> bool {
    if action.trim().eq_ignore_ascii_case("REJECT") {
        return false;
    }
    if domain_category == "telemetry" {
        return false;
    }
    if matches!(
        domain_category,
        "core_api" | "web_chat" | "oauth" | "feature_flag"
    ) {
        return true;
    }
    let h = host.trim().to_ascii_lowercase();
    let matches_suffix = |suffix: &str| h == suffix || h.ends_with(&format!(".{suffix}"));
    matches_suffix("claude.ai") || matches_suffix("anthropic.com") || matches_suffix("claude.com")
}

/// 记录连接雷达观测到的各端活跃时间戳（仅做原子写入，零锁零 I/O）
pub fn note_live_claude_surfaces(web: bool, desktop: bool, cli: bool) {
    if !web && !desktop && !cli {
        return;
    }
    let now = chrono::Utc::now().timestamp();
    if web {
        LAST_WEB_SURFACE_SEEN_UNIX.store(now, Ordering::Relaxed);
    }
    if desktop {
        LAST_DESKTOP_SURFACE_SEEN_UNIX.store(now, Ordering::Relaxed);
    }
    if cli {
        LAST_CLI_SURFACE_SEEN_UNIX.store(now, Ordering::Relaxed);
    }
}

/// 读取最近 `max_age_secs` 秒内雷达观测到的各端活跃状态（用于覆盖网页端短连接间隙）
pub fn recent_live_claude_surfaces(max_age_secs: i64) -> ClaudeSurfaceActive {
    let now = chrono::Utc::now().timestamp();
    let is_recent = |ts: i64| ts > 0 && now.saturating_sub(ts) <= max_age_secs;
    ClaudeSurfaceActive {
        web: is_recent(LAST_WEB_SURFACE_SEEN_UNIX.load(Ordering::Relaxed)),
        desktop: is_recent(LAST_DESKTOP_SURFACE_SEEN_UNIX.load(Ordering::Relaxed)),
        cli: is_recent(LAST_CLI_SURFACE_SEEN_UNIX.load(Ordering::Relaxed)),
    }
}

/// 当日多维度活跃时长累加器（跨 UTC 零点自动重置，仅存当日匿名累计秒数，不记录任何轨迹或时间戳）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityDurationTracker {
    pub day_utc: String,
    pub guard_secs: u64,
    pub claude_secs: u64,
    #[serde(default)]
    pub web_secs: u64,
    #[serde(default)]
    pub desktop_secs: u64,
    #[serde(default)]
    pub cli_secs: u64,
}

impl ActivityDurationTracker {
    /// 累加一次采样时长（向后兼容旧双维度签名）；跨 UTC 日期自动归零
    pub fn record_sample(&mut self, day_utc: &str, delta_secs: u64, claude_running: bool) {
        if self.day_utc != day_utc {
            self.reset_for_day(day_utc);
        }
        self.guard_secs = self.guard_secs.saturating_add(delta_secs).min(86_400);
        if claude_running {
            self.claude_secs = self.claude_secs.saturating_add(delta_secs).min(86_400);
        }
    }

    /// 累加一次三端细分采样时长（总守护时长取三端并集，避免并发开多端导致守护率超 100%）
    pub fn record_surface_sample(
        &mut self,
        day_utc: &str,
        delta_secs: u64,
        surfaces: ClaudeSurfaceActive,
    ) {
        if self.day_utc != day_utc {
            self.reset_for_day(day_utc);
        }
        self.guard_secs = self.guard_secs.saturating_add(delta_secs).min(86_400);
        if surfaces.any() {
            self.claude_secs = self.claude_secs.saturating_add(delta_secs).min(86_400);
        }
        if surfaces.web {
            self.web_secs = self.web_secs.saturating_add(delta_secs).min(86_400);
        }
        if surfaces.desktop {
            self.desktop_secs = self.desktop_secs.saturating_add(delta_secs).min(86_400);
        }
        if surfaces.cli {
            self.cli_secs = self.cli_secs.saturating_add(delta_secs).min(86_400);
        }
    }

    fn reset_for_day(&mut self, day_utc: &str) {
        self.day_utc = day_utc.to_string();
        self.guard_secs = 0;
        self.claude_secs = 0;
        self.web_secs = 0;
        self.desktop_secs = 0;
        self.cli_secs = 0;
    }

    /// 返回当日双维度活跃分钟数 `(guard_minutes, claude_minutes)`（四舍五入，上限 1440）
    pub fn snapshot_minutes(&self) -> (u32, u32) {
        let s = self.snapshot_surface_minutes();
        (s.guard_minutes, s.claude_minutes)
    }

    /// 返回当日全维度活跃分钟数（含网页端 / 桌面客户端 / CLI 独立分钟数，上限 1440）
    pub fn snapshot_surface_minutes(&self) -> ActivityMinutesSnapshot {
        let to_min = |secs: u64| -> u32 { ((secs.saturating_add(30)) / 60).min(1440) as u32 };
        ActivityMinutesSnapshot {
            guard_minutes: to_min(self.guard_secs),
            claude_minutes: to_min(self.claude_secs),
            web_minutes: to_min(self.web_secs),
            desktop_minutes: to_min(self.desktop_secs),
            cli_minutes: to_min(self.cli_secs),
        }
    }
}

fn activity_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("activity-today.json"))
}

fn load_activity_tracker_from(path: &Path, today_utc: &str) -> ActivityDurationTracker {
    let Ok(raw) = fs::read_to_string(path) else {
        return ActivityDurationTracker {
            day_utc: today_utc.to_string(),
            ..Default::default()
        };
    };
    let mut loaded = serde_json::from_str::<ActivityDurationTracker>(&raw).unwrap_or_else(|e| { crate::cmd_obs::note("telemetry", "load_activity_tracker", "parse_error", &format!("活跃时长文件解析失败，已重置: line {} column {}", e.line(), e.column())); Default::default() });
    if loaded.day_utc != today_utc {
        loaded = ActivityDurationTracker {
            day_utc: today_utc.to_string(),
            ..Default::default()
        };
    } else {
        loaded.guard_secs = loaded.guard_secs.min(86_400);
        loaded.claude_secs = loaded.claude_secs.min(loaded.guard_secs);
        loaded.web_secs = loaded.web_secs.min(loaded.guard_secs);
        loaded.desktop_secs = loaded.desktop_secs.min(loaded.guard_secs);
        loaded.cli_secs = loaded.cli_secs.min(loaded.guard_secs);
    }
    loaded
}

fn persist_activity_tracker_to(path: &Path, tracker: &ActivityDurationTracker) {
    if let Ok(json_str) = serde_json::to_string(tracker) {
        crate::cmd_obs::swallow("telemetry", "persist_activity_tracker_to", "保存当日活跃时长失败", crate::config::atomic_write_text_safe(path, &json_str, "保存当日活跃时长失败"));
    }
}

static ACTIVITY_TRACKER: OnceLock<Mutex<ActivityDurationTracker>> = OnceLock::new();

fn activity_tracker_mutex() -> &'static Mutex<ActivityDurationTracker> {
    ACTIVITY_TRACKER.get_or_init(|| {
        let today_utc = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let loaded = activity_store_path()
            .map(|p| load_activity_tracker_from(&p, &today_utc))
            .unwrap_or_else(|| ActivityDurationTracker {
                day_utc: today_utc,
                ..Default::default()
            });
        Mutex::new(loaded)
    })
}

/// 将内存中的当日活跃时长轻量原子落盘，防止同日重启后重置归零丢失时长
pub fn persist_activity_tracker() {
    let snapshot = activity_tracker_mutex()
        .lock()
        .ok() // 锁中毒时跳过本次落盘，下一周期重试
        .map(|g| g.clone());
    if let (Some(snap), Some(path)) = (snapshot, activity_store_path()) {
        persist_activity_tracker_to(&path, &snap);
    }
}

/// 记录一次后台运行时长采样（供守护协程每 60 秒调用一次；兼容旧签名）
pub fn record_activity_sample(delta_secs: u64, claude_running: bool) {
    let day_utc = chrono::Utc::now().format("%Y-%m-%d").to_string();
    if let Ok(mut tracker) = activity_tracker_mutex().lock() {
        tracker.record_sample(&day_utc, delta_secs, claude_running);
    }
}

/// 记录一次含三端细分（网页端 / 桌面客户端 / CLI）的后台运行时长采样
pub fn record_activity_surface_sample(delta_secs: u64, surfaces: ClaudeSurfaceActive) {
    let day_utc = chrono::Utc::now().format("%Y-%m-%d").to_string();
    if let Ok(mut tracker) = activity_tracker_mutex().lock() {
        tracker.record_surface_sample(&day_utc, delta_secs, surfaces);
    }
}

/// 读取当前当日双维度活跃分钟数 `(guard_minutes, claude_minutes)`
pub fn current_activity_minutes() -> (u32, u32) {
    let s = current_activity_surface_minutes();
    (s.guard_minutes, s.claude_minutes)
}

/// 读取当前当日全维度活跃分钟数（含网页端 / 桌面客户端 / CLI）
pub fn current_activity_surface_minutes() -> ActivityMinutesSnapshot {
    let day_utc = chrono::Utc::now().format("%Y-%m-%d").to_string();
    if let Ok(mut tracker) = activity_tracker_mutex().lock() {
        if tracker.day_utc != day_utc {
            tracker.record_surface_sample(&day_utc, 0, ClaudeSurfaceActive::default());
        }
        return tracker.snapshot_surface_minutes();
    }
    ActivityMinutesSnapshot::default()
}

/// 构造最小匿名心跳载荷（向后兼容旧签名，三端细分默认 0）
pub fn build_heartbeat_payload(
    install_id_short: &str,
    event: &str,
    guard_minutes: u32,
    claude_minutes: u32,
) -> Value {
    build_heartbeat_payload_with_surfaces(
        install_id_short,
        event,
        ActivityMinutesSnapshot {
            guard_minutes,
            claude_minutes,
            ..Default::default()
        },
    )
}

/// 构造含三端细分（网页端 / 桌面客户端 / CLI）的最小匿名心跳载荷（向后兼容旧签名，preflight 延迟默认 0）
pub fn build_heartbeat_payload_with_surfaces(
    install_id_short: &str,
    event: &str,
    snap: ActivityMinutesSnapshot,
) -> Value {
    build_heartbeat_payload_with_metrics(
        install_id_short,
        event,
        snap,
        PreflightLatencySnapshot::default(),
    )
}

/// 构造含三端细分与 preflight 耗时分位数（p50/p95）的最小匿名心跳载荷（不含账号、节点、路径或对话内容）
pub fn build_heartbeat_payload_with_metrics(
    install_id_short: &str,
    event: &str,
    snap: ActivityMinutesSnapshot,
    preflight_latency: PreflightLatencySnapshot,
) -> Value {
    let safe_event = match event {
        "start" | "tick" | "stop" => event,
        _ => "tick",
    };
    let normalized_install_id = resolve_valid_install_id_hash(install_id_short).unwrap_or_default();
    json!({
        "install_id_hash": normalized_install_id,
        "app_version": env!("CARGO_PKG_VERSION"),
        "os_arch": format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        "event": safe_event,
        "guard_minutes": snap.guard_minutes.min(1440),
        "claude_minutes": snap.claude_minutes.min(1440),
        "web_minutes": snap.web_minutes.min(1440),
        "desktop_minutes": snap.desktop_minutes.min(1440),
        "cli_minutes": snap.cli_minutes.min(1440),
        "preflight_p50_ms": preflight_latency.p50_ms.min(PREFLIGHT_LATENCY_MAX_MS),
        "preflight_p95_ms": preflight_latency.p95_ms.min(PREFLIGHT_LATENCY_MAX_MS),
    })
}

/// preflight 耗时观测上限（10 分钟，过滤异常系统时钟跳变脏样本）
const PREFLIGHT_LATENCY_MAX_MS: u32 = 600_000;
/// preflight 耗时滑动样本窗口上限（按 UTC 日自动重置）
const PREFLIGHT_LATENCY_MAX_SAMPLES: usize = 128;
/// 唤醒后 preflight 次数观测窗口（10 分钟）
pub const WAKE_PREFLIGHT_OBSERVE_WINDOW_SECS: u64 = 600;

/// preflight 耗时分位数快照（毫秒）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreflightLatencySnapshot {
    pub sample_count: u32,
    pub p50_ms: u32,
    pub p95_ms: u32,
}

/// 当日 preflight 耗时滑动窗口采样器（跨 UTC 零点自动清空，纯内存轻量统计）
#[derive(Debug, Clone, Default)]
pub struct PreflightLatencyTracker {
    day_utc: String,
    samples_ms: std::collections::VecDeque<u32>,
}

/// 纯函数：按标准最近秩（nearest-rank: ceil(pct * n / 100) - 1）从已排序样本计算分位数
pub fn compute_percentile_ms(sorted: &[u32], pct: u32) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let n = sorted.len();
    let clamped_pct = pct.clamp(1, 100) as usize;
    let rank = (n.saturating_mul(clamped_pct).saturating_add(99) / 100).saturating_sub(1);
    sorted[rank.min(n - 1)]
}

impl PreflightLatencyTracker {
    pub fn record_sample(&mut self, day_utc: &str, elapsed_ms: u64) {
        if self.day_utc != day_utc {
            self.day_utc = day_utc.to_string();
            self.samples_ms.clear();
        }
        let clamped = elapsed_ms.min(PREFLIGHT_LATENCY_MAX_MS as u64) as u32;
        if self.samples_ms.len() >= PREFLIGHT_LATENCY_MAX_SAMPLES {
            self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(clamped);
    }

    pub fn snapshot(&self) -> PreflightLatencySnapshot {
        if self.samples_ms.is_empty() {
            return PreflightLatencySnapshot::default();
        }
        let mut sorted: Vec<u32> = self.samples_ms.iter().copied().collect();
        sorted.sort_unstable();
        PreflightLatencySnapshot {
            sample_count: sorted.len().min(u32::MAX as usize) as u32,
            p50_ms: compute_percentile_ms(&sorted, 50),
            p95_ms: compute_percentile_ms(&sorted, 95),
        }
    }
}

static PREFLIGHT_LATENCY_TRACKER: OnceLock<Mutex<PreflightLatencyTracker>> = OnceLock::new();

fn preflight_latency_mutex() -> &'static Mutex<PreflightLatencyTracker> {
    PREFLIGHT_LATENCY_TRACKER.get_or_init(|| Mutex::new(PreflightLatencyTracker::default()))
}

/// 记录一次 preflight 总耗时（毫秒），供遥测心跳汇总 p50/p95
pub fn record_preflight_latency_ms(elapsed_ms: u64) {
    let day_utc = chrono::Utc::now().format("%Y-%m-%d").to_string();
    if let Ok(mut tracker) = preflight_latency_mutex().lock() {
        tracker.record_sample(&day_utc, elapsed_ms);
    }
}

/// 读取当日 preflight 耗时分位数快照（跨 UTC 日自动归零）
pub fn current_preflight_latency_percentiles() -> PreflightLatencySnapshot {
    let day_utc = chrono::Utc::now().format("%Y-%m-%d").to_string();
    if let Ok(mut tracker) = preflight_latency_mutex().lock() {
        if tracker.day_utc != day_utc {
            tracker.day_utc = day_utc;
            tracker.samples_ms.clear();
        }
        return tracker.snapshot();
    }
    PreflightLatencySnapshot::default()
}

/// 唤醒后 10 分钟 preflight 次数统计摘要
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakePreflightWindowSummary {
    pub window_id: u64,
    pub trigger: String,
    pub preflight_count: u32,
    pub elapsed_ms: u64,
    pub early_closed: bool,
}

#[derive(Debug, Clone)]
struct ActiveWakePreflightWindow {
    window_id: u64,
    trigger: String,
    started_at: std::time::Instant,
    preflight_count: u32,
}

/// 纯状态机：追踪最近一次真实休眠唤醒（电源恢复/墙钟跳变）后 10 分钟内的 preflight 执行次数
#[derive(Debug, Default)]
pub struct WakePreflightWindowTracker {
    next_id: u64,
    active: Option<ActiveWakePreflightWindow>,
}

impl WakePreflightWindowTracker {
    /// 开启新的 10 分钟唤醒观测窗；若上一窗口尚未结算，则提前结算并返回其摘要避免丢数据
    pub fn start_window(
        &mut self,
        now: std::time::Instant,
        trigger: &str,
    ) -> (u64, Option<WakePreflightWindowSummary>) {
        let prev = self.active.take().map(|w| WakePreflightWindowSummary {
            window_id: w.window_id,
            trigger: w.trigger,
            preflight_count: w.preflight_count,
            elapsed_ms: now.saturating_duration_since(w.started_at).as_millis() as u64,
            early_closed: true,
        });
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.active = Some(ActiveWakePreflightWindow {
            window_id: id,
            trigger: trigger.to_string(),
            started_at: now,
            preflight_count: 0,
        });
        (id, prev)
    }

    /// 在活跃的 10 分钟窗口内记录一次 preflight；超出 10 分钟不计入
    pub fn record_preflight(&mut self, now: std::time::Instant) {
        if let Some(ref mut w) = self.active {
            if now.saturating_duration_since(w.started_at)
                <= Duration::from_secs(WAKE_PREFLIGHT_OBSERVE_WINDOW_SECS)
            {
                w.preflight_count = w.preflight_count.saturating_add(1);
            }
        }
    }

    /// 到期结算指定 `window_id` 的观测窗；若已被新唤醒提前结算取代则返回 `None`
    pub fn finish_window(
        &mut self,
        window_id: u64,
        now: std::time::Instant,
    ) -> Option<WakePreflightWindowSummary> {
        if self.active.as_ref().map(|w| w.window_id) != Some(window_id) {
            return None;
        }
        let w = self.active.take()?;
        Some(WakePreflightWindowSummary {
            window_id: w.window_id,
            trigger: w.trigger,
            preflight_count: w.preflight_count,
            elapsed_ms: now.saturating_duration_since(w.started_at).as_millis() as u64,
            early_closed: false,
        })
    }
}

static WAKE_PREFLIGHT_TRACKER: OnceLock<Mutex<WakePreflightWindowTracker>> = OnceLock::new();

fn wake_preflight_tracker_mutex() -> &'static Mutex<WakePreflightWindowTracker> {
    WAKE_PREFLIGHT_TRACKER.get_or_init(|| Mutex::new(WakePreflightWindowTracker::default()))
}

/// 真实唤醒（电源恢复或墙钟跳变）时开启 10 分钟 preflight 观测窗
pub fn start_wake_preflight_window(trigger: &str) -> (u64, Option<WakePreflightWindowSummary>) {
    let now = std::time::Instant::now();
    if let Ok(mut guard) = wake_preflight_tracker_mutex().lock() {
        return guard.start_window(now, trigger);
    }
    (0, None)
}

/// 记录一次 preflight 到当前活跃的唤醒 10 分钟观测窗（无活跃窗口时零开销直接返回）
pub fn record_preflight_for_wake_window() {
    let now = std::time::Instant::now();
    if let Ok(mut guard) = wake_preflight_tracker_mutex().lock() {
        guard.record_preflight(now);
    }
}

/// 到期结算指定唤醒观测窗
pub fn finish_wake_preflight_window(window_id: u64) -> Option<WakePreflightWindowSummary> {
    let now = std::time::Instant::now();
    if let Ok(mut guard) = wake_preflight_tracker_mutex().lock() {
        return guard.finish_window(window_id, now);
    }
    None
}

/// 预阻断安全窗退出 L2 遥测事件参数（纯观测结构体，不含任何明文路径/节点名/凭据）
#[derive(Debug, Clone, Copy)]
pub struct WakePreblockExitTelemetryParams<'a> {
    pub trigger_source: &'a str,
    pub stage: &'a str,
    pub window_ms: u64,
    pub flow_total_ms: u64,
    pub setup_firewall_ms: u64,
    pub recovered: bool,
    pub released: bool,
    pub killswitch_triggered: bool,
    pub killed_processes: u32,
    pub claude_procs: u32,
    pub net_shift_only: bool,
    pub clash_port: u16,
    pub region_code: &'a str,
    pub utc_hour_key: &'a str,
}

/// 纯函数：构造预阻断安全窗退出 L2 遥测事件载荷（供 `flush_telemetry_events_if_enabled` 复用统一开关、去重与强脱敏管线）
pub fn build_wake_preblock_exit_telemetry_event(p: &WakePreblockExitTelemetryParams<'_>) -> Value {
    let level = if p.killswitch_triggered {
        "error"
    } else if !p.recovered || !p.released {
        "warn"
    } else {
        "info"
    };
    let outcome_tag = if p.killswitch_triggered {
        "ks"
    } else if p.recovered {
        "ok"
    } else {
        "warn"
    };
    let sig = format!(
        "trigger={} stage={} window_ms={} ks={} killed={}",
        p.trigger_source, p.stage, p.window_ms, p.killswitch_triggered, p.killed_processes
    );
    sanitize_json_value_for_telemetry(json!({
        "category": "tool_diag",
        "event_type": "wake_preblock_exit",
        "level": level,
        "tag": "wake_guard",
        "signature": sig,
        "repeat_count": 1,
        "pre_ban_factors": [],
        "env": {
            "triggerSource": p.trigger_source,
            "stage": p.stage,
            "windowMs": p.window_ms,
            "flowTotalMs": p.flow_total_ms,
            "setupFirewallMs": p.setup_firewall_ms,
            "recovered": p.recovered,
            "released": p.released,
            "killswitchTriggered": p.killswitch_triggered,
            "killedProcesses": p.killed_processes,
            "claudeProcs": p.claude_procs,
            "netShiftOnly": p.net_shift_only,
            "clashPort": p.clash_port,
            "region": p.region_code,
        },
        "client_event_id": normalize_client_event_id(&format!(
            "wake_exit:{}:{}:{}:{}",
            p.trigger_source, p.stage, outcome_tag, p.utc_hour_key
        )),
    }))
}

/// 发送一次匿名活跃心跳（启动 / 每 30 分钟 / 退出；严格受用户开关、FD_TELEMETRY_API_URL=off 与三态代理路由约束）
pub(crate) async fn send_anonymous_heartbeat(
    enabled: bool,
    event: &str,
    route_state: direct_fallback::ProxyRouteState,
    timeout_ms: u64,
) -> bool {
    if !enabled {
        return false;
    }
    let Some(base) = telemetry_api_endpoint() else {
        return false;
    };
    let install_id = anonymous_install_short_id();
    let Some(valid_install_id) = resolve_valid_install_id_hash(&install_id) else {
        crate::cmd_obs::note("telemetry", "send_anonymous_heartbeat", "invalid_install_id", "匿名设备标识无效，跳过活跃心跳上报");
        return false;
    };
    let snap = current_activity_surface_minutes();
    let preflight_latency = current_preflight_latency_percentiles();
    let payload =
        build_heartbeat_payload_with_metrics(&valid_install_id, event, snap, preflight_latency);
    let url = format!("{}/api/v1/heartbeat", base.trim_end_matches('/'));
    let timeout = Duration::from_millis(timeout_ms.clamp(600, 6000));

    // TELEM-01：复用 direct_fallback 三态 Fail-Closed 路由与 ok==true 校验；Unknown 与 Online 失败绝不直连
    let started = std::time::Instant::now();
    let proxy_timeout = if event == "stop" { timeout.min(Duration::from_millis(900)) } else { timeout };
    let outcome = direct_fallback::post_json_with_privacy_state(
        &url,
        &payload,
        route_state,
        proxy_timeout,
        None,
        timeout,
    )
    .await;
    direct_fallback::log_heartbeat_outcome(&outcome, event, started.elapsed().as_millis() as u64);
    outcome.accepted
}

/// 纯函数：判定在自检完成后是否应当触发一次 start 心跳（零盲轮询、仅在 12 项必须全部通过后触发）
pub fn should_trigger_preflight_heartbeat(
    enabled: bool,
    start_sent: bool,
    in_flight: bool,
    must_passed: u32,
    must_total: u32,
) -> bool {
    enabled && !start_sent && !in_flight && must_total > 0 && must_passed >= must_total
}

/// 查询当前进程是否已成功送达过首次 start 心跳
pub fn has_sent_start_heartbeat() -> bool {
    START_HEARTBEAT_SENT.load(Ordering::Acquire)
}

/// 标记当前进程已成功送达首次心跳（供 30 分钟常规 tick 成功时同步收口）
pub fn mark_start_heartbeat_sent() {
    START_HEARTBEAT_SENT.store(true, Ordering::Release);
}

/// P2-5：复用 START_HEARTBEAT_IN_FLIGHT 单飞锁的异步 start 心跳发送（防止 30m 循环与自检事件驱动并发双发 start）
pub(crate) async fn try_send_start_heartbeat_once(
    route_state: direct_fallback::ProxyRouteState,
    timeout_ms: u64,
) -> bool {
    if START_HEARTBEAT_SENT.load(Ordering::Acquire) {
        return true;
    }
    // RAII：future 被取消或 panic 时在途标记同样复位
    let Some(_guard) = direct_fallback::InFlightGuard::try_acquire(&START_HEARTBEAT_IN_FLIGHT)
    else {
        return false;
    };
    let ok = send_anonymous_heartbeat(true, "start", route_state, timeout_ms).await;
    if ok {
        START_HEARTBEAT_SENT.store(true, Ordering::Release);
    }
    ok
}

/// 自检完成 / 12 项全部通过后的唯一事件驱动 start 心跳入口：
/// - 未开启开关、已成功发送过、正在发送中、或必须项未全绿时直接跳过；
/// - 若发送失败则仅释放并发锁，绝不做定时盲重试，静待下次自检完成且必须项全绿时再试。
pub(crate) fn trigger_start_heartbeat_if_preflight_passed(
    enabled: bool,
    route_state: direct_fallback::ProxyRouteState,
    must_passed: u32,
    must_total: u32,
) {
    if !should_trigger_preflight_heartbeat(
        enabled,
        START_HEARTBEAT_SENT.load(Ordering::Acquire),
        START_HEARTBEAT_IN_FLIGHT.load(Ordering::Acquire),
        must_passed,
        must_total,
    ) {
        return;
    }
    if START_HEARTBEAT_IN_FLIGHT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    #[cfg(not(test))]
    {
        let guard = direct_fallback::InFlightGuard::adopt(&START_HEARTBEAT_IN_FLIGHT);
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            persist_activity_tracker();
            let ok = send_anonymous_heartbeat(true, "start", route_state, 4000).await;
            if ok {
                START_HEARTBEAT_SENT.store(true, Ordering::Release);
            }
        });
    }
    #[cfg(test)]
    {
        let _ = route_state;
        drop(direct_fallback::InFlightGuard::adopt(&START_HEARTBEAT_IN_FLIGHT));
    }
}

/// 退出前尽力发送一次 stop 心跳（严格 1.2 秒硬上限，必须在隐藏窗口与托盘后调用，确保零体感卡顿）
pub(crate) fn send_shutdown_heartbeat_blocking(
    enabled: bool,
    route_state: direct_fallback::ProxyRouteState,
) {
    persist_activity_tracker();
    if !enabled || telemetry_api_endpoint().is_none() {
        return;
    }
    tauri::async_runtime::block_on(async {
        let _ = tokio::time::timeout(
            Duration::from_millis(1200),
            send_anonymous_heartbeat(true, "stop", route_state, 1000),
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchdog::parse_log_line;
    use tempfile::tempdir;

    #[test]
    fn t302_derive_worker_base_url_strips_activate_path() {
        assert_eq!(
            derive_worker_base_url(Some("https://fd-lic.example.workers.dev/api/v1/activate")),
            Some("https://fd-lic.example.workers.dev".to_string())
        );
        assert_eq!(derive_worker_base_url(Some("")), None);
        assert_eq!(derive_worker_base_url(None), None);
    }

    #[test]
    fn t303_sanitize_for_telemetry_strips_uuid_sub_token_json_path_and_jwt() {
        let raw = r#"url=https://sub.example.net/api/v1/client/subscribe/AbCdEf123456?token=deadbeef01234567 orgId=11111111-2222-4333-8444-555555555555 user=alice@test.com path="C:\\Users\\alice\\AppData" jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c \"sessionKey\":\"sk-secret-99999\""#;
        let clean = sanitize_for_telemetry(raw);
        assert!(!clean.contains("deadbeef01234567"));
        assert!(!clean.contains("AbCdEf123456"));
        assert!(!clean.contains("11111111-2222-4333-8444-555555555555"));
        assert!(!clean.contains("alice@test.com"));
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!clean.contains("sk-secret-99999"));
    }

    #[test]
    fn batch2_l2_telemetry_excludes_warn_and_free_403_noise_and_allows_fail_only() {
        // Free/KYC 403 len=164（warn）必须被 L2 过滤，绝不主动上报
        let free_or_kyc = parse_log_line(
            "main.log",
            10,
            "2026-11-24 01:42:49 [info] oauth failed: authorize returned 403 <json error=permission_error len=164>",
        )
        .unwrap();
        assert_eq!(free_or_kyc.level, "warn");
        assert!(!is_eligible_for_l2_claude_telemetry(&free_or_kyc));

        // OAuth v2 鉴权（warn）与 529 官方过载（warn）必须被 L2 过滤
        let oauth_v2 = parse_log_line(
            "main.log",
            11,
            "2026-11-24 01:42:49 [info] [oauth-v2] fresh exchange failed for orgId=11111111 (auth_error)",
        )
        .unwrap();
        assert!(!is_eligible_for_l2_claude_telemetry(&oauth_v2));

        let overloaded = parse_log_line(
            "main.log",
            12,
            "2026-11-24 10:10:00 [warn] Anthropic API overloaded_error status=529",
        )
        .unwrap();
        assert!(!is_eligible_for_l2_claude_telemetry(&overloaded));

        // 确认封号 / 验证受限（fail）允许进入 L2
        let banned = parse_log_line(
            "main.log",
            13,
            "2026-11-23 12:54:05 [error] oauth failed: authorize returned 403 <json error=permission_error len=130> OAuth token revoked",
        )
        .unwrap();
        assert_eq!(banned.level, "fail");
        assert!(is_eligible_for_l2_claude_telemetry(&banned));
    }

    #[test]
    fn batch2_dedup_persistence_and_daily_quota_enforcement() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("telemetry-dedup.json");
        let mut store = TelemetryDedupStore::default();
        let now = 1_795_000_000i64;

        // 1. 生成 15 条不同事件：受 DAILY_MAX_EVENTS=10 截断，仅允许 10 条
        let cands: Vec<Value> = (0..15)
            .map(|i| json!({ "client_event_id": format!("ev-{i}") }))
            .collect();
        let selected = filter_events_with_quota(&mut store, cands.clone(), "20261125", now);
        assert_eq!(selected.len(), DAILY_MAX_EVENTS as usize);

        // 未提交前（模拟断网失败），再次过滤仍可重发
        let retry_before_commit = filter_events_with_quota(&mut store, cands.clone(), "20261125", now);
        assert_eq!(retry_before_commit.len(), DAILY_MAX_EVENTS as usize);

        // 模拟 HTTP 2xx 成功后落盘
        commit_reported_events(&mut store, &selected, "20261125", now);
        persist_dedup_store_to(&store_path, &store);

        // 模拟进程重启后重新加载：当日配额已满，且已报指纹被过滤
        let mut reloaded = load_dedup_store_from(&store_path);
        assert!(filter_events_with_quota(&mut reloaded, cands.clone(), "20261125", now).is_empty());

        // 跨日后（20261126）：当日配额清零，但 7 天内已报过的 10 条仍被去重，仅剩 5 条新指纹
        let next_day = filter_events_with_quota(&mut reloaded, cands, "20261126", now + 86_400);
        assert_eq!(next_day.len(), 5);
    }

    #[test]
    fn v041_b08_feedback_payload_includes_snake_and_camel_install_and_version_fields() {
        let snap = crate::state::build_initial_snapshot(&AppConfig::default());
        let report = PreflightReport {
            checked_at: "2026-11-27 18:00:00".into(),
            stage: "ready".into(),
            items: Vec::new(),
        };
        let payload = build_anonymized_feedback_payload("9f2a8c1d", &snap, &report, &[], None);
        assert_eq!(payload.get("install_id_hash").and_then(|v| v.as_str()), Some("9f2a8c1d"));
        assert_eq!(payload.get("installIdHash").and_then(|v| v.as_str()), Some("9f2a8c1d"));
        assert_eq!(
            payload.get("app_version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            payload.get("appVersion").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn heartbeat_tracker_accumulates_dual_durations_and_resets_across_utc_day() {
        let mut tracker = ActivityDurationTracker::default();
        // 当日采样：30 分钟常驻，其中 10 分钟检测到 Claude 运行
        for i in 0..30 {
            tracker.record_sample("2026-12-01", 60, i < 10);
        }
        assert_eq!(tracker.snapshot_minutes(), (30, 10));

        // 跨 UTC 零点后自动归零重新累计
        tracker.record_sample("2026-12-02", 120, true);
        assert_eq!(tracker.snapshot_minutes(), (2, 2));

        // 最小载荷契约校验（仅含匿名计数，不含任何敏感字段）
        let payload = build_heartbeat_payload("750339fc", "tick", 95, 42);
        assert_eq!(payload["install_id_hash"], "750339fc");
        assert_eq!(payload["event"], "tick");
        assert_eq!(payload["guard_minutes"], 95);
        assert_eq!(payload["claude_minutes"], 42);
        assert!(payload.get("ip").is_none());
        assert!(payload.get("email").is_none());
    }

    #[test]
    fn heartbeat_tracker_persists_across_same_day_restart_and_resets_next_utc_day() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("activity-today.json");

        // 同日第一次启动累计 180 分钟常驻 + 60 分钟护航
        let mut t1 = ActivityDurationTracker::default();
        t1.record_sample("2026-12-06", 180 * 60, false);
        t1.record_sample("2026-12-06", 60 * 60, true);
        persist_activity_tracker_to(&store_path, &t1);

        // 同日重启后继承已累计时长并继续累加 30 分钟
        let mut t2 = load_activity_tracker_from(&store_path, "2026-12-06");
        assert_eq!(t2.snapshot_minutes(), (240, 60));
        t2.record_sample("2026-12-06", 30 * 60, true);
        assert_eq!(t2.snapshot_minutes(), (270, 90));

        // 跨 UTC 次日启动自动清零
        let t_next_day = load_activity_tracker_from(&store_path, "2026-12-07");
        assert_eq!(t_next_day.snapshot_minutes(), (0, 0));
        assert_eq!(
            t_next_day.snapshot_surface_minutes(),
            ActivityMinutesSnapshot::default()
        );
    }

    #[test]
    fn heartbeat_tracker_tracks_web_desktop_cli_independently_and_unions_claude_minutes() {
        let mut tracker = ActivityDurationTracker::default();
        // 10 分钟仅网页端、5 分钟桌面客户端+CLI 并发、5 分钟纯空闲
        for _ in 0..10 {
            tracker.record_surface_sample(
                "2026-12-10",
                60,
                ClaudeSurfaceActive {
                    web: true,
                    desktop: false,
                    cli: false,
                },
            );
        }
        for _ in 0..5 {
            tracker.record_surface_sample(
                "2026-12-10",
                60,
                ClaudeSurfaceActive {
                    web: false,
                    desktop: true,
                    cli: true,
                },
            );
        }
        for _ in 0..5 {
            tracker.record_surface_sample("2026-12-10", 60, ClaudeSurfaceActive::default());
        }
        let snap = tracker.snapshot_surface_minutes();
        assert_eq!(snap.guard_minutes, 20);
        // 并发双端仅按并集计 5 分钟，总守护 = 10 + 5 = 15，绝不超 guard_minutes
        assert_eq!(snap.claude_minutes, 15);
        assert_eq!(snap.web_minutes, 10);
        assert_eq!(snap.desktop_minutes, 5);
        assert_eq!(snap.cli_minutes, 5);

        let payload = build_heartbeat_payload_with_surfaces("ae34313f", "tick", snap);
        assert_eq!(payload["guard_minutes"], 20);
        assert_eq!(payload["claude_minutes"], 15);
        assert_eq!(payload["web_minutes"], 10);
        assert_eq!(payload["desktop_minutes"], 5);
        assert_eq!(payload["cli_minutes"], 5);

        // 旧版持久化 JSON（无 webSecs/desktopSecs/cliSecs）可平滑反序列化
        let dir = tempdir().unwrap();
        let legacy_path = dir.path().join("legacy-activity.json");
        fs::write(
            &legacy_path,
            r#"{"dayUtc":"2026-12-10","guardSecs":1800,"claudeSecs":600}"#,
        )
        .unwrap();
        let loaded = load_activity_tracker_from(&legacy_path, "2026-12-10");
        let loaded_snap = loaded.snapshot_surface_minutes();
        assert_eq!(loaded_snap.guard_minutes, 30);
        assert_eq!(loaded_snap.claude_minutes, 10);
        assert_eq!(loaded_snap.web_minutes, 0);
        assert_eq!(loaded_snap.desktop_minutes, 0);
        assert_eq!(loaded_snap.cli_minutes, 0);

        // 核心连接过滤：排除 REJECT、telemetry 与非核心第三方域
        assert!(is_core_claude_activity_conn("web_chat", "claude.ai", "PROXY"));
        assert!(is_core_claude_activity_conn("core_api", "api.anthropic.com", "PROXY"));
        assert!(!is_core_claude_activity_conn("web_chat", "claude.ai", "REJECT"));
        assert!(!is_core_claude_activity_conn("telemetry", "statsig.anthropic.com", "PROXY"));
        assert!(!is_core_claude_activity_conn("cf_shield", "challenges.cloudflare.com", "PROXY"));
        assert!(!is_core_claude_activity_conn("unknown_new", "fakeclaude.ai", "PROXY"));
    }
}

#[cfg(test)]
#[path = "quota_tests.rs"]
mod quota_tests;

#[cfg(test)]
#[path = "id_normalize_tests.rs"]
mod id_normalize_tests;
