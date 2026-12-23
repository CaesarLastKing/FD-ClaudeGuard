pub mod agy_auth_verify;
pub mod agy_infer_guard;
pub(crate) mod agy_infer_hash;
#[cfg(test)]
mod agy_infer_guard_tests;
pub mod agy_infer_probe;
mod agy_probe;
pub(crate) mod clash_dir;
pub(crate) mod endpoint_probe;
mod gpt_probe;
mod log_throttle;
pub mod node_health_policy;
#[cfg(test)]
mod node_health_policy_tests;
pub(crate) mod pipe_client;
pub(crate) mod quic_audit;
#[cfg(test)]
mod v0528_fix_tests;
pub use agy_auth_verify::{get_agy_auth_record, verify_current_node_agy_auth, AgyAuthRecord};
pub use agy_infer_hash::{compute_exit_ip_hash, GeoProbeObservation};
pub(crate) use agy_infer_hash::{classify_preflight_claude_probe_status, ClaudeProbeMergeInput};
pub use clash_dir::{
    clash_verge_config_dir, clash_verge_config_dir_async, is_valid_clash_verge_config_dir,
};
pub use node_health_policy::{
    classify_drop_health, classify_drop_health_with_healing, compute_recent_drop_stats,
    compute_recent_drop_stats_timed, count_24h_landing_drifts, evaluate_strict_node_grade,
    evaluate_strict_node_grade_v2, is_within_time_window, DropHealthTier, NodeGradeBreakdown,
    NodeGradeInput, DRIFT_WINDOW_SECS,
};
pub use endpoint_probe::EndpointDiscoveryResult;
pub use log_throttle::{discover_endpoint, discover_endpoint_detailed, mihomo_request};
#[cfg(all(windows, test))]
pub use pipe_client::named_pipe_pool_stats;
#[cfg(windows)]
use pipe_client::http_over_named_pipe_async;
pub use pipe_client::{format_dns_ipv6_audit_label, format_find_process_mode_audit_label};
use pipe_client::{parse_configs_body_cached, parse_proxies_raw_cached, parse_proxy_group_now_cached};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// 节点双平台无状态探测结果缓存项（5 分钟 TTL，避免高频外网探测）
#[derive(Debug, Clone)]
pub struct DualAiProbeResult {
    pub claude_status: String, // "ok" | "cf_challenge" | "cf_403" | "blocked" | "offline" | "unknown"
    pub claude_label: String,
    /// 具体探测诊断说明（例如失败原因：超时/TLS重置/HTTP状态码），供悬浮窗展示与日志排查
    pub claude_probe_detail: String,
    pub gemini_status: String, // "ok" | "restricted" | "cn_redirect" | "unknown"
    pub gemini_label: String,
    pub agy_country_code: String,
    pub gpt_status: String, // "ok" | "restricted" | "blocked" | "cf_challenge" | "unknown"
    pub gpt_label: String,
    pub gpt_probe_detail: String,
    pub cf_blocked: bool,
    pub web_cf_challenge: bool,
    pub claude_delay_ms: Option<u32>,
    pub verified_at_unix: i64,
    pub probed_at_ms: i64,
    pub probed_at: Instant,
}

/// 真实出口 GeoIP / ASN / 代理滥用实测缓存（由 preflight node_geo / 深度核验回填）
#[derive(Debug, Clone)]
pub struct VerifiedNodeGeo {
    pub country_code: String,
    pub masked_ip: String,
    pub asn_purity: String,
    /// "isp" | "hosting" | "proxy" | "abuser" | "unknown"
    pub risk_level: String,
    /// 紧凑风险说明（如 "无代理标记" | "0 滥用记录" | "公共 VPN / 代理段" | "命中滥用黑名单"）
    pub risk_detail: String,
    pub blocked_country: bool,
    pub verified_at_unix: i64,
    pub updated_at: Instant,
}

/// 节点持久化深度核验记录（每测完 1 个立即落盘至 ~/.fd-claude-guard/node-verified-cache.json，24h 有效，发生 IP 漂移自动失效重测）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedNodeRecord {
    pub country_code: String,
    pub masked_ip: String,
    pub asn_org: String,
    pub asn_purity: String,
    pub risk_level: String,
    pub risk_detail: String,
    pub blocked_country: bool,
    pub claude_status: String,
    pub claude_label: String,
    /// 具体探测诊断说明（如超时/连接重置原因），供隔离区与可用区悬浮提示展示
    #[serde(default)]
    pub claude_probe_detail: String,
    pub gemini_status: String,
    pub gemini_label: String,
    #[serde(default)]
    pub agy_country_code: String,
    #[serde(default)]
    pub gpt_status: String,
    #[serde(default)]
    pub gpt_label: String,
    #[serde(default)]
    pub gpt_probe_detail: String,
    pub cf_blocked: bool,
    pub web_cf_challenge: bool,
    pub claude_delay_ms: Option<u32>,
    /// ND-06：3 次独立采样是否发现多 IP 动态轮询池（>=2 个不同出口 IP）
    #[serde(default)]
    pub multi_ip_pool: bool,
    /// ND-06：3 次采样发现的独立出口 IP 数
    #[serde(default)]
    pub multi_ip_sample_count: u8,
    /// P1-1：实际成功的 `claude.ai/cdn-cgi/trace` 采样轮数（0..=3）
    #[serde(default)]
    pub exit_trace_success_count: u8,
    /// ND-06：远程节点是否自带 IPv6 出口且落入禁区或与 IPv4 跨国
    #[serde(default)]
    pub ipv6_leak_risk: bool,
    /// ND-06：远程 IPv6 逃逸说明（无风险时为空）
    #[serde(default)]
    pub ipv6_leak_detail: String,
    pub verified_at_unix: i64,
    /// B4：最近一次 AI（Claude / AGY / GPT）复测时间戳（与深测 `verified_at_unix` 分离，AI 复测不得续期 72h 深测记录；旧缓存缺失时默认 0 回退 `verified_at_unix`）
    #[serde(default)]
    pub ai_probed_at_unix: i64,
    /// 缓存探针算法版本（v3 强制全量深度核验执行 3 次独立连接单 IP 稳定性 + 双栈 IPv6/分流一致性检测，淘汰旧版未跑轻验伤的假阴性缓存）
    #[serde(default)]
    pub probe_schema_version: u8,
    /// 连续深度探测 `offline` 轮次（向下兼容旧 JSON，默认 0）
    #[serde(default)]
    pub consecutive_offline_rounds: u8,
}

impl VerifiedNodeRecord {
    /// 获取有效 AI 探测时间戳（优先独立 `ai_probed_at_unix`，兼容旧缓存缺失时回退深测 `verified_at_unix`）
    pub fn effective_ai_probed_at_unix(&self) -> i64 {
        if self.ai_probed_at_unix > 0 {
            self.ai_probed_at_unix
        } else {
            self.verified_at_unix
        }
    }
}

const CURRENT_PROBE_SCHEMA_VERSION: u8 = 3;

/// `claude.ai/cdn-cgi/trace` 多样本一致性快照（供控制台预检并发快检与深度核验共用）
#[derive(Debug, Clone, Default)]
pub struct ClaudeTraceDualSampleResult {
    pub trace_loc: String,
    pub trace_masked_ip: String,
    pub is_ipv6_exit: bool,
    pub blocked_country: bool,
    pub multi_ip_pool: bool,
    pub sample_count: u8,
    pub success_rounds: u8,
    pub split_risk: bool,
    pub split_detail: String,
}

#[derive(Debug, Clone, Default)]
struct RuntimeIntegrityObs {
    multi_ip_pool: bool,
    multi_ip_sample_count: u8,
    exit_trace_success_count: u8,
    ipv6_leak_risk: bool,
    ipv6_leak_detail: String,
    verified_at_unix: i64,
}

fn runtime_integrity_cache() -> &'static RwLock<HashMap<String, RuntimeIntegrityObs>> {
    static CACHE: OnceLock<RwLock<HashMap<String, RuntimeIntegrityObs>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// 后台逐个节点深度核验实时进度（前端节点流量页与控制台启动门禁共享）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepAuditProgress {
    pub running: bool,
    /// "idle" | "running" | "done" | "cancelled" | "blocked"
    pub phase: String,
    pub current_index: usize,
    pub total: usize,
    pub current_node: String,
    pub original_node: String,
    pub current_node_verified: bool,
    pub message: String,
}

impl Default for DeepAuditProgress {
    fn default() -> Self {
        Self {
            running: false,
            phase: "idle".into(),
            current_index: 0,
            total: 0,
            current_node: String::new(),
            original_node: String::new(),
            current_node_verified: false,
            message: String::new(),
        }
    }
}

/// 单个节点的本地持久化稳定性与 24h 落地漂移记录（保存在 ~/.fd-claude-guard/node-stability-v2.json）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NodeStabilityRecord {
    #[serde(default)]
    pub(crate) rtt_samples: Vec<u32>,
    #[serde(default)]
    pub(crate) probe_total: u32,
    #[serde(default)]
    pub(crate) probe_failures: u32,
    /// 最近 12 次探测成败滑动窗口（true=成功, false=失败），防止单次瞬时抖动长期拉黑健康节点
    #[serde(default)]
    pub(crate) recent_outcomes: Vec<bool>,
    /// 最近 12 次带时间戳的探测成败滑动窗口 `(unix_secs, ok)`，用于 24h 时间衰减与连续成功自愈
    #[serde(default)]
    pub(crate) recent_timed_outcomes: Vec<(i64, bool)>,
    /// 连续深度探测 `offline` 轮次（向下兼容旧 JSON）
    #[serde(default)]
    pub(crate) consecutive_offline_rounds: u8,
    /// 最近一次记录 `offline` 轮次的 Unix 秒时间戳（超过 30 分钟视为过期）
    #[serde(default)]
    pub(crate) last_offline_round_unix: i64,
    /// (unix_secs, "CC:masked_ip")
    #[serde(default)]
    pub(crate) landing_history: Vec<(i64, String)>,
    /// B4：最近一次独立 Claude 探针时间戳（与深测 `verified_at_unix` 分离，防只测 Claude 续期整条 72h 缓存）
    #[serde(default)]
    pub(crate) claude_verified_at_unix: i64,
    /// B6：是否已完成旧版跨国毛刺一次性清洗（true 后重启绝不误删已确认的真实跨国漂移）
    #[serde(default)]
    pub(crate) legacy_glitch_sanitized: bool,
    /// B8：最近实测完整出口 IP 的 SHA-256 哈希键（`sha256:<32hex>`；不落明文，但可被穷举，不作为匿名化手段）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) last_exit_ip_hash: String,
}

/// 连续离线轮次计数过期窗口（30 分钟），防止跨天偶发超时误累加
const OFFLINE_ROUND_EXPIRE_SECS: i64 = 1800;

const DUAL_AI_CACHE_TTL_SECS: u64 = 300;
/// 健康节点 ISP / 归属 / 平台可达性缓存有效期（72 小时 / 3 天），降低重复探测频率避免节点被频繁标记
const VERIFIED_GEO_CACHE_TTL_SECS: u64 = 72 * 3600;
const VERIFIED_DISK_TTL_SECS: i64 = 72 * 3600;
/// 瞬时超时（offline）短缓存周期（5 分钟），避免一次网络抖动将健康节点误锁死 72 小时
const OFFLINE_DISK_TTL_SECS: i64 = 5 * 60;

fn dual_ai_cache() -> &'static RwLock<HashMap<String, DualAiProbeResult>> {
    static CACHE: OnceLock<RwLock<HashMap<String, DualAiProbeResult>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn verified_geo_cache() -> &'static RwLock<HashMap<String, VerifiedNodeGeo>> {
    static CACHE: OnceLock<RwLock<HashMap<String, VerifiedNodeGeo>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn verified_disk_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("node-verified-cache.json"))
}

fn verified_disk_cache() -> &'static RwLock<HashMap<String, VerifiedNodeRecord>> {
    static CACHE: OnceLock<RwLock<HashMap<String, VerifiedNodeRecord>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut loaded = verified_disk_store_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| {
                serde_json::from_str::<HashMap<String, VerifiedNodeRecord>>(
                    raw.trim_start_matches('\u{feff}'),
                )
                .inspect_err(|e| log_throttle::swallow("verified_cache_parse_failed", "parse_error", e))
                .ok()
            })
            .unwrap_or_default();
        // 自动清洗旧版在脱组/GLOBAL=DIRECT 时被误染的矛盾记录：
        // 1) 节点真实国家非禁区却被写成「落地禁区」拉黑；
        // 2) 节点名明确指向海外合规国家（如 AU/US/JP/SG/GB/DE/KR/TW）但缓存被直连串线误写为 CN
        let before = loaded.len();
        loaded.retain(|node_name, rec| {
            let contradiction = !rec.blocked_country
                && !is_blocked_country(&rec.country_code)
                && (rec.claude_status == "blocked" || rec.claude_label.contains("禁区"));
            let expected_cc = extract_region_code(node_name);
            let direct_cn_bleed = expected_cc != "GL"
                && !is_blocked_country(&expected_cc)
                && rec.country_code.eq_ignore_ascii_case("CN");
            !contradiction && !direct_cn_bleed
        });
        if loaded.len() != before {
            persist_verified_disk_map(&loaded);
        }
        RwLock::new(loaded)
    })
}

/// 复用全仓统一安全原子替换工具（Windows 原生 MoveFileExW + 唯一临时文件，防止崩盘/断电截断破坏 72h 节点缓存）
fn atomic_write_json(path: &Path, json: &str) {
    let _ = crate::config::atomic_write_text_safe(path, json, "保存节点缓存失败")
        .inspect_err(|e| log_throttle::swallow("verified_cache_persist_failed", "io_error", e));
}

fn persist_verified_disk_map(map: &HashMap<String, VerifiedNodeRecord>) {
    if let Some(path) = verified_disk_store_path() {
        if let Ok(json) = serde_json::to_string_pretty(map) {
            atomic_write_json(&path, &json);
        }
    }
}

fn deep_audit_state() -> &'static RwLock<DeepAuditProgress> {
    static STATE: OnceLock<RwLock<DeepAuditProgress>> = OnceLock::new();
    STATE.get_or_init(|| RwLock::new(DeepAuditProgress::default()))
}

fn deep_audit_cancel_flag() -> &'static AtomicBool {
    static CANCEL: OnceLock<AtomicBool> = OnceLock::new();
    CANCEL.get_or_init(|| AtomicBool::new(false))
}

const PROBE_LOCK_IDLE: u8 = 0;
const PROBE_LOCK_DEEP_AUDIT: u8 = 1;
const PROBE_LOCK_IN_PLACE: u8 = 2;
const PROBE_LOCK_AGY_AUTH: u8 = 3;

fn deep_audit_running_lock() -> &'static AtomicU8 {
    static RUNNING: OnceLock<AtomicU8> = OnceLock::new();
    RUNNING.get_or_init(|| AtomicU8::new(PROBE_LOCK_IDLE))
}

/// 原子抢占深度节点核验单飞锁（与原地单测互斥，杜绝并发双跑互抢 Claude-Fixed 节点与污染 72h 缓存）
pub fn try_acquire_deep_audit_lock() -> bool {
    deep_audit_running_lock()
        .compare_exchange(
            PROBE_LOCK_IDLE,
            PROBE_LOCK_DEEP_AUDIT,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .is_ok()
}

pub fn release_deep_audit_lock() {
    let _ = deep_audit_running_lock().compare_exchange(
        PROBE_LOCK_DEEP_AUDIT,
        PROBE_LOCK_IDLE,
        Ordering::SeqCst,
        Ordering::SeqCst,
    ); // swallow-ok: 仅在自身持有批量核验锁时归零，避免误释放原地单测锁
}

/// 原地单测 RAII 互斥守卫：与批量深度核验共享原子单飞状态，Drop 时保证归零
pub struct InPlaceProbeLockGuard;

impl Drop for InPlaceProbeLockGuard {
    fn drop(&mut self) {
        let _ = deep_audit_running_lock().compare_exchange(
            PROBE_LOCK_IN_PLACE,
            PROBE_LOCK_IDLE,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ); // swallow-ok: RAII 释放自身持有的原地单测锁
    }
}

/// 原子抢占「当前锁定节点原地单测」锁（与批量切点核验强互斥，且不把 is_deep_audit_running() 置 true）
pub fn try_acquire_in_place_probe_lock() -> Option<InPlaceProbeLockGuard> {
    deep_audit_running_lock()
        .compare_exchange(
            PROBE_LOCK_IDLE,
            PROBE_LOCK_IN_PLACE,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .ok()
        .map(|_| InPlaceProbeLockGuard)
}

pub fn is_in_place_probe_running() -> bool {
    deep_audit_running_lock().load(Ordering::SeqCst) == PROBE_LOCK_IN_PLACE
}

/// AGY 真实登录核验 RAII 互斥守卫：与批量深度核验、原地单测共享原子单飞状态，Drop 时保证归零
pub struct AgyAuthLockGuard;

impl Drop for AgyAuthLockGuard {
    fn drop(&mut self) {
        let _ = deep_audit_running_lock().compare_exchange(
            PROBE_LOCK_AGY_AUTH, PROBE_LOCK_IDLE, Ordering::SeqCst, Ordering::SeqCst,
        ); // swallow-ok: RAII 释放自身持有的 AGY 核验锁
    }
}

/// 原子抢占「AGY 真实登录核验」锁（与批量核验、原地单测三方强互斥）
pub fn try_acquire_agy_auth_lock() -> Option<AgyAuthLockGuard> {
    deep_audit_running_lock()
        .compare_exchange(PROBE_LOCK_IDLE, PROBE_LOCK_AGY_AUTH, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| AgyAuthLockGuard)
}

pub fn is_agy_auth_verify_running() -> bool {
    deep_audit_running_lock().load(Ordering::SeqCst) == PROBE_LOCK_AGY_AUTH
}

pub fn is_deep_audit_running() -> bool {
    deep_audit_running_lock().load(Ordering::SeqCst) == PROBE_LOCK_DEEP_AUDIT
        || deep_audit_state()
            .read()
            .map(|s| s.running)
            .unwrap_or(false)
}

pub fn get_deep_audit_progress() -> DeepAuditProgress {
    deep_audit_state()
        .read()
        .map(|s| s.clone())
        .unwrap_or_default()
}

pub fn set_deep_audit_progress(progress: DeepAuditProgress) {
    if let Ok(mut guard) = deep_audit_state().write() {
        *guard = progress;
    }
}

pub fn reset_deep_audit_cancel() {
    deep_audit_cancel_flag().store(false, Ordering::SeqCst);
}

pub fn request_cancel_deep_audit() {
    deep_audit_cancel_flag().store(true, Ordering::SeqCst);
}

pub fn is_deep_audit_cancelled() -> bool {
    deep_audit_cancel_flag().load(Ordering::SeqCst)
}

/// 读取节点在有效期内且符合最新探针版本的持久化深度核验记录（严格锁序：`verified_disk_cache` → `stability_cache`）
pub fn get_fresh_verified_record(node_name: &str) -> Option<VerifiedNodeRecord> {
    let now = chrono::Utc::now().timestamp();
    let disk_map = verified_disk_cache().read().ok()?; // swallow-ok: 锁中毒时按缓存未命中回退实时探测
    let rec = disk_map.get(node_name)?.clone();
    let latest_claude_ts = if rec.claude_status == "offline" {
        stability_cache().read().ok() // swallow-ok: 锁中毒时回退使用 rec.effective_ai_probed_at_unix()
            .and_then(|s| s.get(node_name).map(|e| e.claude_verified_at_unix))
            .filter(|&ts| ts > 0)
    } else { None };
    agy_infer_hash::is_verified_record_fresh(&rec, now, latest_claude_ts).then_some(rec)
}

fn is_dual_ai_definite(r: &DualAiProbeResult) -> bool {
    r.claude_status != "unknown" || r.gemini_status != "unknown" || r.gpt_status != "unknown"
}

fn has_definite_dual_ai_cache(node_name: &str) -> bool {
    match dual_ai_cache().read() {
        Ok(m) => m.get(node_name).is_some_and(is_dual_ai_definite),
        Err(e) => {
            crate::logger::log_swallow("mihomo", "dual_ai_cache_read_poisoned", &e);
            false
        }
    }
}

/// 单调写入 `dual_ai_cache`：按 `(verified_at_unix, probed_at_ms)` 单调递增，且同秒内拒绝用 `unknown` 覆写确定态
fn upsert_dual_ai_cache_monotonic(node_name: &str, incoming: DualAiProbeResult) {
    match dual_ai_cache().write() {
        Ok(mut ai_map) => {
            let allow = match ai_map.get(node_name) {
                None => true,
                Some(cur) if cur.verified_at_unix > incoming.verified_at_unix => false,
                Some(cur) if cur.verified_at_unix == incoming.verified_at_unix => {
                    let unknown_downgrade = (cur.claude_status != "unknown" && incoming.claude_status == "unknown")
                        || (is_dual_ai_definite(cur) && !is_dual_ai_definite(&incoming));
                    !unknown_downgrade && incoming.probed_at_ms >= cur.probed_at_ms
                }
                Some(_) => true,
            };
            if allow {
                ai_map.insert(node_name.to_string(), incoming);
            }
        }
        Err(e) => crate::logger::log_swallow("mihomo", "dual_ai_cache_write_poisoned", &e),
    }
}

/// 单调写入 `verified_geo_cache`：拒绝旧时间戳回写覆盖新实测地理信息
fn upsert_verified_geo_monotonic(node_name: &str, incoming: VerifiedNodeGeo) {
    match verified_geo_cache().write() {
        Ok(mut geo_map) => {
            if geo_map.get(node_name).map(|c| c.verified_at_unix <= incoming.verified_at_unix).unwrap_or(true) {
                geo_map.insert(node_name.to_string(), incoming);
            }
        }
        Err(e) => crate::logger::log_swallow("mihomo", "verified_geo_cache_write_poisoned", &e),
    }
}

/// 单调写入 `runtime_integrity_cache`：拒绝旧时间戳回写覆盖新运行期完整性观测
fn upsert_runtime_integrity_monotonic(node_name: &str, incoming: RuntimeIntegrityObs) {
    match runtime_integrity_cache().write() {
        Ok(mut rt) => {
            if rt.get(node_name).map(|c| c.verified_at_unix <= incoming.verified_at_unix).unwrap_or(true) {
                rt.insert(node_name.to_string(), incoming);
            }
        }
        Err(e) => crate::logger::log_swallow("mihomo", "runtime_integrity_cache_write_poisoned", &e),
    }
}

/// 将持久化深度核验记录同步刷新到 3 份内存缓存（地理情报、双平台可达性、运行期完整性）
fn sync_verified_memory_caches(node_name: &str, rec: &VerifiedNodeRecord) {
    upsert_verified_geo_monotonic(
        node_name,
        VerifiedNodeGeo {
            country_code: rec.country_code.clone(),
            masked_ip: rec.masked_ip.clone(),
            asn_purity: rec.asn_purity.clone(),
            risk_level: rec.risk_level.clone(),
            risk_detail: rec.risk_detail.clone(),
            blocked_country: rec.blocked_country,
            verified_at_unix: rec.verified_at_unix,
            updated_at: Instant::now(),
        },
    );
    upsert_dual_ai_cache_monotonic(node_name, gpt_probe::dual_ai_from_verified_record(rec));
    upsert_runtime_integrity_monotonic(
        node_name,
        RuntimeIntegrityObs {
            multi_ip_pool: rec.multi_ip_pool,
            multi_ip_sample_count: rec.multi_ip_sample_count,
            exit_trace_success_count: rec.exit_trace_success_count,
            ipv6_leak_risk: rec.ipv6_leak_risk,
            ipv6_leak_detail: rec.ipv6_leak_detail.clone(),
            verified_at_unix: rec.verified_at_unix,
        },
    );
}

/// 写入并落盘单节点深度核验记录，同步刷新内存缓存
pub fn save_verified_node_record(node_name: &str, rec: VerifiedNodeRecord) {
    if node_name.trim().is_empty() {
        return;
    }
    sync_verified_memory_caches(node_name, &rec);
    if let Ok(mut map) = verified_disk_cache().write() {
        map.insert(node_name.to_string(), rec);
        persist_verified_disk_map(&map);
    }
}

/// 运行期（控制台预检或 90s 漂移哨兵）捕获到节点的动态轮询池或双栈跨国分裂风险时，立即同步写入内存与持久化核验缓存
pub fn record_runtime_node_integrity_observation(
    node_name: &str,
    multi_ip_pool: bool,
    sample_count: u8,
    ipv6_leak_risk: bool,
    ipv6_leak_detail: &str,
) {
    if node_name.trim().is_empty() || (!multi_ip_pool && !ipv6_leak_risk) {
        return;
    }
    let now_secs = chrono::Utc::now().timestamp();
    if let Ok(mut rt) = runtime_integrity_cache().write() {
        let entry = rt.entry(node_name.to_string()).or_default();
        if entry.verified_at_unix <= now_secs {
            if multi_ip_pool {
                entry.multi_ip_pool = true;
                entry.multi_ip_sample_count = entry.multi_ip_sample_count.max(sample_count.max(2));
            }
            if ipv6_leak_risk {
                entry.ipv6_leak_risk = true;
                if !ipv6_leak_detail.trim().is_empty() {
                    entry.ipv6_leak_detail = ipv6_leak_detail.trim().to_string();
                }
            }
            entry.verified_at_unix = now_secs;
        }
    }
    if let Ok(mut map) = verified_disk_cache().write() {
        if let Some(rec) = map.get_mut(node_name) {
            let mut changed = false;
            if multi_ip_pool && (!rec.multi_ip_pool || sample_count > rec.multi_ip_sample_count) {
                rec.multi_ip_pool = true;
                rec.multi_ip_sample_count = rec.multi_ip_sample_count.max(sample_count.max(2));
                changed = true;
            }
            if ipv6_leak_risk
                && (!rec.ipv6_leak_risk
                    || (!ipv6_leak_detail.trim().is_empty()
                        && rec.ipv6_leak_detail != ipv6_leak_detail.trim()))
            {
                rec.ipv6_leak_risk = true;
                if !ipv6_leak_detail.trim().is_empty() {
                    rec.ipv6_leak_detail = ipv6_leak_detail.trim().to_string();
                }
                changed = true;
            }
            if changed {
                persist_verified_disk_map(&map);
            }
        }
    }
}

/// 读取节点已知的动态轮询池 / 跨区分流观测（合并运行期内存观测与有效持久化核验缓存）
pub fn get_known_node_integrity_observation(node_name: &str) -> (bool, u8, bool, String) {
    let rt = runtime_integrity_cache()
        .read()
        .ok()
        .and_then(|m| m.get(node_name).cloned());
    let disk = get_fresh_verified_record(node_name);
    match (disk, rt) {
        (Some(r), Some(o)) => (
            r.multi_ip_pool || o.multi_ip_pool,
            r.multi_ip_sample_count.max(o.multi_ip_sample_count),
            r.ipv6_leak_risk || o.ipv6_leak_risk,
            if !o.ipv6_leak_detail.is_empty() {
                o.ipv6_leak_detail
            } else {
                r.ipv6_leak_detail
            },
        ),
        (Some(r), None) => (
            r.multi_ip_pool,
            r.multi_ip_sample_count,
            r.ipv6_leak_risk,
            r.ipv6_leak_detail,
        ),
        (None, Some(o)) => (
            o.multi_ip_pool,
            o.multi_ip_sample_count,
            o.ipv6_leak_risk,
            o.ipv6_leak_detail,
        ),
        (None, None) => (false, 0, false, String::new()),
    }
}

/// 主动失效某个节点的持久化核验缓存（例如检测到落地 IP 漂移或用户点击单行重测）
pub fn invalidate_verified_node_record(node_name: &str) {
    if let Ok(mut map) = verified_disk_cache().write() {
        if map.remove(node_name).is_some() {
            persist_verified_disk_map(&map);
        }
    }
    if let Ok(mut ai) = dual_ai_cache().write() {
        ai.remove(node_name);
    }
    if let Ok(mut rt) = runtime_integrity_cache().write() {
        rt.remove(node_name);
    }
}

/// 读取某节点最近实测完整出口 IP 的哈希键（B8：不落明文，但可被穷举，不作为匿名化手段）
pub(crate) fn get_verified_exit_ip_hash_for_node(node_name: &str) -> Option<String> {
    let key = node_name.trim();
    if key.is_empty() {
        return None;
    }
    match stability_cache().read() {
        Ok(map) => map
            .get(key)
            .map(|r| r.last_exit_ip_hash.trim().to_string())
            .filter(|h| agy_infer_hash::is_exit_ip_hash_key(h)),
        Err(e) => {
            crate::logger::log_swallow("mihomo", "stability_cache_read_poisoned", &e);
            None
        }
    }
}

/// 纯函数核心（B4 & B9）：向磁盘与稳定性映射合并独立 Claude 探针结果——仅更新独立 `ai_probed_at_unix`，绝不篡改深测 `verified_at_unix`；`unknown` 不推离线轮次且不洗白 `blocked`/`cf_403`
pub(crate) fn merge_claude_probe_into_maps(
    disk_map: &mut HashMap<String, VerifiedNodeRecord>,
    stab_map: Option<&mut HashMap<String, NodeStabilityRecord>>,
    inp: &ClaudeProbeMergeInput<'_>,
) -> (bool, bool, Option<VerifiedNodeRecord>) {
    let latest_offline_rounds = stab_map
        .as_deref()
        .and_then(|m| m.get(inp.node_name))
        .map(|r| effective_offline_rounds(r, inp.now_secs));
    let latest_claude_ts = stab_map
        .as_deref()
        .and_then(|m| m.get(inp.node_name))
        .map(|r| r.claude_verified_at_unix)
        .filter(|&ts| ts > 0);
    if !node_health_policy::should_accept_dual_ai_disk_merge_with_claude_ts(
        disk_map.get(inp.node_name),
        inp.probe_ts,
        inp.claude_status,
        latest_offline_rounds,
        latest_claude_ts,
    ) {
        return (false, false, None);
    }
    if inp.claude_status == "unknown" {
        if let Some(existing) = disk_map.get(inp.node_name) {
            if existing.blocked_country || matches!(existing.claude_status.as_str(), "blocked" | "cf_403") {
                return (false, false, Some(existing.clone()));
            }
        }
    }
    let mut stab_dirty = false;
    let mut final_offline_rounds = latest_offline_rounds;
    if let Some(smap) = stab_map {
        let entry = smap.entry(inp.node_name.to_string()).or_default();
        if inp.probe_ts > entry.claude_verified_at_unix {
            entry.claude_verified_at_unix = inp.probe_ts;
            stab_dirty = true;
        }
        if matches!(inp.claude_status, "ok" | "cf_challenge" | "offline")
            && !(entry.last_offline_round_unix > inp.probe_ts
                && entry.last_offline_round_unix <= inp.now_secs.max(inp.probe_ts))
        {
            final_offline_rounds = Some(apply_offline_round_to_record(
                entry,
                inp.claude_status == "offline",
                inp.probe_ts,
            ));
            stab_dirty = true;
        }
    }
    let snap = if let Some(rec) = disk_map.get_mut(inp.node_name) {
        rec.claude_status = inp.claude_status.to_string();
        rec.claude_label = inp.claude_label.to_string();
        rec.cf_blocked = inp.cf_blocked || inp.blocked_country;
        rec.web_cf_challenge = inp.web_cf_challenge;
        rec.claude_delay_ms = inp.delay_ms.or(rec.claude_delay_ms);
        rec.ai_probed_at_unix = inp.probe_ts;
        if let Some(rounds) = final_offline_rounds {
            rec.consecutive_offline_rounds = rounds;
        }
        Some(rec.clone())
    } else {
        None
    };
    (true, stab_dirty, snap)
}

/// 由控制台实时探针同步更新当前锁定节点的 Claude API + claude.ai CF 盾实测结果（携带 `anthropic_label` 精准区分 451 与未归类 403）
pub fn record_verified_node_claude_probe_with_label(
    node_name: &str,
    anthropic_ok: bool,
    cf_blocked: bool,
    web_cf_challenge: bool,
    blocked_country: bool,
    anthropic_label: &str,
    delay_ms: Option<u32>,
) {
    if node_name.trim().is_empty() {
        return;
    }
    let probe_ts = chrono::Utc::now().timestamp();
    let (claude_status, claude_label, effective_cf_or_blocked) =
        classify_preflight_claude_probe_status(
            anthropic_ok,
            cf_blocked,
            web_cf_challenge,
            blocked_country,
            anthropic_label,
        );
    let now_secs = chrono::Utc::now().timestamp();
    let merge_inp = ClaudeProbeMergeInput {
        node_name,
        probe_ts,
        now_secs,
        claude_status,
        claude_label,
        cf_blocked: effective_cf_or_blocked,
        web_cf_challenge,
        blocked_country,
        delay_ms,
    };
    let (accepted, snapshotted_rec) = match verified_disk_cache().write() {
        Ok(mut disk_map) => {
            let mut stab_guard = match stability_cache().write() {
                Ok(g) => Some(g),
                Err(e) => {
                    crate::logger::log_swallow("mihomo", "stability_cache_write_poisoned", &e);
                    None
                }
            };
            let (accepted, stab_dirty, snap) =
                merge_claude_probe_into_maps(&mut disk_map, stab_guard.as_deref_mut(), &merge_inp);
            if stab_dirty {
                if let Some(smap) = stab_guard.as_deref() {
                    persist_stability_map(smap);
                }
            }
            if accepted && snap.is_some() {
                persist_verified_disk_map(&disk_map);
            }
            (accepted, snap)
        }
        Err(e) => {
            crate::logger::log_swallow("mihomo", "verified_disk_cache_write_poisoned", &e);
            (false, None)
        }
    };
    if !accepted {
        return;
    }

    let incoming = if let Some(ref rec) = snapshotted_rec {
        let mut d = gpt_probe::dual_ai_from_verified_record(rec);
        d.verified_at_unix = probe_ts;
        d.probed_at_ms = chrono::Utc::now().timestamp_millis();
        d
    } else {
        let mem = match dual_ai_cache().read() {
            Ok(m) => m.get(node_name).cloned(),
            Err(e) => { crate::logger::log_swallow("mihomo", "dual_ai_cache_read_poisoned", &e); None }
        };
        let other = gpt_probe::existing_non_claude_ai_fields(None, mem);
        DualAiProbeResult {
            claude_status: claude_status.to_string(),
            claude_label: claude_label.to_string(),
            claude_probe_detail: String::new(),
            gemini_status: other.0,
            gemini_label: other.1,
            agy_country_code: other.5,
            gpt_status: other.2,
            gpt_label: other.3,
            gpt_probe_detail: other.4,
            cf_blocked: effective_cf_or_blocked,
            web_cf_challenge,
            claude_delay_ms: delay_ms,
            verified_at_unix: probe_ts,
            probed_at_ms: chrono::Utc::now().timestamp_millis(),
            probed_at: Instant::now(),
        }
    };
    upsert_dual_ai_cache_monotonic(node_name, incoming);
}

/// 兼容 6 参数旧签名
pub fn record_verified_node_claude_probe(
    node_name: &str,
    anthropic_ok: bool,
    cf_blocked: bool,
    web_cf_challenge: bool,
    blocked_country: bool,
    delay_ms: Option<u32>,
) {
    record_verified_node_claude_probe_with_label(
        node_name,
        anthropic_ok,
        cf_blocked,
        web_cf_challenge,
        blocked_country,
        "",
        delay_ms,
    );
}

fn stability_store_path() -> Option<PathBuf> {
    // v2 独立纯净稳定性文件（彻底隔离旧版出口域名未入 Claude-Fixed 规则时产生的跨节点误漂移与冷建连抖动历史）
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("node-stability-v2.json"))
}

/// 主动重置单个节点的 24h 落地 IP 漂移基线（用户确认漂移后的合规新 IP 已稳定时使用）
pub fn reset_node_drift_history(node_name: &str) {
    if node_name.trim().is_empty() {
        return;
    }
    if let Ok(mut map) = stability_cache().write() {
        if let Some(entry) = map.get_mut(node_name) {
            if let Some(last) = entry.landing_history.last().cloned() {
                entry.landing_history = vec![last];
            } else {
                entry.landing_history.clear();
            }
            persist_stability_map(&map);
        }
    }
}

/// 判断单次出口探测是否属于跨节点/切节点瞬时错国毛刺（例如「🇦🇺澳大利亚|原生」在脱组或刚切完瞬间测出 KR / SG）
/// DRIFT-01a 安全红线：若本次实测落入禁区国家（如 HK / CN / MO / RU），绝不可当作毛刺忽略，必须立即返回 false 作废缓存并报警！
pub fn is_cross_country_glitch(
    node_name: &str,
    measured_cc: &str,
    history: &[(i64, String)],
) -> bool {
    let expected = extract_region_code(node_name);
    let measured = measured_cc.to_uppercase();
    if expected == "GL" || measured.is_empty() || expected == measured {
        return false;
    }
    if is_blocked_country(&measured) {
        return false;
    }
    // 若节点名明确指向某国家/地区（如 AU / GB / JP / US），而本次读到另一个合法国家，
    // 仅当历史中已验证过该节点确实落在本国时，才允许进入单次瞬时毛刺候选（连续 2 次异国将在上层升级为真实跨国漂移）
    let prefix = format!("{expected}:");
    history.iter().any(|(_, sig)| sig.starts_with(&prefix))
}

/// 一次性迁移清洗历史记录中因旧版脱组/切节点串线混入的孤立错国毛刺条目（B6）：
/// - 已完成迁移（`legacy_glitch_sanitized == true`）的记录重启后跳过，完整保留运行期已确认的真实跨国漂移；
/// - 首次迁移时仅剔除孤立单次交替的非禁区异国毛刺，保留禁区国条目与连续 ≥ 2 次同异国的真实跨国漂移。
fn sanitize_stability_map(map: &mut HashMap<String, NodeStabilityRecord>) -> bool {
    let mut cleaned_any = false;
    for (node_name, rec) in map.iter_mut() {
        if rec.legacy_glitch_sanitized {
            continue;
        }
        let expected = extract_region_code(node_name);
        if expected == "GL" || rec.landing_history.len() <= 1 {
            rec.legacy_glitch_sanitized = true;
            continue;
        }
        let prefix = format!("{expected}:");
        let has_expected = rec.landing_history.iter().any(|(_, s)| s.starts_with(&prefix));
        if has_expected {
            let len = rec.landing_history.len();
            let ccs: Vec<String> = rec
                .landing_history
                .iter()
                .map(|(_, s)| s.split(':').next().unwrap_or("").to_ascii_uppercase())
                .collect();
            let mut keep = vec![true; len];
            for i in 0..len {
                let cc = &ccs[i];
                if cc == &expected || cc.is_empty() || is_blocked_country(cc) {
                    continue;
                }
                let prev_same = i > 0 && ccs[i - 1] == *cc;
                let next_same = i + 1 < len && ccs[i + 1] == *cc;
                if !prev_same && !next_same {
                    keep[i] = false;
                }
            }
            let before = rec.landing_history.len();
            let mut idx = 0usize;
            rec.landing_history.retain(|_| {
                let k = keep[idx];
                idx += 1;
                k
            });
            if rec.landing_history.len() != before {
                cleaned_any = true;
            }
        }
        rec.legacy_glitch_sanitized = true;
    }
    cleaned_any
}

/// 判断节点名是否带有明显的流媒体动态解锁池 / 负载均衡特征词
pub fn has_streaming_pool_name_hint(node_name: &str) -> bool {
    let lower = node_name.to_lowercase();
    lower.contains("流媒体")
        || lower.contains("解锁")
        || lower.contains("负载均衡")
        || lower.contains("轮询")
        || lower.contains("动态池")
}

/// 纯函数：从快照中筛选最优合规已核验节点（跳过 `SevereIsolate`，降权 `FlakyWarn`）
fn pick_best_verified_node_from_snapshots<FVerified, FAgyAuth, FInfer>(
    candidates: &[String],
    stab_snapshot: Option<&HashMap<String, NodeStabilityRecord>>,
    rt_snapshot: Option<&HashMap<String, RuntimeIntegrityObs>>,
    now_secs: i64,
    get_verified: FVerified,
    get_agy_auth: FAgyAuth,
    is_infer_restricted: FInfer,
) -> Option<String>
where
    FVerified: Fn(&str) -> Option<VerifiedNodeRecord>,
    FAgyAuth: Fn(&str) -> String,
    FInfer: Fn(&str, &str) -> bool,
{
    let mut best: Option<((u8, node_health_policy::BestNodeRankKey), String)> = None;
    for name in candidates {
        if is_unsafe_mihomo_terminal_node(name) {
            continue;
        }
        let Some(rec) = get_verified(name) else { continue };
        let (rt_multi, rt_v6) = rt_snapshot.and_then(|m| m.get(name)).map(|r| (r.multi_ip_pool, r.ipv6_leak_risk)).unwrap_or((false, false));
        if rec.blocked_country || rec.cf_blocked || rec.claude_status != "ok" || rec.multi_ip_pool || rt_multi || rec.ipv6_leak_risk || rt_v6 || matches!(rec.risk_level.as_str(), "abuser" | "proxy" | "unknown" | "") {
            continue;
        }
        let stab_rec = stab_snapshot.and_then(|m| m.get(name));
        if node_health_policy::resolve_effective_offline_rounds(stab_rec, Some(&rec), now_secs, OFFLINE_ROUND_EXPIRE_SECS) >= 2 {
            continue;
        }
        let drop_stats = stab_rec
            .map(|r| compute_recent_drop_stats_timed(&r.recent_timed_outcomes, &r.recent_outcomes, r.probe_total, r.probe_failures, now_secs))
            .unwrap_or_default();
        let drop_tier = classify_drop_health_with_healing(drop_stats);
        if drop_tier == DropHealthTier::SevereIsolate {
            continue;
        }
        let jitter_ms = stab_rec.and_then(|r| compute_real_jitter_ms(&r.rtt_samples)).unwrap_or(0);
        let drift_cnt = stab_rec.map(|r| count_24h_landing_drifts(&r.landing_history, now_secs)).unwrap_or(0);
        let agy_auth_st = get_agy_auth(name);
        let integrity_tier: u8 = if rec.exit_trace_success_count >= 3 { 0 } else { 1 };
        let rank_key = (
            integrity_tier,
            node_health_policy::build_best_node_rank_key(&node_health_policy::BestNodeRankInput {
                drift_count_24h: drift_cnt,
                web_cf_challenge: rec.web_cf_challenge,
                drop_flaky_warn: drop_tier == DropHealthTier::FlakyWarn,
                drop_rate_pct: drop_stats.drop_rate_pct,
                jitter_ms,
                risk_level: &rec.risk_level,
                gemini_status: &rec.gemini_status,
                agy_auth_status: &agy_auth_st,
                agy_infer_restricted: is_infer_restricted(name, &rec.masked_ip),
                agy_split_cross_region: node_health_policy::is_agy_split_cross_region(&rec.country_code, &rec.agy_country_code),
                node_name: name,
                claude_delay_ms: rec.claude_delay_ms,
            }),
        );
        if best.as_ref().map(|b| rank_key < b.0).unwrap_or(true) {
            best = Some((rank_key, name.clone()));
        }
    }
    best.map(|b| b.1)
}

/// 从候选合规节点中优先挑出已深度核验且真正纯净固定的节点（排除 `SevereIsolate`，降权 `FlakyWarn`）
pub fn pick_best_verified_node(candidates: &[String]) -> Option<String> {
    let now_secs = chrono::Utc::now().timestamp();
    let stab_snapshot = if let Ok(m) = stability_cache().read() { Some(m.clone()) } else { None };
    let rt_snapshot = if let Ok(m) = runtime_integrity_cache().read() { Some(m.clone()) } else { None };
    pick_best_verified_node_from_snapshots(
        candidates, stab_snapshot.as_ref(), rt_snapshot.as_ref(), now_secs,
        get_fresh_verified_record,
        |name| agy_auth_verify::get_agy_auth_record(name).map(|r| r.status).unwrap_or_default(),
        |name, ip| agy_infer_guard::get_active_infer_restriction(name, ip).is_some(),
    )
}

/// 升级迁移：裁剪超长 `recent_outcomes` 至末尾 12 条；若仅有旧版无时间戳样本，按原序回填递进近似时间戳，
/// 并支持以文件 `mtime_secs` 封顶基准时间，避免数天前的陈旧失败被续命 24h。
pub(crate) fn migrate_legacy_outcomes_if_needed(
    entry: &mut NodeStabilityRecord,
    now_secs: i64,
    mtime_secs: Option<i64>,
) -> bool {
    let mut changed = false;
    if entry.recent_outcomes.len() > 12 {
        let excess = entry.recent_outcomes.len() - 12;
        entry.recent_outcomes.drain(0..excess);
        changed = true;
    }
    if !entry.recent_timed_outcomes.is_empty() || entry.recent_outcomes.is_empty() {
        return changed;
    }
    let base_ts = match mtime_secs {
        Some(mt) if mt > 0 && mt < now_secs => mt,
        _ => now_secs,
    };
    let len = entry.recent_outcomes.len();
    entry.recent_timed_outcomes = entry
        .recent_outcomes
        .iter()
        .enumerate()
        .map(|(idx, &ok)| (base_ts.saturating_sub(((len - idx) as i64) * 60), ok))
        .collect();
    true
}

/// 纯函数：向稳定性记录写入单次探测样本（含旧窗口无缝回填与最近 12 条截断）
pub(crate) fn push_node_probe_sample_to_record(
    entry: &mut NodeStabilityRecord,
    delay_ms: Option<u32>,
    now_secs: i64,
) {
    migrate_legacy_outcomes_if_needed(entry, now_secs, None);
    entry.probe_total = entry.probe_total.saturating_add(1);
    let ok = delay_ms.is_some();
    entry.recent_outcomes.push(ok);
    if entry.recent_outcomes.len() > 12 {
        let excess = entry.recent_outcomes.len() - 12;
        entry.recent_outcomes.drain(0..excess);
    }
    entry.recent_timed_outcomes.push((now_secs, ok));
    if entry.recent_timed_outcomes.len() > 12 {
        let excess = entry.recent_timed_outcomes.len() - 12;
        entry.recent_timed_outcomes.drain(0..excess);
    }
    if let Some(ms) = delay_ms {
        entry.rtt_samples.push(ms);
        if entry.rtt_samples.len() > 12 {
            let excess = entry.rtt_samples.len() - 12;
            entry.rtt_samples.drain(0..excess);
        }
    } else {
        entry.probe_failures = entry.probe_failures.saturating_add(1);
    }
    if entry.probe_total > 40 {
        entry.probe_total /= 2;
        entry.probe_failures /= 2;
    }
}

/// 纯函数：按 30 分钟过期窗口更新连续离线轮次（近期更早乱序 probe_ts 跳过防误重置，超 30 分钟或遥远未来时钟回拨重置为 1，恢复畅通双双归零）
pub(crate) fn apply_offline_round_to_record(
    entry: &mut NodeStabilityRecord,
    is_offline: bool,
    now_secs: i64,
) -> u8 {
    if entry.last_offline_round_unix > now_secs
        && entry.last_offline_round_unix - now_secs <= OFFLINE_ROUND_EXPIRE_SECS
    {
        return entry.consecutive_offline_rounds;
    }
    if is_offline {
        if !is_within_time_window(entry.last_offline_round_unix, now_secs, OFFLINE_ROUND_EXPIRE_SECS) {
            entry.consecutive_offline_rounds = 1;
        } else {
            entry.consecutive_offline_rounds = entry.consecutive_offline_rounds.saturating_add(1);
        }
        entry.last_offline_round_unix = now_secs;
    } else {
        entry.consecutive_offline_rounds = 0;
        entry.last_offline_round_unix = 0;
    }
    entry.consecutive_offline_rounds
}

/// 纯函数：读取有效连续离线轮次（超 30 分钟、零时间戳或异常未来时间戳均视为过期归 0）
pub(crate) fn effective_offline_rounds(entry: &NodeStabilityRecord, now_secs: i64) -> u8 {
    if entry.consecutive_offline_rounds == 0 {
        return 0;
    }
    if !is_within_time_window(entry.last_offline_round_unix, now_secs, OFFLINE_ROUND_EXPIRE_SECS) {
        return 0;
    }
    entry.consecutive_offline_rounds
}

fn stability_cache() -> &'static RwLock<HashMap<String, NodeStabilityRecord>> {
    static CACHE: OnceLock<RwLock<HashMap<String, NodeStabilityRecord>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let store_path = stability_store_path();
        let file_mtime_secs = store_path.as_ref().and_then(|p| {
            if let Ok(meta) = std::fs::metadata(p) {
                if let Ok(modified) = meta.modified() {
                    if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                        return Some(dur.as_secs() as i64);
                    }
                }
            }
            None
        });
        let mut loaded = store_path
            .and_then(|p| std::fs::read_to_string(p).ok()) // swallow-ok: 首次启动或文件不存在时按空表初始化
            .and_then(|raw| serde_json::from_str::<HashMap<String, NodeStabilityRecord>>(raw.trim_start_matches('\u{feff}')).inspect_err(|e| log_throttle::swallow("stability_cache_parse_failed", "parse_error", e)).ok())
            .unwrap_or_default();
        let now_secs = chrono::Utc::now().timestamp();
        let mut migrated = false;
        for rec in loaded.values_mut() {
            if migrate_legacy_outcomes_if_needed(rec, now_secs, file_mtime_secs) {
                migrated = true;
            }
        }
        if sanitize_stability_map(&mut loaded) || migrated {
            persist_stability_map(&loaded);
        }
        RwLock::new(loaded)
    })
}

fn persist_stability_map(map: &HashMap<String, NodeStabilityRecord>) {
    if let Some(path) = stability_store_path() {
        if let Ok(json) = serde_json::to_string(map) {
            atomic_write_json(&path, &json);
        }
    }
}

/// 根据多轮 RTT 样本计算真实抗毛刺平均抖动（相邻样本差值均值；样本 ≥ 4 且单次尖峰满足 `max > 2 * median && max - median >= 150` 时剔除 1 个极端冷毛刺）
pub fn compute_real_jitter_ms(samples: &[u32]) -> Option<u32> {
    if samples.len() < 2 {
        return None;
    }
    let filtered: Vec<u32> = if samples.len() >= 4 {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let mid = sorted.len() / 2;
        let median = if sorted.len() % 2 == 1 {
            sorted[mid]
        } else {
            ((sorted[mid - 1] as u64 + sorted[mid] as u64) / 2) as u32
        };
        let max_val = sorted[sorted.len() - 1];
        if max_val > median.saturating_mul(2) && max_val.saturating_sub(median) >= 150 {
            let mut dropped = false;
            samples
                .iter()
                .copied()
                .filter(|&v| {
                    if !dropped && v == max_val {
                        dropped = true;
                        false
                    } else {
                        true
                    }
                })
                .collect()
        } else {
            samples.to_vec()
        }
    } else {
        samples.to_vec()
    };
    if filtered.len() < 2 {
        return None;
    }
    let diff_sum: u64 = filtered
        .windows(2)
        .map(|pair| pair[0].abs_diff(pair[1]) as u64)
        .sum();
    Some((diff_sum / (filtered.len() as u64 - 1)) as u32)
}

fn record_node_probe_sample(node_name: &str, delay_ms: Option<u32>) {
    if node_name.trim().is_empty() {
        return;
    }
    let now_secs = chrono::Utc::now().timestamp();
    if let Ok(mut map) = stability_cache().write() {
        let entry = map.entry(node_name.to_string()).or_default();
        push_node_probe_sample_to_record(entry, delay_ms, now_secs);
        persist_stability_map(&map);
    }
}

fn record_node_offline_round(node_name: &str, is_offline: bool) -> u8 {
    if node_name.trim().is_empty() {
        return if is_offline { 1 } else { 0 };
    }
    let now_secs = chrono::Utc::now().timestamp();
    if let Ok(mut map) = stability_cache().write() {
        let entry = map.entry(node_name.to_string()).or_default();
        let rounds = apply_offline_round_to_record(entry, is_offline, now_secs);
        persist_stability_map(&map);
        return rounds;
    }
    if is_offline { 1 } else { 0 }
}

/// 记录由 preflight / 深测经真实出口 IP 探测得到的权威国家码、脱敏 IP、同次观测的完整 IP 哈希与 24h 落地漂移历史
pub fn record_verified_node_geo_guarded_with_ip_hash(obs: &GeoProbeObservation<'_>) -> u32 {
    let GeoProbeObservation {
        node_name,
        country_code,
        masked_ip,
        full_ip_hash,
        asn_purity,
        risk_level,
        risk_detail,
        blocked_country,
        group_locked,
    } = *obs;
    if node_name.trim().is_empty() {
        return 0;
    }
    let cc = country_code.to_uppercase();
    let now_secs = chrono::Utc::now().timestamp();
    let sig = format!("{cc}:{masked_ip}");

    // 若当前策略组尚未锁死（如 GLOBAL 脱组到其他节点或 DIRECT 裸奔），绝不把别的节点出口记入本节点历史！
    if !group_locked {
        if let Ok(map) = stability_cache().read() {
            if let Some(entry) = map.get(node_name) {
                return count_24h_landing_drifts(&entry.landing_history, now_secs);
            }
        }
        return 0;
    }

    // DRIFT-01a：检查是否属于切节点过渡瞬间的单次跨国残留毛刺；
    // 若同一节点连续 >=2 次探测均落在异国（或单次落入禁区），说明机场已在服务端真实切换出口国家，必须立即判定为真实漂移并作废 72h 节点缓存！
    static CONSECUTIVE_FOREIGN_HITS: OnceLock<Mutex<HashMap<String, (String, u8)>>> =
        OnceLock::new();
    let expected_cc = extract_region_code(node_name);
    let raw_glitch_candidate = stability_cache()
        .read()
        .ok()
        .and_then(|m| {
            m.get(node_name)
                .map(|e| is_cross_country_glitch(node_name, &cc, &e.landing_history))
        })
        .unwrap_or(false);
    let is_glitch = if !raw_glitch_candidate {
        if expected_cc == "GL" || expected_cc == cc {
            if let Ok(mut fmap) = CONSECUTIVE_FOREIGN_HITS
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
            {
                fmap.remove(node_name);
            }
        }
        false
    } else {
        let hits = CONSECUTIVE_FOREIGN_HITS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .ok()
            .map(|mut fmap| {
                let entry = fmap
                    .entry(node_name.to_string())
                    .or_insert_with(|| (cc.clone(), 0));
                if entry.0 == cc {
                    entry.1 = entry.1.saturating_add(1);
                } else {
                    *entry = (cc.clone(), 1);
                }
                entry.1
            })
            .unwrap_or(2);
        if hits >= 2 {
            // 连续 2 次测出异国：确认为机场后台真实跨国切流，立即作废旧深度核验缓存！
            invalidate_verified_node_record(node_name);
            false
        } else {
            true
        }
    };
    if is_glitch {
        if let Ok(map) = stability_cache().read() {
            if let Some(entry) = map.get(node_name) {
                return count_24h_landing_drifts(&entry.landing_history, now_secs);
            }
        }
        return 0;
    }

    // 若同一节点本次实测出的脱敏 IP 与持久化深度核验记录不同（真实同国换 IP 漂移），作废旧深度缓存以触发重测；
    // 但若该节点已被实锤为多 IP 动态轮询池且未落禁区，保留运行期动态池观测，防止池内正常换 IP 抹空动态池标记导致误报意外漂移
    if !masked_ip.is_empty() {
        let (ip_changed_from_verified, known_pool_disk) = verified_disk_cache()
            .read()
            .ok()
            .and_then(|m| {
                m.get(node_name)
                    .map(|r| (!r.masked_ip.is_empty() && r.masked_ip != masked_ip, r.multi_ip_pool))
            })
            .unwrap_or((false, false));
        let prev_rt = runtime_integrity_cache()
            .read()
            .ok()
            .and_then(|m| m.get(node_name).cloned());
        let known_pool = known_pool_disk || prev_rt.as_ref().map(|o| o.multi_ip_pool).unwrap_or(false);
        if ip_changed_from_verified {
            invalidate_verified_node_record(node_name);
            if known_pool && !blocked_country {
                if let Some(obs) = prev_rt {
                    if let Ok(mut rt) = runtime_integrity_cache().write() {
                        rt.insert(node_name.to_string(), obs);
                    }
                } else {
                    record_runtime_node_integrity_observation(node_name, true, 2, false, "");
                }
            }
        }
    }
    upsert_verified_geo_monotonic(
        node_name,
        VerifiedNodeGeo {
            country_code: cc.clone(),
            masked_ip: masked_ip.to_string(),
            asn_purity: asn_purity.to_string(),
            risk_level: risk_level.to_string(),
            risk_detail: risk_detail.to_string(),
            blocked_country,
            verified_at_unix: now_secs,
            updated_at: Instant::now(),
        },
    );
    if let Ok(mut map) = stability_cache().write() {
        let (drifts, changed) = {
            let entry = map.entry(node_name.to_string()).or_default();
            agy_infer_hash::apply_geo_observation_to_stability_entry(entry, sig, masked_ip, full_ip_hash, now_secs)
        };
        if changed {
            persist_stability_map(&map);
        }
        return drifts;
    }
    0
}

/// 兼容旧签名（无完整 IP 哈希时若脱敏 IP 变化自动清空旧哈希，绝不沿用过时哈希）
#[allow(clippy::too_many_arguments)]
pub fn record_verified_node_geo_guarded(
    node_name: &str, country_code: &str, masked_ip: &str, asn_purity: &str, risk_level: &str, risk_detail: &str, blocked_country: bool, group_locked: bool,
) -> u32 {
    record_verified_node_geo_guarded_with_ip_hash(&GeoProbeObservation {
        node_name, country_code, masked_ip, full_ip_hash: None, asn_purity, risk_level, risk_detail, blocked_country, group_locked,
    })
}

/// 记录由 preflight 经真实出口 IP 探测得到的权威国家码、IP 纯净度/脏度与 24h 落地漂移历史
pub fn record_verified_node_geo_full(
    node_name: &str,
    country_code: &str,
    masked_ip: &str,
    asn_purity: &str,
    risk_level: &str,
    risk_detail: &str,
    blocked_country: bool,
) -> u32 {
    record_verified_node_geo_guarded(
        node_name,
        country_code,
        masked_ip,
        asn_purity,
        risk_level,
        risk_detail,
        blocked_country,
        true,
    )
}

pub fn clear_dual_ai_cache() {
    if let Ok(mut cache) = dual_ai_cache().write() {
        cache.clear();
    }
}

/// 根据 HTTP 状态码、最终 URL 与响应特征分类 Google Antigravity (AGY) 地区准入与风控状态（无状态只读，统一大白话）
pub fn classify_gemini_probe_response(
    status: u16,
    final_url: &str,
    body_snippet: &str,
) -> (&'static str, &'static str) {
    let url_lower = final_url.to_ascii_lowercase();
    let body_lower = body_snippet.to_ascii_lowercase();

    // Google AI / Antigravity 地区封锁的核心判据：
    // 1) 重定向到 google.com.hk / google.cn / unavailable
    // 2) generativelanguage API 返回 "user location is not supported" / "failed_precondition" / 403 / 451
    if url_lower.contains("google.com.hk")
        || url_lower.contains("google.cn")
        || url_lower.contains("/unavailable")
        || body_lower.contains("google.com.hk")
        || body_lower.contains("www.google.cn")
    {
        return ("cn_redirect", "AGY 限区");
    }

    if url_lower.contains("available_regions")
        || url_lower.contains("/unsupported")
        || url_lower.contains("unsupported_country")
        || url_lower.contains("unsupported_region")
        || url_lower.contains("location_unsupported")
        || body_lower.contains("user location is not supported")
        || body_lower.contains("failed_precondition")
        || body_lower.contains("not available in your country")
        || body_lower.contains("not available in your region")
        || body_lower.contains("gemini isn't currently supported")
        || body_lower.contains("regionnotsupported")
        || body_lower.contains("unsupported_country")
        || status == 403
        || status == 451
    {
        return ("restricted", "AGY 限区");
    }

    // generativelanguage 带占位 key 仅证明匿名接口可达，未验证推理地区准入，绝不输出高信任绿勾；
    // P2 #6：空响应体 HTTP 200（透明代理/劫持断流）或 generativelanguage 非预期响应体绝不得假绿为 AGY 连通
    let body_trimmed = body_lower.trim();
    if status == 400 && body_trimmed.contains("api_key_invalid") {
        return ("ok", "AGY 连通");
    }
    if (200..300).contains(&status) && !body_trimmed.is_empty() {
        if url_lower.contains("generativelanguage.googleapis.com") {
            if body_trimmed.contains("\"models\"") || body_trimmed.contains("\"error\"") {
                return ("ok", "AGY 连通");
            }
            return ("unknown", "AGY 待测");
        }
        return ("ok", "AGY 连通");
    }

    ("unknown", "AGY 待测")
}

/// 根据无状态响应分类 Claude / Anthropic API 出口可用性（B9：非 CF 403 严禁误判 ok）
pub fn classify_claude_probe_response(status: u16, body_snippet: &str) -> (&'static str, &'static str, bool) {
    let lower = body_snippet.to_ascii_lowercase();
    if status == 403
        && (lower.contains("cloudflare")
            || lower.contains("cf-ray")
            || lower.contains("attention required")
            || lower.contains("just a moment"))
    {
        return ("cf_403", "Claude 拉黑", true);
    }
    let explicit_region_or_denied = lower.contains("region_unavailable")
        || status == 451
        || (status == 403
            && (lower.contains("request_not_allowed")
                || lower.contains("request not allowed")
                || lower.contains("not available in your")
                || lower.contains("unsupported country")
                || lower.contains("unsupported region")
                || lower.contains("territory not supported")
                || (lower.contains("geographic") && lower.contains("restrict"))));
    if explicit_region_or_denied {
        return ("blocked", "落地禁区", true);
    }
    if status == 403 {
        return ("unknown", "Claude 待测", false);
    }
    if status > 0 && status < 500 {
        return ("ok", "Claude ✓", false);
    }
    ("unknown", "Claude 待测", false)
}

fn sanitize_claude_403_log_snippet(snippet: &str) -> String {
    let compact: String = snippet
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(160)
        .collect();
    crate::maintenance::sanitize_sensitive_text(compact.trim())
}

/// 检测 claude.ai 网页登录页是否触发 Cloudflare 人机盾拦截
pub fn is_claude_web_cf_challenge(status: u16, cf_mitigated: &str, body_snippet: &str) -> bool {
    if !cf_mitigated.trim().is_empty() {
        return true;
    }
    let lower = body_snippet.to_ascii_lowercase();
    (status == 403 || status == 503)
        && (lower.contains("just a moment")
            || lower.contains("cf-challenge")
            || lower.contains("turnstile")
            || lower.contains("attention required")
            || lower.contains("cloudflare"))
}

async fn probe_claude_api_via_proxy(
    node_name_for_log: String,
    proxy_url_claude: String,
) -> (&'static str, &'static str, bool, Option<u32>, String) {
    let mut last_res: (&'static str, &'static str, bool, Option<u32>, String) =
        ("unknown", "Claude 待测", false, None, String::new());
    for (attempt, timeout_secs) in [(0usize, 5u64), (1usize, 6u64)] {
        let fresh_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&proxy_url_claude).unwrap_or_else(|_| {
                reqwest::Proxy::http("http://127.0.0.1:7890").expect("fallback proxy")
            }))
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
            .build();
        let Ok(c) = fresh_client else {
            last_res.4 = "初始化 Anthropic 探针客户端失败".into();
            break;
        };
        let t0 = Instant::now();
        match c.get("https://api.anthropic.com/v1/models").send().await {
            Ok(resp) => {
                let rtt = t0.elapsed().as_millis().min(9999) as u32;
                let status = resp.status().as_u16();
                let body = gpt_probe::read_resp_text_capped(resp, gpt_probe::PROBE_BODY_MAX_BYTES)
                    .await
                    .unwrap_or_else(|e| log_throttle::body_read_failed("claude_api_probe_body", &e));
                let snippet: String = body.chars().take(600).collect();
                let (st, lbl, blocked) = classify_claude_probe_response(status, &snippet);
                if status == 403 && st == "unknown" {
                    let safe_snip = sanitize_claude_403_log_snippet(&snippet);
                    crate::logger::log_event(
                        "WARN",
                        "node_probe",
                        "claude_probe_unknown_403",
                        Some(rtt as u64),
                        format!("节点「{node_name_for_log}」探测 api.anthropic.com 返回未归类 HTTP 403: {safe_snip}"),
                        Some(serde_json::json!({ "node": node_name_for_log, "status": status, "snippet": safe_snip })),
                    );
                }
                let detail = match st {
                    "ok" => format!("api.anthropic.com 畅通 (HTTP {status}, {rtt}ms)"),
                    "cf_403" => "Cloudflare 403 拉黑 (HTTP 403)".to_string(),
                    "blocked" => format!("Anthropic 返回地区或请求被拒 (HTTP {status})"),
                    _ if status == 403 => format!("Anthropic 返回未归类 HTTP 403 ({rtt}ms)"),
                    _ => format!("Anthropic 服务端返回异常 HTTP {status}"),
                };
                last_res = (st, lbl, blocked, Some(rtt), detail);
                if status < 500 {
                    return last_res;
                }
                crate::logger::log_info("node_probe", format!("节点「{node_name_for_log}」探测 api.anthropic.com 第 {} 次返回 HTTP {status}，准备重试", attempt + 1));
            }
            Err(e) => {
                let err_brief = if e.is_timeout() { format!("连接 api.anthropic.com 超时 (>{timeout_secs}s)") } else if e.is_connect() { format!("无法经代理建连 api.anthropic.com ({e})") } else { format!("请求 api.anthropic.com 异常 ({e})") };
                crate::logger::log_info("node_probe", format!("节点「{node_name_for_log}」第 {} 次探测 api.anthropic.com 失败: {err_brief}", attempt + 1));
                last_res = ("unknown", "Claude 待测", false, None, err_brief);
            }
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    last_res
}

/// 无状态纯探测（不读写 `dual_ai_cache`，供切点复核通过后再经单调通道落库）
async fn probe_dual_ai_via_proxy_uncached(node_name: &str, proxy_port: u16) -> DualAiProbeResult {
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap_or_else(|_| {
            reqwest::Proxy::http("http://127.0.0.1:7890").expect("fallback proxy")
        }))
        .timeout(Duration::from_secs(4))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
        .build();
    let Ok(client) = client else {
        return gpt_probe::unknown_dual_ai_result("探针客户端初始化失败");
    };

    let claude_api_fut = probe_claude_api_via_proxy(node_name.to_string(), proxy_url.clone());
    let claude_web_fut = async {
        match client.get("https://claude.ai/login").send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let cf_mit = resp.headers().get("cf-mitigated").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let body = gpt_probe::read_resp_text_capped(resp, gpt_probe::PROBE_BODY_MAX_BYTES)
                    .await
                    .unwrap_or_else(|e| log_throttle::body_read_failed("claude_web_probe_body", &e));
                let snippet: String = body.chars().take(900).collect();
                is_claude_web_cf_challenge(status, &cf_mit, &snippet)
            }
            Err(e) => { log_throttle::swallow_classified("claude_web_probe_failed", &e); false }
        }
    };
    let agy_fut = agy_probe::probe_agy_via_proxy_detailed(&proxy_url);
    let gpt_fut = gpt_probe::probe_gpt_via_proxy(&proxy_url);

    let ((mut c_stat, mut c_lbl, cf_blocked, claude_rtt, claude_detail), web_challenge, agy_out, (gpt_stat, gpt_lbl, gpt_detail)) =
        tokio::join!(claude_api_fut, claude_web_fut, agy_fut, gpt_fut);
    if c_stat == "ok" && web_challenge {
        c_stat = "cf_challenge";
        c_lbl = "Claude 弹盾";
    }
    DualAiProbeResult {
        claude_status: c_stat.to_string(),
        claude_label: c_lbl.to_string(),
        claude_probe_detail: claude_detail,
        gemini_status: agy_out.status.to_string(),
        gemini_label: agy_out.label.to_string(),
        agy_country_code: agy_out.google_country,
        gpt_status: gpt_stat.to_string(),
        gpt_label: gpt_lbl.to_string(),
        gpt_probe_detail: gpt_detail,
        cf_blocked,
        web_cf_challenge: web_challenge,
        claude_delay_ms: claude_rtt,
        verified_at_unix: chrono::Utc::now().timestamp(),
        probed_at_ms: chrono::Utc::now().timestamp_millis(),
        probed_at: Instant::now(),
    }
}

/// 无状态只读探测当前锁定出口的 Claude (API + claude.ai 防盾) + Gemini 双平台可用性（强制走本地代理，5 分钟单调缓存）
pub async fn probe_dual_ai_via_proxy(node_name: &str, proxy_port: u16) -> DualAiProbeResult {
    if let Ok(cache) = dual_ai_cache().read() {
        if let Some(hit) = cache.get(node_name) {
            if hit.probed_at.elapsed().as_secs() < DUAL_AI_CACHE_TTL_SECS {
                return hit.clone();
            }
        }
    }
    let res = probe_dual_ai_via_proxy_uncached(node_name, proxy_port).await;
    upsert_dual_ai_cache_monotonic(node_name, res.clone());
    res
}

/// ND-06 纯函数：从 Cloudflare `cdn-cgi/trace` 文本解析 `ip=` 与 `loc=` 两字国家码
pub fn parse_cloudflare_trace_ip_and_loc(body: &str) -> Option<(String, String)> {
    let mut ip = String::new();
    let mut loc = String::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ip=") {
            ip = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("loc=") {
            loc = v.trim().to_ascii_uppercase();
        }
    }
    if ip.is_empty() {
        None
    } else {
        Some((ip, loc))
    }
}

/// ND-06 纯函数：根据 3 次独立连接采样判定节点是否为「多 IP 动态轮询池」
pub fn evaluate_multi_ip_pool_samples(samples: &[(String, String)]) -> (bool, u8) {
    let mut unique_ips = std::collections::HashSet::<String>::new();
    for (ip, _) in samples {
        let trimmed = ip.trim();
        if !trimmed.is_empty() {
            unique_ips.insert(trimmed.to_ascii_lowercase());
        }
    }
    let cnt = unique_ips.len().min(u8::MAX as usize) as u8;
    (cnt >= 2, cnt)
}

/// ND-06 纯函数：评估节点远程 IPv6 出口是否存在禁区或与常规出口跨区分流
pub fn evaluate_remote_ipv6_leak(ipv4_cc: &str, ipv6_cc: Option<&str>) -> (bool, String) {
    let Some(v6_raw) = ipv6_cc else {
        return (false, String::new());
    };
    let v6 = v6_raw.trim().to_ascii_uppercase();
    if v6.is_empty() || v6 == "XX" || v6 == "T1" {
        return (false, String::new());
    }
    if is_blocked_country(&v6) {
        return (true, format!("Claude 出口落入禁区 {v6}"));
    }
    let v4 = ipv4_cc.trim().to_ascii_uppercase();
    if !v4.is_empty() && v4 != "GL" && v4 != v6 {
        return (true, format!("Claude 出口({v6}) 与常规出口({v4}) 跨区分流"));
    }
    (false, String::new())
}

const NEUTRAL_PROBE_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

fn mask_ip_and_fingerprint(raw_ip: &str) -> (String, String) {
    let trimmed = raw_ip.trim();
    let mut hash: u32 = 0x811c_9dc5;
    for b in trimmed.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let masked = if trimmed.contains(':') {
        let segs: Vec<&str> = trimmed.split(':').collect();
        if segs.len() >= 2 {
            format!("{}:{}:*:*", segs[0], segs[1])
        } else {
            "*:*:*".into()
        }
    } else {
        let octs: Vec<&str> = trimmed.split('.').collect();
        if octs.len() == 4 {
            format!("{}.{}.*.*", octs[0], octs[1])
        } else {
            "*.*.*.*".into()
        }
    };
    (masked, format!("{hash:08x}"))
}

/// DRIFT-01b：供 Claude 运行期每 90 秒调用的超轻量出口 IP / 国家漂移快检（经本地代理请求已置顶锁入 `Claude-Fixed` 的 `claude.ai/cdn-cgi/trace` 纯边缘静态文本，零 Cookie 零限流且绝不跨组误报）
/// 返回 `(脱敏展示 IP, 内存比对用 8 位哈希指纹, 大写两字国家码)`。
pub async fn probe_exit_trace_lightweight(mixed_port: u16) -> Option<(String, String, String)> {
    let (t0, proxy_url) = (Instant::now(), format!("http://127.0.0.1:{mixed_port}"));
    let proxy = reqwest::Proxy::all(&proxy_url).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(3500))
        .pool_max_idle_per_host(0)
        .user_agent(NEUTRAL_PROBE_USER_AGENT)
        .build()
        .inspect_err(|e| log_throttle::swallow_timed("exit_trace_client_build_failed", "io_error", e, t0.elapsed().as_millis() as u64))
        .ok()?;
    let t0 = Instant::now();
    let resp = client.get("https://claude.ai/cdn-cgi/trace").header("Connection", "close").send().await
        .inspect_err(|e| log_throttle::swallow_reqwest("exit_trace_failed", e, Some(t0.elapsed().as_millis() as u64)))
        .ok()?;
    if !resp.status().is_success() {
        return log_throttle::status_none_timed("exit_trace_failed", resp.status().as_u16(), t0.elapsed().as_millis() as u64);
    }
    let text = gpt_probe::read_resp_text_capped(resp, 16 * 1024).await.inspect_err(|e| log_throttle::swallow_reqwest("exit_trace_body_failed", e, Some(t0.elapsed().as_millis() as u64))).ok()?;
    let (ip, loc) = parse_cloudflare_trace_ip_and_loc(&text).or_else(|| log_throttle::parse_none("exit_trace_parse_failed"))?;
    let (masked, fp) = mask_ip_and_fingerprint(&ip);
    Some((masked, fp, loc))
}

/// ND-06 + SCORE-02 纯函数：统一评估 `claude.ai/cdn-cgi/trace` 真实出口（双栈 IPv6 或服务端 IPv4 域名分流）是否存在禁区或与常规出口跨区分流
pub fn evaluate_claude_trace_exit_split(
    ipv4_cc: &str,
    trace_ip: &str,
    trace_loc: &str,
) -> (bool, String) {
    if trace_ip.contains(':') {
        return evaluate_remote_ipv6_leak(ipv4_cc, Some(trace_loc));
    }
    let loc = trace_loc.trim().to_ascii_uppercase();
    if loc.is_empty() || loc == "XX" || loc == "T1" {
        return (false, String::new());
    }
    if is_blocked_country(&loc) {
        return (true, format!("Claude 出口落入禁区 {loc}"));
    }
    let v4 = ipv4_cc.trim().to_ascii_uppercase();
    if !v4.is_empty() && v4 != "GL" && v4 != loc {
        return (true, format!("Claude 出口({loc}) 与常规出口({v4}) 跨区分流"));
    }
    (false, String::new())
}

/// 纯函数：汇总多次独立连接 `claude.ai/cdn-cgi/trace` 采样结果，识别动态轮询池、禁区逃逸与双栈跨国分裂
pub fn summarize_claude_trace_samples(
    samples: &[(String, String)],
    ipv4_cc: &str,
) -> Option<ClaudeTraceDualSampleResult> {
    let first = samples.first()?;
    let (multi_ip_pool, sample_count) = evaluate_multi_ip_pool_samples(samples);
    let success_rounds = samples.len().min(u8::MAX as usize) as u8;
    let mut blocked_country = false;
    let mut split_risk = false;
    let mut split_detail = String::new();
    let mut chosen_ip = first.0.clone();
    let mut chosen_loc = first.1.trim().to_ascii_uppercase();

    for (ip, loc_raw) in samples {
        let loc = loc_raw.trim().to_ascii_uppercase();
        if is_blocked_country(&loc) {
            blocked_country = true;
            chosen_ip = ip.clone();
            chosen_loc = loc.clone();
        }
        let (is_split, detail) = evaluate_claude_trace_exit_split(ipv4_cc, ip, &loc);
        if is_split && (!split_risk || detail.contains("禁区")) {
            split_risk = true;
            split_detail = detail;
            chosen_ip = ip.clone();
            chosen_loc = loc;
        }
    }

    let (trace_masked_ip, _) = mask_ip_and_fingerprint(&chosen_ip);
    Some(ClaudeTraceDualSampleResult {
        trace_loc: chosen_loc,
        trace_masked_ip,
        is_ipv6_exit: chosen_ip.contains(':'),
        blocked_country,
        multi_ip_pool,
        sample_count,
        success_rounds,
        split_risk,
        split_detail,
    })
}

/// 并发发起 `rounds` 路禁用连接复用的独立短连接采样 `https://claude.ai/cdn-cgi/trace`
/// 每路独立 `reqwest::Client` + `pool_max_idle_per_host(0)` + `Connection: close` 并做轻微错峰，
/// 在保持「多 IP 动态轮询池 + 双栈/分流禁区」同等检测严格度的前提下，将 2~3 路串行耗时（3~4s）压降一半。
pub async fn collect_claude_trace_samples(
    proxy_url: &str,
    rounds: usize,
    gap_ms: u64,
) -> Vec<(String, String)> {
    let total_rounds = rounds.clamp(1, 5);
    let stagger_ms = gap_ms.min(80);
    let mut set = tokio::task::JoinSet::new();

    for idx in 0..total_rounds {
        let proxy_owned = proxy_url.to_string();
        let delay_ms = stagger_ms.saturating_mul(idx as u64);
        set.spawn(async move {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let Ok(proxy) = reqwest::Proxy::all(&proxy_owned) else {
                return None;
            };
            let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(Duration::from_millis(2000))
                .pool_max_idle_per_host(0)
                .user_agent(NEUTRAL_PROBE_USER_AGENT)
                .build()
            else {
                return None;
            };
            let t0 = Instant::now();
            let resp = client.get("https://claude.ai/cdn-cgi/trace").header("Connection", "close").send().await
                .inspect_err(|e| log_throttle::swallow_reqwest("exit_trace_failed", e, Some(t0.elapsed().as_millis() as u64)))
                .ok()?;
            if !resp.status().is_success() {
                return log_throttle::status_none_timed("exit_trace_failed", resp.status().as_u16(), t0.elapsed().as_millis() as u64);
            }
            let text = gpt_probe::read_resp_text_capped(resp, 16 * 1024).await.inspect_err(|e| log_throttle::swallow_reqwest("exit_trace_body_failed", e, Some(t0.elapsed().as_millis() as u64))).ok()?;
            parse_cloudflare_trace_ip_and_loc(&text).or_else(|| log_throttle::parse_none("exit_trace_parse_failed"))
        });
    }

    let mut samples: Vec<(String, String)> = Vec::with_capacity(total_rounds);
    while let Some(res) = set.join_next().await {
        if let Ok(Some(pair)) = res {
            samples.push(pair);
        }
    }
    samples
}

/// ND-06：单节点一致性与纯净度轻验伤（约 1.8~2.5 秒）：
/// 1) 连续 3 次禁用连接复用的独立采样抓取机场「同节点名多 IP 动态轮询池」与 `claude.ai` 双栈/分流跨国分裂；
/// 2) 1.5s 超时并发探测节点远程纯 IPv6 出口是否落入禁区或与 IPv4 跨国分裂。
pub async fn probe_node_light_integrity(
    proxy_url: &str,
    ipv4_cc: &str,
) -> (bool, u8, u8, bool, String) {
    let sample_fut = async {
        let samples = collect_claude_trace_samples(proxy_url, 3, 180).await;
        summarize_claude_trace_samples(&samples, ipv4_cc)
    };

    let ipv6_fut = async {
        let Ok(proxy) = reqwest::Proxy::all(proxy_url) else {
            return (false, String::new());
        };
        let Ok(client) = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_millis(1500))
            .pool_max_idle_per_host(0)
            .user_agent(NEUTRAL_PROBE_USER_AGENT)
            .build()
        else {
            return (false, String::new());
        };
        if let Ok(resp) = client
            .get("https://[2606:4700:4700::1111]/cdn-cgi/trace")
            .header("Connection", "close")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(text) = gpt_probe::read_resp_text_capped(resp, 16 * 1024).await {
                    if let Some((ip, loc)) = parse_cloudflare_trace_ip_and_loc(&text) {
                        if ip.contains(':') {
                            return evaluate_remote_ipv6_leak(ipv4_cc, Some(&loc));
                        }
                    }
                }
            }
        }
        (false, String::new())
    };

    let (trace_summary, (literal_v6_risk, literal_v6_detail)) = tokio::join!(sample_fut, ipv6_fut);
    let (multi_ip_pool, multi_ip_sample_count, exit_trace_success_count, trace_split_risk, trace_split_detail) =
        if let Some(s) = trace_summary {
            (s.multi_ip_pool, s.sample_count, s.success_rounds, s.split_risk, s.split_detail)
        } else {
            (false, 0, 0, false, String::new())
        };
    let (ipv6_leak_risk, ipv6_leak_detail) =
        if trace_split_risk && trace_split_detail.contains("禁区") {
            (true, trace_split_detail)
        } else if literal_v6_risk && literal_v6_detail.contains("禁区") {
            (true, literal_v6_detail)
        } else if trace_split_risk {
            (true, trace_split_detail)
        } else if literal_v6_risk {
            (true, literal_v6_detail)
        } else {
            (false, String::new())
        };
    (multi_ip_pool, multi_ip_sample_count, exit_trace_success_count, ipv6_leak_risk, ipv6_leak_detail)
}

/// 对单个已切入代理的节点发起 100% 真实 HTTP 深度核验（真实出口类型 + Anthropic API + claude.ai 防盾 + 3 次独立连接单 IP 稳定性 + 双栈 IPv6/分流一致性 + AGY 限区 + 纯净单次 RTT），并永久落盘缓存
pub async fn probe_single_node_deep_via_proxy(
    node_name: &str,
    mixed_port: u16,
) -> VerifiedNodeRecord {
    probe_single_node_deep_via_proxy_with_integrity(node_name, mixed_port, true).await
}

/// B5：单节点无副作用深度探测的地理提交载荷（具名结构体替代 7 元组消除 type_complexity）
#[derive(Debug, Clone)]
pub struct StagedGeoCommit {
    pub country_code: String,
    pub masked_ip: String,
    pub asn_purity: String,
    pub risk_level: String,
    pub risk_detail: String,
    pub blocked_country: bool,
    pub ip_hash: Option<String>,
}

/// B5：单节点无副作用深度探测暂存结果，复核 `Claude-Fixed` 节点未切换后再调用 `commit_staged_deep_node_probe` 落盘提交
#[derive(Debug, Clone)]
pub struct StagedDeepNodeProbe {
    pub node_name: String,
    pub sample_rtt: Option<u32>,
    pub geo_commit: Option<StagedGeoCommit>,
    pub record: VerifiedNodeRecord,
}

/// 纯函数：将暂存探测记录转换为完整提交结构（保留向后兼容与 B3：schema 版本恒为 `CURRENT_PROBE_SCHEMA_VERSION`，不完整记录以 `exit_trace_success_count` 标记）
pub fn commit_staged_deep_node_probe(mut staged: StagedDeepNodeProbe) -> VerifiedNodeRecord {
    record_node_probe_sample(&staged.node_name, staged.sample_rtt);
    if let Some(gc) = staged.geo_commit {
        let _ = record_verified_node_geo_guarded_with_ip_hash(&GeoProbeObservation {
            node_name: &staged.node_name,
            country_code: &gc.country_code,
            masked_ip: &gc.masked_ip,
            full_ip_hash: gc.ip_hash.as_deref(),
            asn_purity: &gc.asn_purity,
            risk_level: &gc.risk_level,
            risk_detail: &gc.risk_detail,
            blocked_country: gc.blocked_country,
            group_locked: true,
        });
    }
    let is_offline = staged.record.claude_status == "offline";
    staged.record.consecutive_offline_rounds = record_node_offline_round(&staged.node_name, is_offline);
    save_verified_node_record(&staged.node_name, staged.record.clone());
    staged.record
}

/// B5 无副作用单节点深度探测：仅执行代理外网探测与结果汇总，不修改 `stability_cache` / `verified_geo_cache` / `verified_disk_cache`
pub async fn probe_single_node_deep_staged(
    node_name: &str,
    mixed_port: u16,
    run_integrity: bool,
) -> StagedDeepNodeProbe {
    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let pure_rtt_fut = async {
        let ep = discover_endpoint().await?;
        probe_node_delay_via_mihomo(&ep, node_name, "http://cp.cloudflare.com/generate_204", 3500, "204").await
    };
    let (geo_res, ai_res, pure_rtt) = tokio::join!(
        crate::preflight::probe_geo_via_proxy(&proxy_url),
        probe_dual_ai_via_proxy_uncached(node_name, mixed_port),
        pure_rtt_fut,
    );
    let effective_rtt = pure_rtt.or(ai_res.claude_delay_ms);
    let sample_rtt = node_health_policy::resolve_anthropic_probe_sample_rtt(
        &ai_res.claude_status,
        ai_res.claude_delay_ms,
        effective_rtt,
    );
    let (country_code, masked_ip, asn_org, asn_purity, risk_level, risk_detail, blocked_country, geo_commit) =
        match geo_res.inspect_err(|e| log_throttle::swallow_classified("exit_geo_probe_failed", e)) {
            Ok(geo) => {
                let masked = crate::preflight::mask_ip_address(&geo.ip);
                let ip_hash = agy_infer_hash::compute_exit_ip_hash(&geo.ip);
                let blocked = is_blocked_country(&geo.country);
                let (purity, r_lvl, r_det) = crate::preflight::classify_ip_purity_and_risk(
                    &geo.asn_org,
                    geo.is_datacenter,
                    geo.is_vpn,
                    geo.is_proxy,
                    geo.is_abuser,
                );
                let gc = StagedGeoCommit {
                    country_code: geo.country.clone(),
                    masked_ip: masked.clone(),
                    asn_purity: purity.to_string(),
                    risk_level: r_lvl.to_string(),
                    risk_detail: r_det.to_string(),
                    blocked_country: blocked,
                    ip_hash,
                };
                (geo.country, masked, geo.asn_org, purity.to_string(), r_lvl.to_string(), r_det.to_string(), blocked, Some(gc))
            }
            Err(_) => (
                extract_region_code(node_name),
                String::new(),
                String::new(),
                "探测失败".to_string(),
                "unknown".to_string(),
                "出口 IP 超时".to_string(),
                false,
                None,
            ),
        };
    let (claude_status, claude_label, cf_blocked, claude_probe_detail) = if blocked_country {
        ("blocked".to_string(), "落地禁区".to_string(), true, format!("实测真实出口 IP ({masked_ip}) 归属禁区 {country_code}"))
    } else if ai_res.claude_delay_ms.is_none() && ai_res.claude_status == "unknown" {
        (
            "offline".to_string(),
            "Claude 超时".to_string(),
            false,
            if ai_res.claude_probe_detail.is_empty() {
                "连续 2 次探测 api.anthropic.com 超时或连接失败".to_string()
            } else {
                ai_res.claude_probe_detail.clone()
            },
        )
    } else {
        (ai_res.claude_status.clone(), ai_res.claude_label.clone(), ai_res.cf_blocked, ai_res.claude_probe_detail.clone())
    };
    let (multi_ip_pool, multi_ip_sample_count, exit_trace_success_count, ipv6_leak_risk, ipv6_leak_detail) =
        if run_integrity && !blocked_country && claude_status != "offline" {
            probe_node_light_integrity(&proxy_url, &country_code).await
        } else if let Some(prev) = get_fresh_verified_record(node_name) {
            if !masked_ip.is_empty() && prev.masked_ip == masked_ip {
                (prev.multi_ip_pool, prev.multi_ip_sample_count, prev.exit_trace_success_count, prev.ipv6_leak_risk, prev.ipv6_leak_detail)
            } else {
                (false, 0, 0, false, String::new())
            }
        } else {
            (false, 0, 0, false, String::new())
        };
    let dual_stack_blocked = ipv6_leak_risk && ipv6_leak_detail.contains("禁区");
    let final_blocked_country = blocked_country || dual_stack_blocked;
    let (final_claude_status, final_claude_label, final_cf_blocked, final_claude_detail) =
        if dual_stack_blocked && !blocked_country {
            ("blocked".to_string(), "双栈禁区".to_string(), true, ipv6_leak_detail.clone())
        } else {
            (claude_status, claude_label, cf_blocked, claude_probe_detail)
        };
    let (gemini_status, gemini_label) = agy_probe::apply_country_restriction_to_agy(&country_code, ai_res.gemini_status, ai_res.gemini_label);
    let now_ts = chrono::Utc::now().timestamp();
    let record = VerifiedNodeRecord {
        country_code, masked_ip, asn_org, asn_purity, risk_level, risk_detail,
        blocked_country: final_blocked_country,
        claude_status: final_claude_status, claude_label: final_claude_label, claude_probe_detail: final_claude_detail,
        gemini_status, gemini_label, agy_country_code: ai_res.agy_country_code,
        gpt_status: ai_res.gpt_status, gpt_label: ai_res.gpt_label, gpt_probe_detail: ai_res.gpt_probe_detail,
        cf_blocked: final_cf_blocked, web_cf_challenge: ai_res.web_cf_challenge,
        claude_delay_ms: effective_rtt, multi_ip_pool, multi_ip_sample_count, exit_trace_success_count,
        ipv6_leak_risk, ipv6_leak_detail,
        verified_at_unix: now_ts,
        ai_probed_at_unix: now_ts,
        // B3：schema 版本仅表示记录结构，恒写 CURRENT_PROBE_SCHEMA_VERSION，避免单次采样失败致整条记录不可见；不完整度由 exit_trace_success_count 体现并限制评分
        probe_schema_version: CURRENT_PROBE_SCHEMA_VERSION,
        consecutive_offline_rounds: 0,
    };
    StagedDeepNodeProbe { node_name: node_name.to_string(), sample_rtt, geo_commit, record }
}

/// ND-06 扩展版单节点深度核验：`run_integrity=true` 时（单节点锁定/单行重测）额外执行 2~3 秒多 IP 轮询池与远程 IPv6 逃逸轻验伤
pub async fn probe_single_node_deep_via_proxy_with_integrity(
    node_name: &str,
    mixed_port: u16,
    run_integrity: bool,
) -> VerifiedNodeRecord {
    let staged = probe_single_node_deep_staged(node_name, mixed_port, run_integrity).await;
    commit_staged_deep_node_probe(staged)
}

/// 通过 Mihomo 原生 `GET /proxies/{name}/delay` 对任意备选节点发起基础 RTT 延迟测速（仅测延迟，不用于判定 CF 盾或 AGY 限区）
pub async fn probe_node_delay_via_mihomo(
    endpoint: &MihomoEndpoint,
    node_name: &str,
    target_url: &str,
    timeout_ms: u32,
    expected: &str,
) -> Option<u32> {
    let enc_node = urlencoding::encode(node_name);
    let enc_url = urlencoding::encode(target_url);
    let enc_exp = urlencoding::encode(expected);
    let path = format!(
        "/proxies/{enc_node}/delay?url={enc_url}&timeout={timeout_ms}&expected={enc_exp}"
    );
    let Ok((status, body)) = mihomo_request(endpoint, "GET", &path, None).await else {
        return None;
    };
    if status != 200 {
        return None;
    }
    serde_json::from_str::<Value>(&body)
        .inspect_err(|e| log_throttle::swallow("node_delay_parse_failed", "parse_error", e))
        .ok()
        .and_then(|v| v.get("delay").and_then(|d| d.as_u64()))
        .map(|d| d as u32)
        .filter(|&d| d > 0)
}

/// 禁区节点名称匹配正则（精确覆盖 HK/HKG/深港/广港/MFM/CHN/RUS/DPRK/国旗 Emoji/回国，保护 🇨🇳台湾 与 CU9929/4837/Powered by/US-MO 合规节点，100% 兼容 Go RE2）
pub fn blocked_region_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$))")
            .expect("invalid blocked region regex")
    })
}

fn blocked_city_or_flag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(🇨🇳|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus)")
            .expect("invalid blocked city regex")
    })
}

fn taiwan_safe_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(台湾|臺灣|Taiwan|🇹🇼)").expect("invalid taiwan regex"))
}

fn taiwan_cn_flag_prefix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"🇨🇳\s*(?:台湾|臺灣)").expect("invalid tw cn flag regex"))
}

fn carrier_prefix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(中国移动|中國移動|中国联通|中國聯通|中国电信|中國電信|中国广电|中國廣電|CU(?:\s|-)?(?:9929|4837|VIP))")
            .expect("invalid carrier prefix regex")
    })
}

fn safe_overseas_hint_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(新加坡|Singapore|🇸🇬|美国|美國|United\s*States|USA|🇺🇸|日本|Japan|🇯🇵|台湾|臺灣|Taiwan|🇹🇼|韩国|韓國|Korea|🇰🇷|英国|英國|United\s*Kingdom|🇬🇧|德国|德國|Germany|🇩🇪|澳大利亚|澳大利亞|澳洲|Australia|🇦🇺|加拿大|Canada|🇨🇦|法国|法國|France|🇫🇷|荷兰|荷蘭|Netherlands|🇳🇱|印度|India|🇮🇳|泰国|泰國|Thailand|🇹🇭|马来|馬來|Malaysia|🇲🇾|越南|Vietnam|🇻🇳|印尼|Indonesia|🇮🇩|菲律宾|菲律賓|Philippines|🇵🇭|(?:^|[^a-z])(SG|US|JP|TW|KR|GB|UK|DE|AU|CA|FR|NL|IN|TH|MY|VN|ID|PH)(?:[^a-z]|$))")
            .expect("invalid safe overseas hint regex")
    })
}

fn blocked_hard_conflict_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国大陆|中國大陸|国内|回国|回國|China\s*Mainland|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$))")
            .expect("invalid blocked hard conflict regex")
    })
}

fn blocked_upper_ambig_iso_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[^A-Za-z])(BY|CU|MO)(?:[^A-Za-z]|$)")
            .expect("invalid ambig iso regex")
    })
}

fn us_missouri_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bUS[-_\s]?MO\b").expect("invalid us-mo regex"))
}

fn bare_cn2_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:^|[^a-z])CN2(?:[^a-z]|$)").expect("invalid cn2 regex"))
}

/// 禁区节点 `exclude-filter` 单一真源（FIX-06 S1：100% 兼容 Go RE2，通过 `(?-i:...)` 局部大小写敏感分支补齐独立大写 `BY|CU|MO`，同时精确保护 `Powered by`、`CU9929/4837/VIP` 与 `US-MO`）
pub const BLOCKED_EXCLUDE_FILTER: &str = r"(?i)(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$)|(?-i:(?:^|[^A-Za-z])BY(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])CU(?:$|[^A-Za-z49\s_-]|[\s_-]+(?:$|[^49Vv]))|(?:^|[^A-Za-z\s_-]|(?:^|[^Ss]|(?:^|[^Uu]|[A-Za-z][Uu])[Ss])[\s_-])MO(?:[^A-Za-z]|$)))";

pub fn blocked_exclude_filter_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(BLOCKED_EXCLUDE_FILTER).expect("valid Go RE2 exclude-filter regex"))
}

/// FIX-06 S1：检查运行态 Mihomo `/proxies` 已展开的真实代理节点池是否「非空但 0 合规节点」（供纯 `proxy-providers` 注入 Fail-Closed 回退 `REJECT` 使用）
pub fn has_zero_compliant_runtime_leaf_proxies(proxies: &HashMap<String, Value>) -> bool {
    let mut total_leaf = 0usize;
    let mut compliant_leaf = 0usize;
    for (name, val) in proxies {
        let ptype = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(
            ptype,
            "Selector"
                | "URLTest"
                | "Fallback"
                | "LoadBalance"
                | "Relay"
                | "Direct"
                | "Reject"
                | "RejectDrop"
                | "Pass"
                | "Compatible"
        ) || matches!(
            name.trim().to_ascii_uppercase().as_str(),
            "GLOBAL" | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
        ) {
            continue;
        }
        total_leaf += 1;
        if !is_unsafe_mihomo_terminal_node(name) && !blocked_exclude_filter_regex().is_match(name) {
            compliant_leaf += 1;
        }
    }
    total_leaf > 0 && compliant_leaf == 0
}

/// 国家代码黑名单（ISO 3166-1 alpha-2）
pub const BLOCKED_COUNTRY_CODES: &[&str] = &["HK", "MO", "CN", "RU", "BY", "KP", "IR", "SY", "CU"];

/// 判断节点名称是否落入禁区（精确保护 🇨🇳台湾、国内运营商海外专线、联通 CU9929/4837、Powered by、US-MO 与海外直连；同时严拦硬禁区、台湾冲突组合 CN/MO/🇨🇳直连、裸 🇨🇳、大陆/制裁国城市与裸 CN2）
pub fn is_blocked_node_name(name: &str) -> bool {
    if blocked_hard_conflict_regex().is_match(name) {
        return true;
    }
    let cleaned = carrier_prefix_regex().replace_all(name, "");
    let cleaned_no_us_mo = us_missouri_regex().replace_all(&cleaned, "US");
    if taiwan_safe_regex().is_match(&cleaned) {
        let stripped_tw_flag = taiwan_cn_flag_prefix_regex().replace_all(&cleaned, "台湾");
        return blocked_upper_ambig_iso_regex().is_match(&cleaned_no_us_mo)
            || blocked_region_regex().is_match(&cleaned)
            || (cleaned.contains("🇨🇳") && cleaned.contains("直连"))
            || stripped_tw_flag.contains("🇨🇳");
    }
    let has_overseas = safe_overseas_hint_regex().is_match(&cleaned);
    if cleaned.contains("直连") && !has_overseas {
        return true;
    }
    if blocked_city_or_flag_regex().is_match(&cleaned) {
        return true;
    }
    if blocked_upper_ambig_iso_regex().is_match(&cleaned_no_us_mo) && !has_overseas {
        return true;
    }
    if bare_cn2_regex().is_match(&cleaned) && !has_overseas {
        return true;
    }
    if cleaned.as_ref() != name && has_overseas && !blocked_region_regex().is_match(&cleaned) {
        return false;
    }
    blocked_region_regex().is_match(name)
}

/// 判定 Mihomo 终端节点名称是否属于直连/拒绝/兼容/全局/禁区等不安全出口
/// R5-P0-1 / R5-P1-2 唯一真源：同时拦截 `GLOBAL`、`COMPATIBLE`、`PASS`、`REJECT-DROP` 等 Mihomo 内置代理
pub fn is_unsafe_mihomo_terminal_node(node: &str) -> bool {
    let trimmed = node.trim();
    if trimmed.is_empty() {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "GLOBAL" | "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS"
    ) || is_blocked_node_name(trimmed)
}

/// R5-P0-1 / R5-P1-2 严格 Fail-Closed 终端节点解析原语：
/// 从起始策略组（如 `GLOBAL` / `Claude-Fixed`）沿 `now` 字段递归展开至真实叶子节点（最多 8 跳 + 防环）。
/// - 起始策略组缺失或无有效 `now`（无法至少完成 1 跳解析）-> 返回 `None`（绝不把组名当成叶子节点放行）；
/// - 落脚节点若在 `proxies` 中带有非空 `all` 数组（如 `LoadBalance`/`Relay` 聚合组但无 `now`）-> 返回 `None`；
/// - 超过 8 跳仍未落到叶子节点 -> 返回 `None`。
pub fn resolve_terminal_proxy_node(
    proxies: &HashMap<String, Value>,
    start_group: &str,
) -> Option<String> {
    let start = start_group.trim();
    if start.is_empty() {
        return None;
    }
    let start_obj = proxies.get(start)?;
    let first_now = start_obj
        .get("now")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let mut cur = first_now.to_string();
    let mut visited = std::collections::HashSet::<String>::new();
    visited.insert(start.to_ascii_lowercase());

    for _ in 0..8 {
        if !visited.insert(cur.to_ascii_lowercase()) {
            return None;
        }
        match proxies.get(&cur) {
            Some(obj) => {
                let next_now = obj
                    .get("now")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(next) = next_now {
                    if next.eq_ignore_ascii_case(&cur) {
                        return None;
                    }
                    cur = next.to_string();
                    continue;
                }
                let is_group_without_now = obj
                    .get("all")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| !arr.is_empty());
                if is_group_without_now {
                    return None;
                }
                return Some(cur);
            }
            None => return Some(cur),
        }
    }

    // 8 跳耗尽：仅当当前项已是叶子节点（非策略组且无 `now`/`all`）才放行，否则 Fail-Closed 返回 None
    match proxies.get(&cur) {
        Some(obj) => {
            let has_now = obj
                .get("now")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            let has_all = obj
                .get("all")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| !arr.is_empty());
            if has_now || has_all {
                None
            } else {
                Some(cur)
            }
        }
        None => Some(cur),
    }
}

/// 判断国家代码是否属于禁区
pub fn is_blocked_country(code: &str) -> bool {
    let upper = code.trim().to_uppercase();
    BLOCKED_COUNTRY_CODES.contains(&upper.as_str())
}

/// Mihomo 连接方式：优先 Windows 命名管道，其次 External Controller HTTP
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MihomoEndpoint {
    NamedPipe(String),
    Http(String),
}

impl MihomoEndpoint {
    pub fn display_label(&self) -> String {
        match self {
            MihomoEndpoint::NamedPipe(p) => p.clone(),
            MihomoEndpoint::Http(url) => url.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MihomoVersion {
    pub version: String,
    pub meta: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MihomoConfigs {
    pub mixed_port: u16,
    pub ipv6: bool,
    pub tun_enable: bool,
    pub dns_enhanced_mode: String,
    pub mode: String,
    #[serde(default)]
    pub dns_ipv6: Option<bool>,
    #[serde(default)]
    pub find_process_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupInfo {
    pub name: String,
    pub group_type: String,
    pub now: String,
    pub all: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeItem {
    pub name: String,
    pub region_code: String,
    pub region_label: String,
    pub node_type: String,
    pub delay_ms: Option<u32>,
    pub jitter_ms: u32,
    pub drop_rate_pct: f64,
    pub blocked: bool,
    pub is_current: bool,
    pub score: u32,
    pub recommendation: String,
    /// 增量 11：ASN / IP 纯净度标签（如 "ISP 住宅/静态" | "机房 Hosting" | "常规线路"）
    pub asn_purity: String,
    /// 增量 18：紧凑 ASN 徽章（"ISP" | "机房" | "拉黑" | "常规"）
    pub asn_short: String,
    /// 增量 12：Anthropic 无状态探测状态（"可达" | "CF 403 已拉黑" | "待探针"）
    pub anthropic_probe: String,
    /// 增量 12：若被 Cloudflare 403 拉黑则为 true，前端禁用「切换锁定」
    pub cf_blocked: bool,
    /// 增量 18：Claude 平台状态 ("ok" | "cf_403" | "blocked" | "unknown")
    pub claude_status: String,
    pub claude_label: String,
    /// 具体探测原因说明（超时/拉黑/落地禁区详情），供悬浮提示展示
    #[serde(default)]
    pub claude_probe_detail: String,
    /// 增量 18：Gemini/Google 平台状态 ("ok" | "restricted" | "cn_redirect" | "unknown")
    pub gemini_status: String,
    pub gemini_label: String,
    #[serde(default)]
    pub agy_country_code: String,
    /// ChatGPT / OpenAI / Codex 平台状态 ("ok" | "restricted" | "blocked" | "cf_challenge" | "unknown")
    #[serde(default)]
    pub gpt_status: String,
    #[serde(default)]
    pub gpt_label: String,
    #[serde(default)]
    pub gpt_probe_detail: String,
    /// 增量 18：Claude + Gemini 双平台均通（仅用于加分与推荐，Gemini 不支持绝不阻断 Claude）
    pub dual_ai_ok: bool,
    /// 24 小时内落地 IP 静默漂移次数
    pub drift_count_24h: u32,
    /// 出口 IP 风险等级 ("isp" | "hosting" | "proxy" | "abuser" | "unknown")
    pub risk_level: String,
    /// 节点类型副文说明（如 "无代理标记" | "0 滥用记录" | "公共 VPN / 代理段" | "命中滥用黑名单"）
    pub risk_detail: String,
    /// claude.ai 网页登录页是否触发 Cloudflare 人机盾拦截
    pub web_cf_challenge: bool,
    /// ND-06：3 次采样发现该节点为多 IP 动态轮询池
    #[serde(default)]
    pub multi_ip_pool: bool,
    /// ND-06：3 次采样命中的独立出口 IP 数
    #[serde(default)]
    pub multi_ip_sample_count: u8,
    #[serde(default)] pub exit_trace_success_count: u8,
    #[serde(default)] pub exit_integrity_verified: bool,
    #[serde(default)] pub stability_sample_count: u16,
    #[serde(default)] pub jitter_sample_count: u16,
    #[serde(default)] pub jitter_source: String,
    /// ND-06：节点远程 IPv6 出口存在禁区或跨国分裂风险
    #[serde(default)]
    pub ipv6_leak_risk: bool,
    /// ND-06：出口分流说明
    #[serde(default)]
    pub ipv6_leak_detail: String,
    /// 实测脱敏出口 IP（如 "140.235.xx.xx"）
    #[serde(default)]
    pub masked_ip: String,
    /// 四维评分拆解：网络传输基础分（0~100）
    #[serde(default)]
    pub base_score: u32,
    /// 四维评分拆解：IP 类型加减分
    #[serde(default)]
    pub ip_delta: i32,
    /// 四维评分拆解：出口属性加减分
    #[serde(default)]
    pub attr_delta: i32,
    /// 四维评分拆解：平台可达与网页弹盾加减分
    #[serde(default)]
    pub plat_delta: i32,
    /// AGY 真实登录准入状态（"" | "verified_ok" | "verified_restricted" | "infer_restricted" | "unauthenticated" | "exit_unconfirmed" | "cli_missing" | "error"）
    #[serde(default)]
    pub agy_auth_status: String,
    /// AGY 实测 Google 识别地区码（如 "CN" / "HK"）
    #[serde(default)]
    pub agy_auth_region: String,
    /// AGY 实测可读说明 / 错误细节 / 证据摘要
    #[serde(default)]
    pub agy_auth_detail: String,
    /// AGY 实测 Mihomo 确认策略链（如 "Claude-Fixed → UnitedStates 04"）
    #[serde(default)]
    pub agy_auth_exit_chain: String,
    /// AGY 实测 Unix 秒级时间戳
    #[serde(default)]
    pub agy_auth_verified_at_unix: i64,
    /// AGY 实测时的脱敏出口 IP（如 "38.190.xx.xx"）
    #[serde(default)]
    pub agy_auth_exit_ip: String,
    #[serde(default)]
    pub agy_infer_restricted: bool,
    #[serde(default)]
    pub agy_infer_restricted_detail: String,
    #[serde(default)] pub agy_infer_verified: bool,
    #[serde(default)] pub agy_split_cross_region: bool,
    #[serde(default)]
    pub network_flaky_warn: bool,
    #[serde(default)] pub drop_severity: String,
    #[serde(default)] pub score_detail: String,
}

/// 将两字国码映射为紧凑中文地区标签
pub fn region_code_to_label(code: &str) -> &'static str {
    match code {
        "US" => "美国",
        "JP" => "日本",
        "SG" => "新加坡",
        "TW" => "中国台湾",
        "AU" => "澳大利亚",
        "GB" => "英国",
        "DE" => "德国",
        "KR" => "韩国",
        "CA" => "加拿大",
        "HK" => "香港",
        "MO" => "澳门",
        _ => "海外节点",
    }
}

fn starts_with_region_prefix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.chars().next().map(|c| !c.is_ascii_alphabetic()).unwrap_or(true))
}

/// 精准提取节点所在地区两字国码（英文前缀强制词边界/非字母分隔符，防 HKG/USAGE/CAKE/DEAL 误判）
pub fn extract_region_code(name: &str) -> String {
    const RULES: &[(&str, &[&str], &[&str])] = &[
        ("HK", &["香港", "hong kong", "🇭🇰"], &["HK"]),
        ("MO", &["澳门", "澳門", "macau", "🇲🇴"], &["MO"]),
        ("TW", &["台湾", "台灣", "台北", "taiwan", "🇹🇼"], &["TW"]),
        ("US", &["美国", "美國", "洛杉矶", "硅谷", "🇺🇸"], &["US"]),
        ("JP", &["日本", "东京", "大阪", "🇯🇵"], &["JP"]),
        ("SG", &["新加坡", "狮城", "🇸🇬"], &["SG"]),
        ("AU", &["澳大利亚", "澳洲", "悉尼", "🇦🇺"], &["AU"]),
        ("GB", &["英国", "伦敦", "🇬🇧"], &["GB", "UK"]),
        ("DE", &["德国", "法兰克福", "🇩🇪"], &["DE"]),
        ("KR", &["韩国", "首尔", "🇰🇷"], &["KR"]),
        ("CA", &["加拿大", "多伦多", "温哥华", "🇨🇦"], &["CA"]),
        ("NL", &["荷兰", "阿姆斯特丹", "🇳🇱"], &["NL"]),
        ("FR", &["法国", "巴黎", "🇫🇷"], &["FR"]),
        ("CH", &["瑞士", "苏黎世", "🇨🇭"], &["CH"]),
        ("IE", &["爱尔兰", "都柏林", "🇮🇪"], &["IE"]),
        ("SE", &["瑞典", "斯德哥尔摩", "🇸🇪"], &["SE"]),
        ("NZ", &["新西兰", "奥克兰", "🇳🇿"], &["NZ"]),
        ("IN", &["印度", "孟买", "🇮🇳"], &["IN"]),
    ];
    let lower = name.to_lowercase();
    for &(code, kws, prefixes) in RULES {
        if kws.iter().any(|k| lower.contains(k))
            || prefixes.iter().any(|p| starts_with_region_prefix(name, p))
        {
            return code.into();
        }
    }
    "GL".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeReport {
    pub connected: bool,
    pub endpoint: String,
    pub group_name: String,
    pub current_node: String,
    pub total_raw_nodes: usize,
    /// 订阅全部真实代理节点总数（= 名称直筛禁区 + 入组评估数，保证加总严格对得上）
    #[serde(default)]
    pub subscription_total_nodes: usize,
    /// 按名称自动屏蔽（未进入评估组）的禁区节点数
    #[serde(default)]
    pub name_blocked_count: usize,
    /// 总禁区节点数（名称直筛禁区 + 组内实测落地禁区，去重）
    pub filtered_blocked_count: usize,
    pub nodes: Vec<NodeItem>,
    /// 当前锁定节点的紧凑出口摘要（国家 · 脱敏 IP · 节点类型 · 24h 漂移）
    pub current_exit_summary: Option<String>,
}

/// 纯函数：从运行中 Clash / Mihomo 进程命令行反推所有 `-d "<dir>"` 候选配置目录（避免首个进程为服务沙箱提前中止）
pub fn parse_all_clash_config_dirs_from_cmdlines(lines: &[String]) -> Vec<PathBuf> {
    let Ok(re_dash_d) = Regex::new(r#"(?i)(?:^|\s)-d\s+(?:"([^"]+)"|'([^']+)'|(\S+))"#) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in lines {
        if let Some(caps) = re_dash_d.captures(line) {
            let raw = caps
                .get(1)
                .or_else(|| caps.get(2))
                .or_else(|| caps.get(3))
                .map(|m| m.as_str().trim())
                .unwrap_or("");
            if !raw.is_empty() {
                let p = PathBuf::from(raw);
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// 纯函数：从运行中 Clash / Mihomo 进程命令行反推首个非空 `-d` 目录（保留向后兼容签名）
pub fn parse_clash_config_dir_from_cmdlines(lines: &[String]) -> Option<PathBuf> {
    parse_all_clash_config_dirs_from_cmdlines(lines).into_iter().next()
}

/// 枚举 Windows 命名管道 `\\.\pipe\verge-mihomo-*`
#[cfg(windows)]
pub fn discover_mihomo_pipes() -> Vec<String> {
    let mut pipes = Vec::new();
    if let Ok(entries) = std::fs::read_dir(r"\\.\pipe\") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_lowercase();
            if lower.contains("verge-mihomo") || lower.contains("mihomo") {
                pipes.push(format!(r"\\.\pipe\{name}"));
            }
        }
    }
    pipes.sort();
    pipes
}

#[cfg(not(windows))]
pub fn discover_mihomo_pipes() -> Vec<String> {
    Vec::new()
}

/// 纯函数：从 YAML 内容解析 `external-controller`（归一化 0.0.0.0/[::]/* -> 127.0.0.1）与 `secret`（天然剥离行内 `#` 注释）
pub fn parse_external_controller_and_secret_yaml(raw: &str) -> (Option<String>, Option<String>) {
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(raw.trim_start_matches('\u{feff}')) else {
        return (None, None);
    };
    let ctrl = doc
        .get("external-controller")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let without_scheme = s
                .strip_prefix("http://")
                .or_else(|| s.strip_prefix("https://"))
                .unwrap_or(s);
            let scheme = if s.starts_with("https://") { "https" } else { "http" };
            let normalized_host_port = if let Some(port) = without_scheme.strip_prefix(':') {
                format!("127.0.0.1:{port}")
            } else if let Some(port) = without_scheme.strip_prefix("0.0.0.0:") {
                format!("127.0.0.1:{port}")
            } else if let Some(port) = without_scheme.strip_prefix("[::]:") {
                format!("127.0.0.1:{port}")
            } else if let Some(port) = without_scheme.strip_prefix("*:") {
                format!("127.0.0.1:{port}")
            } else {
                without_scheme.to_string()
            };
            format!("{scheme}://{normalized_host_port}")
        });
    let secret = doc
        .get("secret")
        .and_then(|v| match v {
            serde_yaml::Value::String(s) => Some(s.trim().to_string()),
            serde_yaml::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    (ctrl, secret)
}

/// 自动发现可用的 Mihomo 端点（委托 `endpoint_probe::discover_endpoint_detailed_inner` 保留失败原因）
pub(super) async fn discover_endpoint_detailed_inner() -> EndpointDiscoveryResult {
    endpoint_probe::discover_endpoint_detailed_inner().await
}

fn mihomo_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// 底层 HTTP 请求（同时支持 Named Pipe 与 TCP External Controller；Named Pipe 带 4s 超时防永久挂死）
async fn mihomo_request_inner(
    endpoint: &MihomoEndpoint,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let timeout_secs = if path.starts_with("/configs") { 12 } else { 4 };
    match endpoint {
        MihomoEndpoint::NamedPipe(pipe_path) => {
            #[cfg(windows)]
            {
                match tokio::time::timeout(
                    Duration::from_secs(timeout_secs),
                    http_over_named_pipe_async(pipe_path, method, path, body),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(format!("Mihomo 命名管道请求超时 ({timeout_secs}s)")),
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (pipe_path, method, path, body);
                Err("非 Windows 环境不支持命名管道".to_string())
            }
        }
        MihomoEndpoint::Http(base) => {
            let client = mihomo_http_client();
            let url = format!("{base}{path}");
            let mut req = match method {
                "GET" => client.get(&url),
                "PUT" => client.put(&url),
                "PATCH" => client.patch(&url),
                "DELETE" => client.delete(&url),
                "POST" => client.post(&url),
                _ => return Err(format!("不支持的 HTTP 方法: {method}")),
            };
            req = req.timeout(Duration::from_secs(timeout_secs));
            if let Some(b) = body {
                req = req
                    .header("Content-Type", "application/json")
                    .body(b.to_string());
            }
            if let Some(sec) = clash_dir::resolve_http_bearer_secret_bounded(
                base,
                Duration::from_millis(400),
                clash_dir::read_clash_external_controller_and_secret_async(),
                clash_dir::peek_cached_external_controller_and_secret,
            )
            .await
            {
                req = req.header("Authorization", format!("Bearer {sec}"));
            }
            let resp = req.send().await.map_err(|e| format!("请求 Mihomo HTTP 失败: {e}"))?;
            let status = resp.status().as_u16();
            let text = gpt_probe::read_resp_text_capped(resp, 2 * 1024 * 1024)
                .await
                .unwrap_or_else(|e| log_throttle::body_read_failed("request_body_read_failed", &e));
            Ok((status, text))
        }
    }
}

#[cfg(test)]
pub(crate) use clash_dir::resolve_http_bearer_secret_bounded;

/// 解析原始 HTTP/1.1 响应字节（B12：仅测试基准使用的第二套 HTTP 解析器，收口至 `#[cfg(test)]`）
#[cfg(test)]
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "无效的 HTTP 响应头".to_string())?;

    let header_str = String::from_utf8_lossy(&raw[..split_pos]);
    let body_bytes = &raw[split_pos + 4..];

    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("无法解析 HTTP 状态行: {status_line}"))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };

    Ok((status, String::from_utf8_lossy(&decoded).to_string()))
}

#[cfg(test)]
fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[..pos]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("无效的 chunk 长度: {hex_part}"))?;
        data = &data[pos + 2..];
        if chunk_size == 0 {
            break;
        }
        if data.len() < chunk_size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..chunk_size]);
        data = &data[chunk_size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

pub async fn fetch_version(endpoint: &MihomoEndpoint) -> Result<MihomoVersion, String> {
    let (status, body) = mihomo_request(endpoint, "GET", "/version", None).await?;
    if status != 200 {
        return Err(format!("GET /version 返回 HTTP {status}"));
    }
    let val: Value = serde_json::from_str(&body).map_err(|e| format!("解析 /version 失败: {e}"))?;
    Ok(MihomoVersion {
        version: val
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string(),
        meta: val.get("meta").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

pub async fn fetch_configs(endpoint: &MihomoEndpoint) -> Result<MihomoConfigs, String> {
    let (status, body) = mihomo_request(endpoint, "GET", "/configs", None).await?;
    if status != 200 {
        return Err(format!("GET /configs 返回 HTTP {status}"));
    }
    parse_configs_body_cached(&endpoint.display_label(), &body)
}

/// TUN-01 纯函数：判断 CIDR 是否属于私网 / 回环 / 链路本地 / Fake-IP / 组播等安全本地保留段（含严格 `/prefix` 掩码下界校验，封堵 `10.0.0.0/0`、`fc00::/0` 宽掩码旁路绕过）
pub fn is_safe_private_or_reserved_cidr(cidr_raw: &str) -> bool {
    let trimmed = cidr_raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let (ip_part, prefix_opt) = match trimmed.split_once('/') {
        Some((ip_s, p_s)) => {
            let Ok(p) = p_s.trim().parse::<u8>() else {
                return false;
            };
            (ip_s.trim(), Some(p))
        }
        None => (trimmed, None),
    };
    if let Ok(v4) = ip_part.parse::<std::net::Ipv4Addr>() {
        let prefix = prefix_opt.unwrap_or(32);
        if prefix > 32 {
            return false;
        }
        let o = v4.octets();
        return (o[0] == 10 && prefix >= 8)
            || (o[0] == 127 && prefix >= 8)
            || (o[0] == 169 && o[1] == 254 && prefix >= 16)
            || (o[0] == 172 && (16..=31).contains(&o[1]) && prefix >= 12)
            || (o[0] == 192 && o[1] == 168 && prefix >= 16)
            || (o[0] == 100 && (64..=127).contains(&o[1]) && prefix >= 10)
            || (o[0] == 198 && (o[1] == 18 || o[1] == 19) && prefix >= 15)
            || (o[0] >= 224 && prefix >= 4);
    }
    if let Ok(v6) = ip_part.parse::<std::net::Ipv6Addr>() {
        let prefix = prefix_opt.unwrap_or(128);
        if prefix > 128 {
            return false;
        }
        let s = v6.segments();
        return (v6.is_loopback() && prefix == 128)
            || ((s[0] & 0xfe00) == 0xfc00 && prefix >= 7)
            || ((s[0] & 0xffc0) == 0xfe80 && prefix >= 10)
            || ((s[0] & 0xff00) == 0xff00 && prefix >= 8);
    }
    false
}

/// TUN-01 纯函数：审计 Mihomo `/configs` JSON 中可能将公网流量旁路出 Wintun 虚拟网卡的高危 TUN 字段
pub fn audit_tun_config_bypass_risks(val: &Value, allow_route_exclude: bool) -> Vec<String> {
    let mut risks = Vec::new();
    let Some(tun) = val.get("tun").and_then(|v| v.as_object()) else {
        return risks;
    };
    if !allow_route_exclude {
        if tun.get("strict-route").and_then(|v| v.as_bool()) == Some(false) {
            risks.push("tun.strict-route 被设为 false（可能导致 WebRTC/绑定网卡流量从物理网卡旁路泄漏）".into());
        }
        for key in [
            "route-exclude-address",
            "inet4-route-exclude-address",
            "inet6-route-exclude-address",
        ] {
            if let Some(arr) = tun.get(key).and_then(|v| v.as_array()) {
                let unsafe_cidrs: Vec<&str> = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !is_safe_private_or_reserved_cidr(s))
                    .collect();
                if !unsafe_cidrs.is_empty() {
                    let sample = unsafe_cidrs.into_iter().take(3).collect::<Vec<_>>().join(", ");
                    risks.push(format!("tun.{key} 存在公网网段旁路排除 ({sample})"));
                }
            }
        }
    }
    if let Some(arr) = tun.get("exclude-package").and_then(|v| v.as_array()) {
        if !arr.is_empty() {
            risks.push("tun.exclude-package 存在应用包级 TUN 旁路排除".into());
        }
    }
    risks
}

/// 实时查询 Mihomo `/configs` 并检查 TUN 路由旁路风险（失败/非 200/解析失败均返回 Err，禁 Fail-Open）
pub async fn fetch_tun_bypass_risks(
    endpoint: &MihomoEndpoint,
    allow_route_exclude: bool,
) -> Result<Vec<String>, String> {
    let (status, body) = mihomo_request(endpoint, "GET", "/configs", None).await?;
    if status != 200 { return Err(format!("GET /configs 返回 HTTP {status}")); }
    let val = serde_json::from_str::<Value>(&body).map_err(|e| format!("解析 Mihomo /configs 失败: {e}"))?;
    Ok(audit_tun_config_bypass_risks(&val, allow_route_exclude))
}

pub async fn patch_configs_json(endpoint: &MihomoEndpoint, body: &Value) -> Result<(), String> {
    let body_json = body.to_string();
    let (status, resp_body) = mihomo_request(endpoint, "PATCH", "/configs", Some(&body_json)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("PATCH /configs 返回 HTTP {status}: {resp_body}"))
    }
}

pub async fn patch_ipv6_enabled(endpoint: &MihomoEndpoint, enabled: bool) -> Result<(), String> {
    let body_json = format!(r#"{{"ipv6":{enabled}}}"#);
    let (status, body) = mihomo_request(endpoint, "PATCH", "/configs", Some(&body_json)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("PATCH /configs ipv6={enabled} 返回 HTTP {status}: {body}"))
    }
}

pub async fn patch_ipv6_disabled(endpoint: &MihomoEndpoint) -> Result<(), String> {
    patch_ipv6_enabled(endpoint, false).await
}

/// 将 Clash 运行模式切回 rule（规则模式），需搭配同步写入 config.yaml 的 mode: rule
pub async fn patch_clash_mode_rule(endpoint: &MihomoEndpoint) -> Result<(), String> {
    let (status, body) =
        mihomo_request(endpoint, "PATCH", "/configs", Some(r#"{"mode":"rule"}"#)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("PATCH /configs mode=rule 返回 HTTP {status}: {body}"))
    }
}

/// 通过 Mihomo API 热开关虚拟网卡 (TUN)，避免使用 taskkill /F 强杀 Clash 桌面端导致物理网卡残留 127.0.0.1 DNS
pub async fn patch_tun_enabled(endpoint: &MihomoEndpoint, enabled: bool) -> Result<(), String> {
    let body_json = format!(r#"{{"tun":{{"enable":{enabled}}}}}"#);
    let (status, body) = mihomo_request(endpoint, "PATCH", "/configs", Some(&body_json)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "PATCH /configs tun.enable={enabled} 返回 HTTP {status}: {body}"
        ))
    }
}

/// 强制让 Mihomo 内核通过完整 YAML payload 热重载（PUT /configs?force=true），
/// 绕开服务模式下 SAFE_PATHS 路径限制，无需用户手动点重载即可毫秒级生效新策略组与规则。
pub async fn reload_config_via_payload(
    endpoint: &MihomoEndpoint,
    yaml_payload: &str,
) -> Result<(), String> {
    let payload = serde_json::json!({
        "path": "",
        "payload": yaml_payload
    })
    .to_string();
    let (status, body) =
        mihomo_request(endpoint, "PUT", "/configs?force=true", Some(&payload)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("PUT /configs?force=true 返回 HTTP {status}: {body}"))
    }
}

/// 极轻量查询单个策略组当前选中的节点名（GET /proxies/{name}，内容哈希未变时跳过 JSON 反序列化）
pub async fn fetch_proxy_group_now(
    endpoint: &MihomoEndpoint,
    group_name: &str,
) -> Option<String> {
    let path = format!("/proxies/{}", urlencoding::encode(group_name));
    let (status, body) = mihomo_request(endpoint, "GET", &path, None).await.ok()?;
    if status != 200 {
        return None;
    }
    let cache_key = format!("{}|{group_name}", endpoint.display_label());
    parse_proxy_group_now_cached(&cache_key, &body).0
}

pub async fn fetch_proxies_raw(endpoint: &MihomoEndpoint) -> Result<HashMap<String, Value>, String> {
    let (status, body) = mihomo_request(endpoint, "GET", "/proxies", None).await?;
    if status != 200 {
        return Err(format!("GET /proxies 返回 HTTP {status}"));
    }
    parse_proxies_raw_cached(&endpoint.display_label(), &body).map(|(m, _)| m)
}

pub fn extract_proxy_group(
    proxies: &HashMap<String, Value>,
    group_name: &str,
) -> Option<ProxyGroupInfo> {
    let obj = proxies.get(group_name)?;
    let group_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let now = obj.get("now").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let all = obj
        .get("all")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    Some(ProxyGroupInfo {
        name: group_name.to_string(),
        group_type,
        now,
        all,
    })
}

pub async fn fetch_rules_raw(endpoint: &MihomoEndpoint) -> Result<Vec<Value>, String> {
    let (status, body) = mihomo_request(endpoint, "GET", "/rules", None).await?;
    if status != 200 {
        return Err(format!("GET /rules 返回 HTTP {status}"));
    }
    let val: Value = serde_json::from_str(&body).map_err(|e| log_throttle::parse_err("rules_parse_failed", "/rules", e))?;
    Ok(val
        .get("rules")
        .and_then(|r| r.as_array())
        .cloned()
        .unwrap_or_default())
}

/// 超轻量读取 Mihomo 当前 `Claude-Fixed` 策略组实时选中的节点名（供 90s 漂移哨兵在探测前后做一致性核对，杜绝切节点窗口串线污染）
pub async fn fetch_current_claude_fixed_selected_node() -> Option<String> {
    let ep = discover_endpoint().await?;
    let (status, body) = mihomo_request(&ep, "GET", "/proxies/Claude-Fixed", None).await.ok()?;
    if status != 200 {
        return None;
    }
    serde_json::from_str::<Value>(&body)
        .inspect_err(|e| log_throttle::swallow("claude_fixed_parse_failed", "parse_error", e))
        .ok()
        .and_then(|v| v.get("now").and_then(|n| n.as_str()).map(|s| s.to_string()))
        .filter(|s| !s.is_empty())
}

pub async fn select_proxy_in_group(
    endpoint: &MihomoEndpoint,
    group_name: &str,
    node_name: &str,
) -> Result<(), String> {
    let encoded_group = urlencoding::encode(group_name);
    let path = format!("/proxies/{encoded_group}");
    let body = serde_json::json!({ "name": node_name }).to_string();
    let (status, text) = mihomo_request(endpoint, "PUT", &path, Some(&body)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("切换策略组 {group_name} → {node_name} 失败 (HTTP {status}): {text}"))
    }
}

/// 评估所有可选节点：剔除禁区节点、全量无感双平台真测并结合真实 IP/ASN 情报打分排序
pub async fn build_node_report() -> NodeReport {
    build_node_report_with_options(false).await
}

/// 纯函数：校验实时 `/proxies` 快照中目标策略组（优先 `Claude-Fixed`）锁点是否仍为 `expected_node`
fn is_proxies_snapshot_locked_on_node(
    proxies: &HashMap<String, Value>,
    group_name: &str,
    expected_node: &str,
) -> bool {
    let target = expected_node.trim();
    if target.is_empty() {
        return false;
    }
    let check_group = if proxies.contains_key("Claude-Fixed") {
        "Claude-Fixed"
    } else {
        group_name
    };
    let live_now = extract_proxy_group(proxies, check_group).map(|g| g.now);
    let live_leaf = resolve_terminal_proxy_node(proxies, check_group);
    live_now.as_deref().map(str::trim) == Some(target)
        || live_leaf.as_deref().map(str::trim) == Some(target)
}

/// 写盘前按双锁护栏条件推进稳定性离线轮次（供无需落盘路径复用，消除护栏前 TOCTOU）
fn advance_stability_offline_round_if_fresh(node_name: &str, probe_ts: i64, claude_status: &str) {
    if !matches!(claude_status, "ok" | "cf_challenge" | "offline") {
        return;
    }
    let now_secs = chrono::Utc::now().timestamp();
    if let Ok(disk_map) = verified_disk_cache().read() {
        if let Ok(mut stab_map) = stability_cache().write() {
            let latest = stab_map.get(node_name).map(|r| effective_offline_rounds(r, now_secs));
            if node_health_policy::should_accept_dual_ai_disk_merge(disk_map.get(node_name), probe_ts, claude_status, latest) {
                let entry = stab_map.entry(node_name.to_string()).or_default();
                if !(entry.last_offline_round_unix > probe_ts && entry.last_offline_round_unix <= now_secs.max(probe_ts)) {
                    apply_offline_round_to_record(entry, claude_status == "offline", probe_ts);
                    persist_stability_map(&stab_map);
                }
            }
        }
    }
}

/// 获取当前节点的双平台（Claude + AGY）实测结果：
/// - `force_reprobe=true`（调用方已清空内存缓存）或磁盘缓存缺失/AGY 仍为 `unknown` 时实时探测（补测受 5 分钟内存缓存节流），
///   探测完成时记录真实 `probe_ts`，落盘前复核实时 `Claude-Fixed` 锁点是否仍为同一节点，防切点 A→B 跨节点脏写；
/// - 其余情况直接复用 72h 磁盘缓存，保持零外网开销。
async fn resolve_current_node_dual_ai(
    ep: &MihomoEndpoint,
    group_name: &str,
    display_current_node: &str,
    mixed_port: u16,
    force_reprobe: bool,
) -> DualAiProbeResult {
    let cached_rec = get_fresh_verified_record(display_current_node);
    let need_live_probe = force_reprobe
        || cached_rec
            .as_ref()
            .map(|r| {
                agy_probe::needs_agy_backfill(&r.claude_status, &r.gemini_status)
                    || gpt_probe::needs_gpt_backfill(&r.claude_status, &r.gpt_status)
            })
            .unwrap_or(true);
    if !need_live_probe {
        if let Some(ref rec) = cached_rec {
            return gpt_probe::dual_ai_from_verified_record(rec);
        }
    }
    if !force_reprobe {
        if let Ok(cache) = dual_ai_cache().read() {
            if let Some(hit) = cache.get(display_current_node).filter(|h| h.probed_at.elapsed().as_secs() < DUAL_AI_CACHE_TTL_SECS) {
                return hit.clone();
            }
        }
    }
    // R2-P1-7：先无缓存纯探测，切点复核 + 单调护栏全部通过后再统一写入 dual_ai_cache，彻底消除提前写脏与误删旧缓存
    let mut live = probe_dual_ai_via_proxy_uncached(display_current_node, mixed_port).await;
    let probe_ts = live.verified_at_unix;
    // 落盘前复核实时锁点：若探测期间已从 A 切换至 B 或无法确认同节点，立即放弃落盘防跨节点脏写
    let still_same_node = match fetch_proxies_raw(ep).await {
        Ok(live_proxies) => is_proxies_snapshot_locked_on_node(&live_proxies, group_name, display_current_node),
        Err(e) => { crate::logger::log_swallow("mihomo", "dual_ai_pre_persist_node_recheck_failed", &e); false }
    };
    if !still_same_node {
        crate::logger::log_info("mihomo", format!("双平台补测完成但 {group_name} 已切换离「{display_current_node}」，放弃落盘防跨节点脏写"));
        return cached_rec.as_ref().map(gpt_probe::dual_ai_from_verified_record).unwrap_or(live);
    }
    if let Some(ref rec) = cached_rec {
        (live.gemini_status, live.gemini_label) = agy_probe::apply_country_restriction_to_agy(
            &rec.country_code,
            live.gemini_status,
            live.gemini_label,
        );
    }
    let has_any_useful_result = live.claude_status != "unknown"
        || gpt_probe::is_claude_unknown_with_http_response(&live)
        || live.gemini_status != "unknown"
        || live.gpt_status != "unknown";
    let should_persist = (force_reprobe && has_any_useful_result)
        || live.gemini_status != "unknown"
        || live.gpt_status != "unknown"
        || gpt_probe::is_claude_unknown_with_http_response(&live);
    match cached_rec {
        Some(old_rec) if should_persist => {
            if let Some(effective_rec) = gpt_probe::persist_dual_ai_with_monotonic_guard_force(
                display_current_node,
                probe_ts,
                old_rec,
                &live,
                None,
                force_reprobe,
            ) {
                return gpt_probe::dual_ai_from_verified_record(&effective_rec);
            }
        }
        Some(old_rec) => {
            // B1：强制复测全部超时得无响应 unknown 时，直接保留磁盘确定态，绝不覆盖旧结论与时间戳
            return gpt_probe::dual_ai_from_verified_record(&old_rec);
        }
        None => {
            if let Ok(disk_map) = verified_disk_cache().read() {
                if let Some(existing) = disk_map.get(display_current_node) {
                    if existing.effective_ai_probed_at_unix() > probe_ts || !has_any_useful_result {
                        return gpt_probe::dual_ai_from_verified_record(existing);
                    }
                }
            }
            advance_stability_offline_round_if_fresh(display_current_node, probe_ts, &live.claude_status);
        }
    }
    // P2-4 & B1：仅在有实际结果或缓存尚无确定态时写入 dual_ai_cache，防止无响应 unknown 污染确定态
    if (should_persist && has_any_useful_result) || !has_definite_dual_ai_cache(display_current_node) {
        upsert_dual_ai_cache_monotonic(display_current_node, live.clone());
    }
    live
}

pub async fn build_node_report_with_options(force_reprobe: bool) -> NodeReport {
    if force_reprobe {
        clear_dual_ai_cache();
    }
    let Some(ep) = discover_endpoint().await else {
        return NodeReport {
            connected: false,
            endpoint: "未检测到 Mihomo 命名管道或控制端口".into(),
            group_name: "Claude-Fixed".into(),
            current_node: "未连接".into(),
            total_raw_nodes: 0,
            subscription_total_nodes: 0,
            name_blocked_count: 0,
            filtered_blocked_count: 0,
            nodes: Vec::new(),
            current_exit_summary: None,
        };
    };

    let Ok(proxies) = fetch_proxies_raw(&ep).await else {
        return NodeReport {
            connected: false,
            endpoint: ep.display_label(),
            group_name: "Claude-Fixed".into(),
            current_node: "读取节点列表失败".into(),
            total_raw_nodes: 0,
            subscription_total_nodes: 0,
            name_blocked_count: 0,
            filtered_blocked_count: 0,
            nodes: Vec::new(),
            current_exit_summary: None,
        };
    };

    // 优先读取 Claude-Fixed；尚未配置时回退读取首个 Selector 组以便展示可用安全节点
    let group = extract_proxy_group(&proxies, "Claude-Fixed").or_else(|| {
        proxies
            .values()
            .filter_map(|v| {
                let name = v.get("name")?.as_str()?;
                let t = v.get("type")?.as_str()?;
                if t == "Selector" && name != "GLOBAL" {
                    extract_proxy_group(&proxies, name)
                } else {
                    None
                }
            })
            .next()
    });

    let (group_name, current_node, candidates) = match group {
        Some(g) => (g.name, g.now, g.all),
        None => ("Claude-Fixed".into(), "未创建".into(), Vec::new()),
    };

    let mixed_port = fetch_configs(&ep)
        .await
        .map(|c| c.mixed_port)
        .unwrap_or(7890);

    // 优先读取当前选中节点的 24h 持久核验缓存；若深度核验未在运行且当前节点尚无缓存，则无感实测一次当前节点
    let audit_prog = get_deep_audit_progress();
    let display_current_node = if audit_prog.running && !audit_prog.original_node.is_empty() {
        audit_prog.original_node.clone()
    } else {
        current_node.clone()
    };

    let current_probe = if !audit_prog.running && !is_agy_auth_verify_running()
        && !display_current_node.is_empty()
        && display_current_node != "未创建"
    {
        Some(resolve_current_node_dual_ai(&ep, &group_name, &display_current_node, mixed_port, force_reprobe).await)
    } else {
        None
    };

    let mut valid_candidates: Vec<(String, String)> = Vec::new();
    for name in &candidates {
        if is_unsafe_mihomo_terminal_node(name) {
            continue;
        }
        let info = proxies.get(name);
        let node_type = info
            .and_then(|v| v.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("Proxy")
            .to_string();
        if matches!(
            node_type.as_str(),
            "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Direct" | "Reject"
        ) {
            continue;
        }
        valid_candidates.push((name.clone(), node_type));
    }

    // 彻底废弃会造假绿灯的 Mihomo /delay 状态码误判！
    // 所有节点的真实 IP 类型 / Claude CF 盾 / AGY 限区均来自持久化深度实测缓存（node-verified-cache.json）；
    // 未经深度核验的节点如实显示「待核验」，绝不造假绿灯！
    let mut nodes = Vec::new();

    for (name, node_type) in &valid_candidates {
        let info = proxies.get(name);
        let history: Vec<u32> = info
            .and_then(|v| v.get("history"))
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|it| it.get("delay").and_then(|d| d.as_u64()).map(|d| d as u32))
                    .collect()
            })
            .unwrap_or_default();

        let non_zero: Vec<u32> = history.iter().copied().filter(|&d| d > 0).collect();
        let history_delay = non_zero.last().copied();
        let now_secs = chrono::Utc::now().timestamp();
        let stab_rec = stability_cache()
            .read()
            .ok()
            .and_then(|m| m.get(name).cloned());

        // 优先使用多轮实测 Anthropic RTT 样本计算真实抖动，不足 2 轮参考 Mihomo 历史，绝不伪造 4ms 假抖动
        let probe_rtts: &[u32] = stab_rec.as_ref().map(|r| r.rtt_samples.as_slice()).unwrap_or(&[]);
        let (jitter_ms, jitter_sample_count, jitter_source_str) =
            node_health_policy::resolve_node_jitter(probe_rtts, &non_zero);
        let jitter_source = jitter_source_str.to_string();

        let drop_stats = node_health_policy::resolve_node_drop_stats(stab_rec.as_ref(), &history, now_secs);
        let stability_sample_count = drop_stats.sample_count.max(probe_rtts.len()).max(history.len()).min(u16::MAX as usize) as u16;
        let drop_rate_pct = drop_stats.drop_rate_pct;
        let drop_tier = classify_drop_health_with_healing(drop_stats);
        let drift_count_24h = stab_rec
            .as_ref()
            .map(|r| count_24h_landing_drifts(&r.landing_history, now_secs))
            .unwrap_or(0);
        let is_current = *name == display_current_node;

        // 优先使用 24h 持久化深度核验记录（含真实 IP/ASN/Claude CF 盾/AGY 地区），其次使用内存真实探测缓存
        let disk_verified = get_fresh_verified_record(name);
        let verified_geo = disk_verified
            .as_ref()
            .map(|r| VerifiedNodeGeo {
                country_code: r.country_code.clone(),
                masked_ip: r.masked_ip.clone(),
                asn_purity: r.asn_purity.clone(),
                risk_level: r.risk_level.clone(),
                risk_detail: r.risk_detail.clone(),
                blocked_country: r.blocked_country,
                verified_at_unix: r.verified_at_unix,
                updated_at: Instant::now(),
            })
            .or_else(|| {
                verified_geo_cache()
                    .read()
                    .ok()
                    .and_then(|m| m.get(name).cloned())
                    .filter(|g| g.updated_at.elapsed().as_secs() < VERIFIED_GEO_CACHE_TTL_SECS)
            });

        let lower_name = name.to_lowercase();
        let (asn_purity, risk_level, risk_detail, asn_verified_blocked) = if let Some(ref g) = verified_geo {
            (
                g.asn_purity.clone(),
                g.risk_level.clone(),
                g.risk_detail.clone(),
                g.blocked_country,
            )
        } else if lower_name.contains("家宽")
            || lower_name.contains("住宅")
            || lower_name.contains("isp")
            || lower_name.contains("原生")
            || lower_name.contains("static")
            || lower_name.contains("静态")
        {
            (
                "标称原生".to_string(),
                "unknown".to_string(),
                "待深度核验 IP".to_string(),
                false,
            )
        } else {
            (
                "待验 IP".to_string(),
                "unknown".to_string(),
                "待深度核验 IP".to_string(),
                false,
            )
        };

        let region_code = verified_geo
            .as_ref()
            .map(|g| g.country_code.clone())
            .filter(|c| !c.is_empty() && c != "UNKNOWN")
            .unwrap_or_else(|| extract_region_code(name));
        let region_label = format!("{} · {}", region_code_to_label(&region_code), node_type);

        // 读取 100% 真实 HTTP 核验结果（force_reprobe 时当前节点优先采用本轮实时探针，其余走持久化磁盘缓存），绝不造假绿灯
        let cached_probe = if is_current && force_reprobe && current_probe.is_some() {
            current_probe.clone()
        } else if let Some(ref rec) = disk_verified {
            Some(gpt_probe::dual_ai_from_verified_record(rec))
        } else if is_current {
            current_probe.clone()
        } else {
            dual_ai_cache()
                .read()
                .ok()
                .and_then(|m| m.get(name).cloned())
                .filter(|hit| hit.probed_at.elapsed().as_secs() < DUAL_AI_CACHE_TTL_SECS)
        };

        let (gpt_status, gpt_label, gpt_probe_detail) = cached_probe
            .as_ref()
            .map(|p| {
                let (s, l) = gpt_probe::normalize_gpt_status_and_label(
                    p.gpt_status.clone(),
                    p.gpt_label.clone(),
                );
                (s, l, p.gpt_probe_detail.clone())
            })
            .unwrap_or_else(|| ("unknown".to_string(), "GPT 待测".to_string(), String::new()));

        let (
            mut claude_status,
            mut claude_label,
            mut claude_probe_detail,
            mut gemini_status,
            mut gemini_label,
            mut cf_blocked,
            web_cf_challenge,
            probe_delay,
        ) = if let Some(p) = cached_probe {
            (
                p.claude_status,
                p.claude_label,
                p.claude_probe_detail,
                p.gemini_status,
                p.gemini_label,
                p.cf_blocked,
                p.web_cf_challenge,
                p.claude_delay_ms,
            )
        } else {
            (
                "unknown".to_string(),
                "待核验".to_string(),
                String::new(),
                "unknown".to_string(),
                "AGY 待测".to_string(),
                false,
                false,
                None,
            )
        };

        if asn_verified_blocked {
            claude_status = "blocked".to_string();
            claude_label = "落地禁区".to_string();
            cf_blocked = true;
            (gemini_status, gemini_label) = agy_probe::apply_country_restriction_to_agy(&region_code, gemini_status, gemini_label);
            if claude_probe_detail.is_empty() { claude_probe_detail = format!("实测真实出口归属禁区 ({region_code})"); }
        }

        // 保留真实基础网络延迟，避免出现「0.0% 断连却强行抹成超时」的自相矛盾展示
        let delay_ms = probe_delay.or(history_delay);
        let stability = if claude_status == "offline" || delay_ms.is_none() {
            40.0
        } else if drift_count_24h >= 3 {
            60.0
        } else if drift_count_24h > 0 {
            80.0
        } else {
            96.0
        };

        let dual_ai_ok = claude_status == "ok" && gemini_status == "ok" && !cf_blocked && !web_cf_challenge;
        let asn_short = if asn_verified_blocked {
            "落地禁区".to_string()
        } else if risk_level == "abuser" {
            "高危滥用".to_string()
        } else if risk_level == "proxy" {
            "共享代理".to_string()
        } else if cf_blocked {
            "高危拉黑".to_string()
        } else if risk_level == "isp" {
            "ISP 住宅".to_string()
        } else if risk_level == "hosting" {
            "常规机房".to_string()
        } else if asn_purity == "标称原生" {
            "标称原生".to_string()
        } else {
            "待验 IP".to_string()
        };

        let has_fresh_verified = disk_verified.is_some();
        let rt_obs = runtime_integrity_cache()
            .read()
            .ok()
            .and_then(|m| m.get(name).cloned());
        let (multi_ip_pool, multi_ip_sample_count, exit_trace_success_count, ipv6_leak_risk, ipv6_leak_detail) =
            match (disk_verified.as_ref(), rt_obs.as_ref()) {
                (Some(r), Some(rt)) => (
                    r.multi_ip_pool || rt.multi_ip_pool,
                    r.multi_ip_sample_count.max(rt.multi_ip_sample_count),
                    r.exit_trace_success_count.max(rt.exit_trace_success_count),
                    r.ipv6_leak_risk || rt.ipv6_leak_risk,
                    if !r.ipv6_leak_detail.is_empty() { r.ipv6_leak_detail.clone() } else { rt.ipv6_leak_detail.clone() },
                ),
                (Some(r), None) => (r.multi_ip_pool, r.multi_ip_sample_count, r.exit_trace_success_count, r.ipv6_leak_risk, r.ipv6_leak_detail.clone()),
                (None, Some(rt)) => (rt.multi_ip_pool, rt.multi_ip_sample_count, rt.exit_trace_success_count, rt.ipv6_leak_risk, rt.ipv6_leak_detail.clone()),
                (None, None) => (false, 0, 0, false, String::new()),
            };

        let masked_ip = verified_geo
            .as_ref()
            .map(|g| g.masked_ip.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_default();

        let consecutive_offline_rounds = node_health_policy::resolve_effective_offline_rounds(
            stab_rec.as_ref(),
            disk_verified.as_ref(),
            now_secs,
            OFFLINE_ROUND_EXPIRE_SECS,
        );
        let agy_auth_rec = agy_auth_verify::get_agy_auth_record(name);
        let agy_auth_status_str = agy_auth_rec.as_ref().map(|r| r.status.clone()).unwrap_or_default();
        let agy_infer_restricted = agy_infer_guard::get_active_infer_restriction(name, &masked_ip)
            .is_some()
            || agy_auth_status_str == "infer_restricted";
        let agy_infer_verified = agy_auth_rec
            .as_ref()
            .map(|r| r.status == "verified_ok" && (r.infer_verified || r.detail.contains("最小推理实测通过")))
            .unwrap_or(false)
            && !agy_infer_restricted
            && !asn_verified_blocked
            && !is_blocked_country(&region_code);
        let agy_country_code = if is_current && force_reprobe && current_probe.is_some() {
            current_probe.as_ref().map(|p| p.agy_country_code.clone()).unwrap_or_default()
        } else {
            disk_verified.as_ref().map(|r| r.agy_country_code.clone()).filter(|s| !s.is_empty()).or_else(|| match dual_ai_cache().read() { Ok(m) => m.get(name).map(|d| d.agy_country_code.clone()), Err(e) => { crate::logger::log_swallow("mihomo", "dual_ai_cache_read_poisoned", &e); None } }).unwrap_or_default()
        };
        let agy_country_known = node_health_policy::is_valid_non_blocked_country_code(&agy_country_code);
        let agy_split_cross_region = node_health_policy::is_agy_split_cross_region(&region_code, &agy_country_code);
        let exit_integrity_verified = node_health_policy::is_exit_integrity_verified(
            multi_ip_pool, ipv6_leak_risk, agy_split_cross_region, agy_country_known,
            exit_trace_success_count, multi_ip_sample_count, asn_verified_blocked,
            cf_blocked, &claude_status, drift_count_24h, &risk_level,
        );
        let raw_score = compute_node_score_weighted(delay_ms, jitter_ms as f64, drop_rate_pct, stability);
        let grade = evaluate_strict_node_grade_v2(&NodeGradeInput {
            node_name: name, raw_score, delay_ms, jitter_ms, drop_rate_pct, has_fresh_verified,
            asn_verified_blocked, cf_blocked, claude_status: &claude_status, gemini_status: &gemini_status,
            agy_auth_status: &agy_auth_status_str, agy_infer_verified, agy_infer_restricted, agy_split_cross_region,
            dual_ai_ok: dual_ai_ok && !agy_infer_restricted, drop_tier, consecutive_offline_rounds,
            risk_level: &risk_level, web_cf_challenge, multi_ip_pool, ipv6_leak_risk,
            ipv6_leak_detail: &ipv6_leak_detail, drift_count_24h,
            exit_trace_success_count, agy_country_known, jitter_sample_count,
        });

        nodes.push(apply_agy_auth_to_node_item(NodeItem {
            name: name.clone(), region_code, region_label, node_type: node_type.clone(),
            delay_ms, jitter_ms, drop_rate_pct, blocked: grade.node_unusable, is_current,
            score: grade.score, recommendation: grade.recommendation, asn_purity, asn_short,
            anthropic_probe: if asn_verified_blocked { "落地禁区（禁止使用）".into() } else { claude_label.clone() },
            cf_blocked, claude_status, claude_label, claude_probe_detail,
            gemini_status, gemini_label, gpt_status, gpt_label, gpt_probe_detail,
            dual_ai_ok: dual_ai_ok && !agy_infer_restricted, drift_count_24h, risk_level, risk_detail,
            web_cf_challenge, multi_ip_pool, multi_ip_sample_count, exit_trace_success_count,
            exit_integrity_verified, stability_sample_count, jitter_sample_count, jitter_source,
            ipv6_leak_risk, ipv6_leak_detail,
            masked_ip, base_score: grade.base_score, ip_delta: grade.ip_delta, attr_delta: grade.attr_delta,
            plat_delta: grade.plat_delta, network_flaky_warn: grade.network_flaky_warn,
            agy_country_code, agy_infer_verified, agy_split_cross_region, drop_severity: grade.drop_severity.to_string(), score_detail: grade.score_detail,
            ..Default::default()
        }));
    }

    sort_nodes_by_region_speed_score(&mut nodes, &display_current_node);

    // 为顶部第 1 张卡片生成紧凑的当前出口摘要（优先读持久化核验缓存，零额外横条占位）
    let current_exit_summary = get_fresh_verified_record(&display_current_node)
        .map(|r| (r.country_code, r.masked_ip, r.asn_purity))
        .or_else(|| {
            verified_geo_cache()
                .read()
                .ok()
                .and_then(|m| m.get(&display_current_node).cloned())
                .map(|g| (g.country_code, g.masked_ip, g.asn_purity))
        })
        .map(|(cc, masked_ip, asn_purity)| {
            let drift_cnt = nodes
                .iter()
                .find(|n| n.is_current)
                .map(|n| n.drift_count_24h)
                .unwrap_or(0);
            let ip_part = if masked_ip.is_empty() {
                String::new()
            } else {
                format!(" · {masked_ip}")
            };
            format!("{cc}{ip_part} · {asn_purity} · 24h {drift_cnt} 漂移")
        });

    let filtered_blocked_count = count_blocked_region_nodes(&proxies, &candidates, &nodes);
    let (subscription_total_nodes, name_blocked_count) =
        count_subscription_and_name_blocked(&proxies, &candidates, &nodes);

    NodeReport {
        connected: true,
        endpoint: ep.display_label(),
        group_name,
        current_node: display_current_node,
        total_raw_nodes: candidates.len(),
        subscription_total_nodes,
        name_blocked_count,
        filtered_blocked_count,
        nodes,
        current_exit_summary,
    }
}

/// 节点列表统一排序：当前锁定置顶 → 同区优先 → 综合安全评分（降序）→ 速度（延迟升序）→ 名称
/// P2 #4b：叠加 AGY 真实登录与推理限区视图；若禁区覆盖将状态改写为 `verified_restricted`（或非 `verified_ok`/命中推理限区），同步置 `agy_infer_verified = false`
fn apply_agy_auth_to_node_item(item: NodeItem) -> NodeItem {
    let mut out = agy_auth_verify::with_agy_auth(item);
    if out.agy_auth_status == "verified_restricted"
        || out.agy_auth_status != "verified_ok"
        || out.agy_infer_restricted
    {
        out.agy_infer_verified = false;
    }
    out
}

fn sort_nodes_by_region_speed_score(nodes: &mut [NodeItem], current_node_name: &str) {
    let cur_region = nodes
        .iter()
        .find(|n| n.is_current)
        .map(|n| n.region_code.to_uppercase())
        .filter(|cc| !cc.is_empty() && cc != "GL")
        .unwrap_or_else(|| extract_region_code(current_node_name).to_uppercase());

    let is_same_region = |n: &NodeItem| -> bool {
        if cur_region.is_empty() || cur_region == "GL" {
            return false;
        }
        let target = if !n.region_code.is_empty() && n.region_code != "GL" {
            n.region_code.to_uppercase()
        } else {
            extract_region_code(&n.name).to_uppercase()
        };
        !target.is_empty() && target != "GL" && target == cur_region
    };

    let effective_delay = |n: &NodeItem| -> u32 {
        n.delay_ms.filter(|&d| d > 0).unwrap_or(u32::MAX)
    };

    nodes.sort_by(|a, b| {
        b.is_current
            .cmp(&a.is_current)
            .then_with(|| is_same_region(b).cmp(&is_same_region(a)))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| effective_delay(a).cmp(&effective_delay(b)))
            .then_with(|| a.name.cmp(&b.name))
    });
}

// NodeGradeBreakdown / evaluate_strict_node_grade 已外迁至 node_health_policy.rs 并通过顶部 pub use 兼容导出。

/// 精确统计订阅节点账目（保证 `subscription_total_nodes == name_blocked_count + evaluated_nodes.len()` 严丝合缝）：
/// 返回 `(subscription_total_nodes, name_blocked_count)`
pub fn count_subscription_and_name_blocked(
    proxies: &HashMap<String, Value>,
    group_candidates: &[String],
    evaluated_nodes: &[NodeItem],
) -> (usize, usize) {
    let eval_set: std::collections::HashSet<&str> =
        evaluated_nodes.iter().map(|n| n.name.as_str()).collect();
    let mut name_blocked: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (name, obj) in proxies {
        let ptype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(
            ptype,
            "Selector"
                | "URLTest"
                | "Fallback"
                | "LoadBalance"
                | "Direct"
                | "Reject"
                | "RejectDrop"
                | "Pass"
                | "Compatible"
                | "Relay"
        ) {
            continue;
        }
        if !eval_set.contains(name.as_str()) && is_blocked_node_name(name) {
            name_blocked.insert(name.clone());
        }
    }
    for name in group_candidates {
        if !eval_set.contains(name.as_str()) && is_blocked_node_name(name) {
            name_blocked.insert(name.clone());
        }
    }

    let name_blocked_count = name_blocked.len();
    let subscription_total_nodes = evaluated_nodes.len() + name_blocked_count;
    (subscription_total_nodes, name_blocked_count)
}

/// 真实统计「已自动屏蔽禁区节点」总数（去重）：
/// 1) 订阅全量代理中因名称命中 HK/MO/CN/RU 等禁区而被覆写脚本自动剔除出 Claude-Fixed 的节点；
/// 2) 当前策略组中按名称命中的禁区节点；
/// 3) 虽名称看似合规（如挂名台湾）但经深度实测真实出口落入禁区（如 HK）的落地禁区节点。
pub fn count_blocked_region_nodes(
    proxies: &HashMap<String, Value>,
    group_candidates: &[String],
    evaluated_nodes: &[NodeItem],
) -> usize {
    let mut blocked_names = std::collections::HashSet::<String>::new();

    for (name, info) in proxies {
        if name == "DIRECT" || name == "REJECT" || name == "COMPATIBLE" || name == "GLOBAL" {
            continue;
        }
        let node_type = info
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("Proxy");
        if matches!(
            node_type,
            "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Direct" | "Reject" | "Compatible" | "Pass" | "Relay"
        ) {
            continue;
        }
        if is_blocked_node_name(name) {
            blocked_names.insert(name.clone());
        }
    }

    for name in group_candidates {
        if name != "DIRECT" && name != "REJECT" && name != "COMPATIBLE" && is_blocked_node_name(name)
        {
            blocked_names.insert(name.clone());
        }
    }

    for n in evaluated_nodes {
        if n.claude_status == "blocked"
            || is_blocked_country(&n.region_code)
            || n.claude_label.contains("禁区")
        {
            blocked_names.insert(n.name.clone());
        }
    }

    blocked_names.len()
}

pub fn compute_node_score_weighted(
    delay_ms: Option<u32>,
    jitter_ms: f64,
    drop_rate_pct: f64,
    stability: f64,
) -> u32 {
    crate::protocol::calculate_node_quality_score(delay_ms, jitter_ms, drop_rate_pct, stability)
}

/// ND-01：精准禁用 Claude 主站/API 与客户端进程的 QUIC (UDP 443)，强制回落 TCP/TLS 1.3，根治中转 UDP 假断流与 TCP/UDP 双出口分裂
pub const QUIC_REJECT_RULES: &[&str] = &[
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.ai)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.org)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claudeusercontent.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,clau.de)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.gg)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,servd-anthropic-website.b-cdn.net)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,withpersona.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,persona.co)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,cowork-svc.exe)),REJECT",
];

/// 可选增强域的 QUIC (UDP 443) 禁用规则（随 `lock_cf_and_stripe_to_claude` 开关同步启用/移除）
pub const CF_STRIPE_OPTIONAL_QUIC_REJECT_RULES: &[&str] = &[
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,challenges.cloudflare.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,hcaptcha.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,hcaptcha.net)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripe.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripe.network)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,stripecdn.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,link.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,accounts.google.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,oauth2.googleapis.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,appleid.apple.com)),REJECT",
];

/// 判断一条 YAML 规则文本是否为本工具注入的 ND-01 Claude QUIC (UDP 443) 拦截规则（统一复用 `normalize_clash_rule_compact` 并兼容 REJECT-DROP）
pub fn is_guard_quic_reject_rule(rule_line: &str) -> bool {
    let compact = normalize_clash_rule_compact(rule_line);
    let compact_base = compact
        .strip_suffix(",rejectdrop")
        .or_else(|| compact.strip_suffix(",reject"));
    let Some(base) = compact_base else {
        return false;
    };
    crate::preflight::gpt_rules::is_gpt_quic_reject_rule_compact(base)
        || crate::preflight::agy_quic_rules::is_agy_quic_reject_rule_compact(base)
        || QUIC_REJECT_RULES
            .iter()
            .chain(CF_STRIPE_OPTIONAL_QUIC_REJECT_RULES.iter())
            .any(|&r| {
                let target = normalize_clash_rule_compact(r);
                target
                    .strip_suffix(",rejectdrop")
                    .or_else(|| target.strip_suffix(",reject"))
                    == Some(base)
            })
}

/// ND-05：规范化并校验用户从「未收录新域雷达」收编的自定义域名（防止注入非法逗号/空白、IP 或误拦官方核心域）
pub fn normalize_and_validate_custom_domain(raw: &str, action: &str) -> Result<String, String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();

    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return Err("域名格式无效（需包含有效主域与后缀，例如 example.com）".into());
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok()
        || trimmed == "localhost"
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".lan")
    {
        return Err("不支持将纯 IP 或局域网地址写入域名分流规则".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        || trimmed.contains("..")
    {
        return Err("域名包含非法字符，仅允许字母、数字、点与连字符".into());
    }
    if action.eq_ignore_ascii_case("reject") {
        let hits_core = CLAUDE_CORE_DOMAINS
            .iter()
            .chain(EXIT_PROBE_DOMAINS.iter())
            .any(|&d| trimmed == d || trimmed.ends_with(&format!(".{d}")));
        if hits_core || trimmed == "statsig.anthropic.com" {
            return Err(format!(
                "安全保护：禁止将官方核心域或出口探针域「{trimmed}」加入 REJECT 拦截列表"
            ));
        }
    }
    Ok(trimmed)
}

/// 第 3 层防回传：第三方纯遥测拦截域名单真源（与 Script.js、preflight、rollback 100% 共享；刻意不拦 statsig.anthropic.com）
pub const TELEMETRY_REJECT_DOMAINS: &[&str] = &[
    "sentry.io",
    "datadoghq.com",
    "browser-intake-datadoghq.com",
    "datadoghq.eu",
    "statsigapi.net",
    "statsig.com",
    "statsigcdn.com",
    "featureassets.org",
    "prodregistryv2.org",
    "intercom.io",
    "intercomcdn.com",
    "segment.io",
    "api.segment.com",
    "honeycomb.io",
];

/// Claude 官方核心全家桶 + KYC 核验域名（必须首命中锁死 Claude-Fixed）
pub const CLAUDE_CORE_DOMAINS: &[&str] = &[
    "anthropic.com",
    "anthropic.ai",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "anthropic.org",
    "clau.de",
    "claude.gg",
    "servd-anthropic-website.b-cdn.net",
    "withpersona.com",
    "persona.co",
];

/// 可选增强域：Cloudflare / hCaptcha 人机盾、Stripe 支付 & Google/Apple OAuth 登录同源（受守卫配置 lock_cf_and_stripe_to_claude 控制）
pub const CF_STRIPE_OPTIONAL_DOMAINS: &[&str] = &[
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "hcaptcha.net",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "link.com",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "appleid.apple.com",
];

/// 出口 IP 合规监测域名（必须首命中 Claude-Fixed 保证体检与 Claude 100% 同源）
pub const EXIT_PROBE_DOMAINS: &[&str] = &["ip-api.com", "ipapi.is", "ipinfo.io"];

/// 必须覆盖的进程级兜底目标（含 Cowork 后台服务，刻意不锁 node.exe）
pub const REQUIRED_CLAUDE_PROCESSES: &[&str] = &[
    "Claude.exe",
    "claude.exe",
    "chrome-native-host.exe",
    "cowork-svc.exe",
];

/// AGY (Google Antigravity) 客户端与语言服务进程（并入 Claude-Fixed，位于 Claude 核心规则之后）
pub const AGY_PROCESS_NAMES: &[&str] = &[
    "Antigravity.exe",
    "antigravity.exe",
    "agy.exe",
    "language_server.exe",
    "language_server_windows_x64.exe",
];

/// AGY 精准遥测拦截目标域（严格仅限 AGY 进程生效，绝不误伤浏览器正常 Google 服务与 Claude）
pub const AGY_TELEMETRY_DOMAINS: &[&str] = &[
    "play.googleapis.com",
    "csp.withgoogle.com",
    "businessaicode.googleapis.com",
];

/// P0-2 / P2-1 全仓唯一 AND 规则归一化原语：去空白、去连字符、转小写，
/// 兼容 Mihomo 运行态 `/rules` 无连字符序列化 `((DomainSuffix,sentry.io) && (ProcessName,Claude.exe))`
/// 与 YAML/Script.js 带连字符格式 `AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,Claude.exe)),REJECT`
pub fn normalize_clash_rule_compact(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// 判断单条规则是否属于本工具注入的第 3 层 Claude 第三方遥测拦截规则（同时兼容新版进程限定 AND 与旧版全局 DOMAIN-SUFFIX，免疫空白/大小写差异）
pub fn is_guard_claude_telemetry_reject_rule(rule: &str) -> bool {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return false;
    }
    let compact = normalize_clash_rule_compact(trimmed);
    let ends_reject = compact.ends_with(",reject") || compact.ends_with(",rejectdrop");
    if !ends_reject {
        return false;
    }
    if compact.starts_with("domainsuffix,") {
        return TELEMETRY_REJECT_DOMAINS.iter().any(|d| {
            let dc = normalize_clash_rule_compact(d);
            compact == format!("domainsuffix,{dc},reject")
                || compact == format!("domainsuffix,{dc},rejectdrop")
        });
    }
    if compact.starts_with("and,") {
        let has_claude_proc = REQUIRED_CLAUDE_PROCESSES
            .iter()
            .any(|p| compact.contains(&format!("(processname,{})", normalize_clash_rule_compact(p))));
        let has_tel_dom = TELEMETRY_REJECT_DOMAINS
            .iter()
            .any(|d| compact.contains(&format!("(domainsuffix,{})", normalize_clash_rule_compact(d))));
        return has_claude_proc && has_tel_dom;
    }
    false
}

/// 判断一条规则是否为本工具注入的 AGY 进程精准遥测 REJECT 规则（统一复用 `normalize_clash_rule_compact` 并兼容 REJECT-DROP）
pub fn is_guard_agy_telemetry_reject_rule(rule_line: &str) -> bool {
    let compact = normalize_clash_rule_compact(rule_line);
    let Some(base) = compact
        .strip_suffix(",rejectdrop")
        .or_else(|| compact.strip_suffix(",reject"))
    else {
        return false;
    };
    for &dom in AGY_TELEMETRY_DOMAINS {
        for &proc_name in AGY_PROCESS_NAMES {
            let expected = normalize_clash_rule_compact(&format!(
                "AND,((DOMAIN,{dom}),(PROCESS-NAME,{proc_name}))"
            ));
            if base == expected {
                return true;
            }
        }
    }
    false
}

/// Google 防漏直连覆写域（置顶走 Claude-Fixed，并清理原订阅中指向 DIRECT 的同名冲突规则）
pub const GOOGLE_ANTI_DIRECT_DOMAINS: &[&str] = &[
    "mtalk.google.com",
    "dl.google.com",
    "dl.l.google.com",
    "lens.l.google.com",
    "stun.l.google.com",
    "services.googleapis.cn",
    "googletraveladservices.com",
];

/// AGY / Google AI 核心域（并入 Claude-Fixed，位于 Claude 核心规则之后）
pub const AGY_GOOGLE_AI_DOMAINS: &[&str] = &[
    "antigravity.google",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
    "gemini.google.com",
    "ai.google.dev",
    "ai.dev",
    "deepmind.google",
    "deepmind.com",
];

/// Google 全系与 YouTube 核心域名（并入 Claude-Fixed）
pub const GOOGLE_ECOSYSTEM_DOMAINS: &[&str] = &[
    "google.com",
    "google.com.hk",
    "google.co.jp",
    "google.co.uk",
    "googleapis.com",
    "gstatic.com",
    "gstatic.cn",
    "googleusercontent.com",
    "ggpht.com",
    "ggpht.cn",
    "goog",
    "withgoogle.com",
    "g.cn",
    "g.co",
    "goo.gl",
    "1e100.net",
    "265.com",
    "gvt0.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "gvt5.com",
    "gvt6.com",
    "gvt9.com",
    "gvt10.com",
    "gmail.com",
    "googlemail.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "googlevideo.com",
    "chrome.com",
    "chromium.org",
    "android.com",
    "recaptcha.net",
    "blogger.com",
    "blogspot.com",
];

/// Google 云与开发者生态域名（并入 Claude-Fixed）
pub const GOOGLE_CLOUD_DEV_DOMAINS: &[&str] = &[
    "google.dev",
    "web.dev",
    "web.app",
    "run.app",
    "go.dev",
    "dart.dev",
    "flutter.dev",
    "pub.dev",
    "pkg.dev",
    "gcr.io",
    "firebase.com",
    "firebaseapp.com",
    "firebaseio.com",
    "cloudfunctions.net",
    "kaggle.com",
];

/// 若原订阅已配置 `dns.fallback-filter`，需确保包含的 Google 域名后缀（不凭空创建 fallback）
pub const GOOGLE_FALLBACK_FILTER_DOMAINS: &[&str] = &[
    "+.goog",
    "+.googleapis.com",
    "+.gstatic.com",
    "+.gstatic.cn",
];

/// 判断策略组名称是否属于系统保留组或独立业务/交易所/流媒体分流组（绝不允许作为订阅主代理组被自动同步切点）
pub fn is_isolated_non_primary_group_name(group_name: &str) -> bool {
    let trimmed = group_name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "global" | "direct" | "reject" | "reject-drop" | "compatible" | "pass" | "claude-fixed" | "google-fixed"
    ) {
        return true;
    }
    const ISOLATED_KEYWORDS: &[&str] = &[
        "binance",
        "币安",
        "okx",
        "欧易",
        "bybit",
        "bitget",
        "coinbase",
        "kraken",
        "huobi",
        "火币",
        "gate.io",
        "交易所",
        "exchange",
        "crypto",
        "netflix",
        "disney",
        "spotify",
        "bilibili",
        "哔哩哔哩",
        "youtube",
        "telegram",
        "apple",
        "steam",
        "openai",
        "chatgpt",
        "tiktok",
        "emby",
        "国内",
        "直连",
        "广告",
        "拦截",
        "fallback",
        "漏网之鱼",
        "故障转移",
        "自动选择",
    ];
    ISOLATED_KEYWORDS.iter().any(|kw| low.contains(kw))
}

/// 全仓唯一原语：从 Mihomo `/proxies` 中识别用户订阅的唯一主 Selector 策略组（排除系统组与交易所/流媒体独立分流组）
pub fn pick_primary_user_selector_group(
    proxies: &HashMap<String, Value>,
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for (name, v) in proxies {
        if is_isolated_non_primary_group_name(name) {
            continue;
        }
        let is_selector = v.get("type").and_then(|t| t.as_str()) == Some("Selector");
        let is_hidden = v.get("hidden").and_then(|h| h.as_bool()).unwrap_or(false);
        if !is_selector || is_hidden {
            continue;
        }
        let count = v
            .get("all")
            .and_then(|a| a.as_array())
            .map(|arr| arr.len())
            .unwrap_or(0);
        if count == 0 {
            continue;
        }
        if best.as_ref().map(|(c, _)| count > *c).unwrap_or(true) {
            best = Some((count, name.clone()));
        }
    }
    best.map(|(_, n)| n)
}

/// 解析一条 Clash/Mihomo 规则中「目标策略组」字段的字节范围（`(start, end)`，不含首尾空白），
/// 完整支持：
/// - 2 段式：`MATCH,Target`
/// - 常规规则：`TYPE,PAYLOAD,Target[,no-resolve|src|...]`
/// - 逻辑规则：`AND/OR/NOT,((...)),Target[,no-resolve|...]`
fn split_clash_rule_target_span(rule_line: &str) -> Option<(usize, usize)> {
    let bytes = rule_line.as_bytes();
    let mut top_commas: Vec<usize> = Vec::new();
    let mut depth: i32 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b',' if depth == 0 => top_commas.push(i),
            _ => {}
        }
    }
    if top_commas.is_empty() {
        return None;
    }
    let first_type = rule_line[..top_commas[0]].trim();
    let (seg_start, seg_end) = if first_type.eq_ignore_ascii_case("MATCH") {
        // MATCH,Target
        let start = top_commas[0] + 1;
        let end = top_commas.get(1).copied().unwrap_or(rule_line.len());
        (start, end)
    } else if top_commas.len() >= 2 {
        // TYPE,PAYLOAD,Target[,opts...] 以及 AND/OR/NOT,((...)),Target[,opts...]
        let start = top_commas[1] + 1;
        let end = top_commas.get(2).copied().unwrap_or(rule_line.len());
        (start, end)
    } else {
        return None;
    };
    let slice = &rule_line[seg_start..seg_end];
    let trimmed = slice.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lead = slice.len() - slice.trim_start().len();
    let actual_start = seg_start + lead;
    let actual_end = actual_start + trimmed.len();
    Some((actual_start, actual_end))
}

/// 全仓唯一原语：按 Mihomo 规则语法将指向 `from_group` 的规则目标精准改写为 `to_group`（保留 `,no-resolve` 等尾选项与前后空白）
pub fn rewrite_clash_rule_target_group(
    rule_line: &str,
    from_group: &str,
    to_group: &str,
) -> (String, bool) {
    let Some((s, e)) = split_clash_rule_target_span(rule_line) else {
        return (rule_line.to_string(), false);
    };
    if rule_line[s..e].eq_ignore_ascii_case(from_group.trim()) {
        let mut out = String::with_capacity(rule_line.len() + to_group.len());
        out.push_str(&rule_line[..s]);
        out.push_str(to_group);
        out.push_str(&rule_line[e..]);
        (out, true)
    } else {
        (rule_line.to_string(), false)
    }
}

/// 全仓唯一原语：判断一条 Mihomo 规则的目标策略组是否精确引用了 `group_name`
pub fn rule_references_group(rule_line: &str, group_name: &str) -> bool {
    split_clash_rule_target_span(rule_line)
        .map(|(s, e)| rule_line[s..e].eq_ignore_ascii_case(group_name.trim()))
        .unwrap_or(false)
}

/// 跨策略组双 IP 串线冲突项
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CrossGroupConflict {
    pub domain: String,
    pub matched_group: String,
    pub matched_node: String,
    pub claude_fixed_node: String,
    /// true 表示属于阻断级冲突（如 withpersona.com 或已开启 CF/Stripe 锁定开关时的串线）
    pub required: bool,
}

/// 运行态 Clash /rules 与策略组深度审计报告（消除旧脚本与机场规则截胡导致的“假绿灯”）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeRuleAuditReport {
    pub matched_claude_rule_count: usize,
    pub core_domains_missing: Vec<String>,
    pub core_domains_hijacked: Vec<(String, String)>,
    pub exit_probe_missing: Vec<String>,
    pub telemetry_escape_items: Vec<(String, String)>,
    pub missing_processes: Vec<String>,
    pub optional_cf_stripe_missing: Vec<String>,
    pub cross_group_conflicts: Vec<CrossGroupConflict>,
    pub find_process_mode_off: bool,
    pub dns_ipv6_enabled: bool,
    /// ND-01：缺失的 Claude QUIC (UDP 443) 禁用规则目标（如 anthropic.com / claude.ai）
    #[serde(default)]
    pub quic_block_missing: Vec<String>,
    /// v5 运行态审计：缺失的 AGY 遥测拦截或 Google/AGY 合组核心规则（杜绝 Script.js 已更新但运行态未热重载的假绿）
    #[serde(default)]
    pub v5_google_agy_missing: Vec<String>,
    /// 持久化 profiles/Script.js 版本漂移原因（防止运行态暂新但更新订阅后回退为漏洞旧脚本）
    #[serde(default)]
    pub script_drift_reason: Option<String>,
}

impl ClaudeRuleAuditReport {
    /// 是否存在核心硬阻断故障（核心域缺失/截胡或出口探针未同源）
    pub fn has_hard_core_failure(&self) -> bool {
        !self.core_domains_missing.is_empty()
            || !self.core_domains_hijacked.is_empty()
            || !self.exit_probe_missing.is_empty()
    }

    /// 是否存在任意需要通过「一键升级规则」解决的缺口（含遥测逃逸、QUIC 未禁用、桥接进程缺失、CF/Stripe 开关开启未同步、find-process-mode:off、dns.ipv6:true、必选跨组串线、v5 AGY/Google 运行态缺失、Script.js 漂移）
    pub fn has_required_upgrade_gap(&self) -> bool {
        self.has_hard_core_failure()
            || !self.telemetry_escape_items.is_empty()
            || !self.quic_block_missing.is_empty()
            || !self.missing_processes.is_empty()
            || !self.optional_cf_stripe_missing.is_empty()
            || !self.v5_google_agy_missing.is_empty()
            || self.cross_group_conflicts.iter().any(|c| c.required)
            || self.find_process_mode_off
            || self.dns_ipv6_enabled
            || self.script_drift_reason.is_some()
    }

    /// 仅非阻断的跨组双 IP 提醒（当用户关闭 CF/Stripe 同步锁但主组与 Claude-Fixed 选不同节点时）
    pub fn advisory_cross_group_conflicts(&self) -> Vec<&CrossGroupConflict> {
        self.cross_group_conflicts
            .iter()
            .filter(|c| !c.required)
            .collect()
    }

    /// 面向控制台/账户审计槽位 12 的紧凑缺口摘要清单
    pub fn required_gap_messages(&self) -> Vec<String> {
        let mut msgs = Vec::new();
        if !self.core_domains_hijacked.is_empty() {
            let preview: Vec<String> = self
                .core_domains_hijacked
                .iter()
                .take(3)
                .map(|(d, p)| format!("{d} 被「{p}」截胡"))
                .collect();
            msgs.push(format!("核心域被上游规则截胡（{}）", preview.join("、")));
        }
        if !self.core_domains_missing.is_empty() {
            let preview: Vec<&str> = self
                .core_domains_missing
                .iter()
                .take(3)
                .map(String::as_str)
                .collect();
            let extra = if self.core_domains_missing.len() > 3 {
                format!(" 等 {} 项", self.core_domains_missing.len())
            } else {
                String::new()
            };
            msgs.push(format!("缺失 Claude/KYC 分流域（{}{extra}）", preview.join("、")));
        }
        if !self.exit_probe_missing.is_empty() {
            msgs.push(format!(
                "出口探针域未锁死至 Claude-Fixed（{}）",
                self.exit_probe_missing.join("、")
            ));
        }
        if !self.telemetry_escape_items.is_empty() {
            let preview: Vec<String> = self
                .telemetry_escape_items
                .iter()
                .take(2)
                .map(|(d, p)| format!("{d} → {p}"))
                .collect();
            let extra = if self.telemetry_escape_items.len() > 2 {
                format!(" 等 {} 项", self.telemetry_escape_items.len())
            } else {
                String::new()
            };
            msgs.push(format!("第三方遥测逃逸（{}{extra}）", preview.join("、")));
        }
        let req_conflicts: Vec<&CrossGroupConflict> = self
            .cross_group_conflicts
            .iter()
            .filter(|c| c.required)
            .collect();
        if !req_conflicts.is_empty() {
            let preview: Vec<String> = req_conflicts
                .iter()
                .take(2)
                .map(|c| {
                    format!(
                        "{} 走「{} → {}」≠ Claude-Fixed「{}」",
                        c.domain, c.matched_group, c.matched_node, c.claude_fixed_node
                    )
                })
                .collect();
            msgs.push(format!("跨组双 IP 串线（{}）", preview.join("；")));
        } else if !self.optional_cf_stripe_missing.is_empty() {
            msgs.push(format!(
                "CF 盾/Stripe 尚未锁入 Claude-Fixed（{}）",
                self.optional_cf_stripe_missing.join("、")
            ));
        }
        if !self.missing_processes.is_empty() {
            msgs.push(format!(
                "缺少进程级兜底（{}）",
                self.missing_processes.join("、")
            ));
        }
        if !self.quic_block_missing.is_empty() {
            msgs.push(format!(
                "未禁用 QUIC UDP 443（{}，易触发 UDP 断流与双出口分裂）",
                self.quic_block_missing.join("、")
            ));
        }
        if !self.v5_google_agy_missing.is_empty() {
            msgs.push(format!(
                "运行态缺失 v5 Google/AGY 合组或遥测拦截规则（{}）",
                self.v5_google_agy_missing.join("、")
            ));
        }
        if self.find_process_mode_off {
            msgs.push("Mihomo find-process-mode=off 导致进程规则失效".into());
        }
        if self.dns_ipv6_enabled {
            msgs.push("Mihomo dns.ipv6=true 存在 DNS 侧 IPv6 泄漏".into());
        }
        if let Some(ref reason) = self.script_drift_reason {
            msgs.push(reason.clone());
        }
        msgs
    }
}

/// 标准化规则类型（兼容 Mihomo `/rules` 的 `DomainSuffix` 与 YAML 风格的 `DOMAIN-SUFFIX`）
fn normalize_rule_type(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// 匹配 Mihomo `DOMAIN-WILDCARD` 表达式（支持 `+` / `*` 通配前缀或子域段）
pub(crate) fn match_domain_wildcard(pattern: &str, domain: &str) -> bool {
    if pattern.is_empty() || domain.is_empty() {
        return false;
    }
    if pattern == "*" || pattern == "+" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix("+.") {
        return domain == rest || domain.ends_with(&format!(".{rest}"));
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        return domain.ends_with(&format!(".{rest}"))
            && !domain[..domain.len().saturating_sub(rest.len() + 1)].contains('.');
    }
    let mut re_str = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re_str.push_str("[^.]*"),
            '+' => re_str.push_str(".*"),
            '.' => re_str.push_str(r"\."),
            c if c.is_ascii_alphanumeric() || c == '-' => re_str.push(c),
            _ => {
                re_str.push('\\');
                re_str.push(ch);
            }
        }
    }
    re_str.push('$');
    Regex::new(&re_str).map(|re| re.is_match(domain)).unwrap_or(false)
}

/// 检测 `GEOSITE` / `RULE-SET` 是否可能截胡给定目标域（TUN-01：`RULE-SET` 采用 Fail-Closed 白名单，彻底堵死自定义名称规则集前置截胡盲区）
fn opaque_ruleset_may_hijack_domain(rtype: &str, payload: &str, target: &str) -> bool {
    if !matches!(rtype, "geosite" | "ruleset") || payload.is_empty() {
        return false;
    }
    // 外部不可见内容的 `RULE-SET`（引用 rule-providers）：除明确纯局域网/国内 IP/纯广告集外，排在 Claude-Fixed 前的一律视为潜在截胡！
    if rtype == "ruleset" {
        let safe_local_or_cn_only = matches!(
            payload,
            "private"
                | "lan"
                | "local"
                | "lancidr"
                | "cncidr"
                | "chinaip"
                | "chinadomain"
                | "cn"
                | "china"
                | "reject"
                | "advertising"
                | "ad"
                | "ads"
                | "hijacking"
                | "icloud"
                | "telegramcidr"
                | "bilibili"
                | "netease"
                | "wechat"
        );
        return !safe_local_or_cn_only;
    }
    let is_claude_eco = target.contains("claude") || target.contains("anthropic") || target == "clau.de";
    let is_stripe_or_cf = target.contains("stripe") || target.contains("cloudflare") || target.contains("hcaptcha") || target == "link.com";
    let is_oauth = target.contains("google") || target.contains("appleid");
    let is_kyc = target.contains("persona");
    if is_claude_eco {
        return payload.contains("anthropic")
            || payload.contains("claude")
            || payload.contains("category-ai")
            || payload.contains("ai-chat")
            || payload.contains("ai_chat")
            || payload.contains("openai")
            || payload == "ai"
            || payload.starts_with("ai-")
            || payload.starts_with("ai_")
            || payload.ends_with("-ai")
            || payload.ends_with("_ai")
            || payload.contains("geolocation-!cn")
            || payload == "proxy"
            || payload == "gfw"
            || payload == "global"
            || payload == "overseas";
    }
    if is_stripe_or_cf {
        return payload.contains("cloudflare")
            || payload.contains("stripe")
            || payload.contains("hcaptcha")
            || payload.contains("geolocation-!cn");
    }
    if is_oauth {
        return payload.contains("google")
            || payload.contains("apple")
            || payload.contains("geolocation-!cn");
    }
    if is_kyc {
        return payload.contains("persona") || payload.contains("geolocation-!cn");
    }
    false
}

fn match_domain_regex_fail_closed(pattern_raw: &str, target_lower: &str) -> bool {
    !pattern_raw.is_empty()
        && regex::RegexBuilder::new(pattern_raw)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .build()
            .map(|re| re.is_match(target_lower))
            .unwrap_or(true)
}

/// 模拟 Mihomo 自上而下首命中规则匹配（返回首个命中的代理/策略组名称，兼容 WILDCARD / REGEX / GEOSITE / RULE-SET 截胡审计）
pub fn resolve_first_matching_rule_proxy(rules: &[Value], domain: &str) -> Option<String> {
    let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() {
        return None;
    }
    for r in rules {
        let rtype = normalize_rule_type(r.get("type").and_then(|v| v.as_str()).unwrap_or(""));
        let payload_raw = r.get("payload").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload = payload_raw.trim_end_matches('.').to_ascii_lowercase();
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("").trim();
        if proxy.is_empty() {
            continue;
        }
        let matched = match rtype.as_str() {
            "domain" => !payload.is_empty() && target == payload,
            "domainsuffix" => {
                !payload.is_empty()
                    && (target == payload || target.ends_with(&format!(".{payload}")))
            }
            "domainkeyword" => !payload.is_empty() && target.contains(&payload),
            "domainwildcard" => match_domain_wildcard(&payload, &target),
            "domainregex" => match_domain_regex_fail_closed(payload_raw, &target),
            "geosite" | "ruleset" => {
                // 仅当排在前面的集合可能截胡且目标组不是 Claude-Fixed 时判定为首命中截胡
                proxy != "Claude-Fixed" && opaque_ruleset_may_hijack_domain(&rtype, &payload, &target)
            }
            "and" => {
                // 跳过纯 UDP 443 的 QUIC REJECT 规则与限定特定进程的遥测规则（不影响常规 TCP 路由）
                // P0-2：使用 normalize_clash_rule_compact 兼容 Mihomo 运行态无连字符序列化 `ProcessName` / `DomainSuffix`
                let compact = normalize_clash_rule_compact(&payload);
                let is_quic_udp_443 =
                    compact.contains("udp") && compact.contains("443") && is_reject_proxy(proxy);
                let is_process_scoped = compact.contains("processname,");
                if is_quic_udp_443 || is_process_scoped {
                    false
                } else {
                    let target_c = normalize_clash_rule_compact(&target);
                    compact.contains(&format!("domainsuffix,{target_c}"))
                        || compact.contains(&format!("domain,{target_c}"))
                }
            }
            "match" => true,
            _ => false,
        };
        if matched {
            return Some(proxy.to_string());
        }
    }
    None
}

/// 针对单个指定 Claude 进程模拟自上而下首命中代理组（P0-2：兼容 Mihomo 运行态无连字符 `((DomainSuffix,x) && (ProcessName,y))` 与带连字符格式，并排除纯 UDP 443 QUIC 规则）
fn resolve_first_matching_rule_proxy_for_claude_proc(
    rules: &[Value],
    domain: &str,
    proc_name: &str,
) -> Option<String> {
    let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let target_c = normalize_clash_rule_compact(&target);
    let proc_c = normalize_clash_rule_compact(proc_name);
    for r in rules {
        let rtype = normalize_rule_type(r.get("type").and_then(|v| v.as_str()).unwrap_or(""));
        let payload_raw = r.get("payload").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload = payload_raw.trim_end_matches('.').to_ascii_lowercase();
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("").trim();
        if proxy.is_empty() {
            continue;
        }
        let matched = match rtype.as_str() {
            "domain" => payload == target,
            "domainsuffix" => {
                !payload.is_empty()
                    && (target == payload || target.ends_with(&format!(".{payload}")))
            }
            "domainkeyword" => !payload.is_empty() && target.contains(&payload),
            "domainwildcard" => match_domain_wildcard(&payload, &target),
            "domainregex" => match_domain_regex_fail_closed(payload_raw, &target),
            "and" => {
                let compact = normalize_clash_rule_compact(&payload);
                // 排除纯 UDP 443 QUIC 规则，避免误把仅禁 UDP 443 的规则当成全协议遥测拦截
                let is_quic_udp_443 = compact.contains("udp") && compact.contains("443");
                if is_quic_udp_443 {
                    false
                } else {
                    let dom_hit = compact.contains(&format!("domainsuffix,{target_c})"))
                        || compact.contains(&format!("domain,{target_c})"));
                    let proc_hit = compact.contains(&format!("processname,{proc_c})"));
                    dom_hit && proc_hit
                }
            }
            "geosite" | "ruleset" => {
                opaque_ruleset_may_hijack_domain(&rtype, &payload, &target)
            }
            "match" => true,
            _ => false,
        };
        if matched {
            return Some(proxy.to_string());
        }
    }
    None
}

/// 递归解包 Mihomo 策略组链，获得当前实际落地节点名称（最多 8 层 + `visited` 判环；遇环、`all`-only 聚合组与超深组 Fail-Closed 返回空串）
pub fn resolve_final_proxy_node(proxies: &HashMap<String, Value>, target: &str) -> String {
    let mut cur = target.trim().to_string();
    let mut visited = std::collections::HashSet::with_capacity(8);
    for _ in 0..8 {
        if cur.is_empty()
            || matches!(
                cur.to_ascii_uppercase().as_str(),
                "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
            )
        {
            return cur;
        }
        if !visited.insert(cur.clone()) {
            return String::new();
        }
        let Some(entry) = proxies.get(&cur) else {
            return cur;
        };
        let has_all = entry.get("all").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty());
        let Some(next) = entry.get("now").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
            return if has_all { String::new() } else { cur };
        };
        if next == cur {
            return if has_all { String::new() } else { cur };
        }
        if visited.contains(next) {
            return String::new();
        }
        cur = next.to_string();
    }
    if proxies.get(&cur).is_some_and(|e| e.get("all").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty())) {
        String::new()
    } else {
        cur
    }
}

fn is_reject_proxy(proxy: &str) -> bool {
    proxy.eq_ignore_ascii_case("REJECT") || proxy.eq_ignore_ascii_case("REJECT-DROP")
}

/// 深度审计运行态 Mihomo `/rules`、`/proxies` 与 `/configs`（自上而下首命中 + 跨组双 IP 冲突检测）
pub fn audit_claude_rules(
    rules: &[Value],
    proxies: Option<&HashMap<String, Value>>,
    mihomo_cfg: Option<&MihomoConfigs>,
    lock_cf_and_stripe: bool,
) -> ClaudeRuleAuditReport {
    let mut report = ClaudeRuleAuditReport {
        find_process_mode_off: mihomo_cfg.and_then(|c| c.find_process_mode.as_deref()).is_some_and(|m| m.eq_ignore_ascii_case("off")),
        dns_ipv6_enabled: mihomo_cfg.and_then(|c| c.dns_ipv6).unwrap_or(false),
        ..Default::default()
    };

    let mut has_claude_rule_for_payload = std::collections::HashSet::<String>::new();
    let mut covered_processes = std::collections::HashSet::<String>::new();
    for r in rules {
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload = r.get("payload").and_then(|v| v.as_str()).unwrap_or("").trim();
        let rtype = normalize_rule_type(r.get("type").and_then(|v| v.as_str()).unwrap_or(""));
        if proxy == "Claude-Fixed" {
            report.matched_claude_rule_count += 1;
            if !payload.is_empty() {
                has_claude_rule_for_payload.insert(payload.to_ascii_lowercase());
            }
            if matches!(rtype.as_str(), "process" | "processname") && !payload.is_empty() {
                covered_processes.insert(payload.to_ascii_lowercase());
            }
        }
    }

    let claude_fixed_node = proxies
        .map(|pm| resolve_final_proxy_node(pm, "Claude-Fixed"))
        .unwrap_or_default();

    // 1. 校验核心官方域 + KYC 核验域首命中必须为 Claude-Fixed
    for &domain in CLAUDE_CORE_DOMAINS {
        let first = resolve_first_matching_rule_proxy(rules, domain);
        if first.as_deref() != Some("Claude-Fixed") {
            let lower = domain.to_ascii_lowercase();
            let exists_later = has_claude_rule_for_payload.contains(&lower);
            if exists_later {
                report.core_domains_hijacked.push((
                    domain.to_string(),
                    first.clone().unwrap_or_else(|| "未命中".into()),
                ));
            } else {
                report.core_domains_missing.push(domain.to_string());
            }
            if let (Some(pm), Some(matched_group)) = (proxies, first.as_deref()) {
                if !is_reject_proxy(matched_group) && !claude_fixed_node.is_empty() {
                    let matched_node = resolve_final_proxy_node(pm, matched_group);
                    if !matched_node.is_empty() && matched_node != claude_fixed_node {
                        report.cross_group_conflicts.push(CrossGroupConflict {
                            domain: domain.to_string(),
                            matched_group: matched_group.to_string(),
                            matched_node,
                            claude_fixed_node: claude_fixed_node.clone(),
                            required: true,
                        });
                    }
                }
            }
        }
    }

    // 2. 校验出口 IP 监测域首命中必须为 Claude-Fixed
    for &domain in EXIT_PROBE_DOMAINS {
        if resolve_first_matching_rule_proxy(rules, domain).as_deref() != Some("Claude-Fixed") {
            report.exit_probe_missing.push(domain.to_string());
        }
    }

    // 3. 校验第 3 层第三方遥测域对全部必需 Claude 进程首命中均必须为 REJECT（P0-2：支持 Mihomo 无连字符 AND 序列化，且缺任一必需进程均检出逃逸）
    for &domain in TELEMETRY_REJECT_DOMAINS {
        let mut escaped_proxy: Option<String> = None;
        for &proc_name in REQUIRED_CLAUDE_PROCESSES {
            let first = resolve_first_matching_rule_proxy_for_claude_proc(rules, domain, proc_name);
            if !first.as_deref().map(is_reject_proxy).unwrap_or(false) {
                escaped_proxy = Some(first.unwrap_or_else(|| "未拦截(放行)".into()));
                break;
            }
        }
        if let Some(proxy_desc) = escaped_proxy {
            report.telemetry_escape_items.push((domain.to_string(), proxy_desc));
        }
    }

    // 4. 校验可选 CF 人机盾 & Stripe 支付域：
    //    - 开关开启：必须首命中 Claude-Fixed（否则报缺口 + 跨组冲突阻断）；
    //    - 开关关闭：不强制写入规则，但若实际命中组落地节点 ≠ Claude-Fixed 节点，记录为非阻断跨组冲突提醒。
    for &domain in CF_STRIPE_OPTIONAL_DOMAINS {
        let first = resolve_first_matching_rule_proxy(rules, domain);
        if first.as_deref() != Some("Claude-Fixed") {
            if lock_cf_and_stripe {
                report.optional_cf_stripe_missing.push(domain.to_string());
            }
            if let (Some(pm), Some(matched_group)) = (proxies, first.as_deref()) {
                if !is_reject_proxy(matched_group) && !claude_fixed_node.is_empty() {
                    let matched_node = resolve_final_proxy_node(pm, matched_group);
                    if !matched_node.is_empty() && matched_node != claude_fixed_node {
                        report.cross_group_conflicts.push(CrossGroupConflict {
                            domain: domain.to_string(),
                            matched_group: matched_group.to_string(),
                            matched_node,
                            claude_fixed_node: claude_fixed_node.clone(),
                            required: lock_cf_and_stripe,
                        });
                    }
                }
            }
        }
    }

    // 5. 校验进程级兜底规则（Claude.exe / claude.exe / chrome-native-host.exe）
    for &proc_name in REQUIRED_CLAUDE_PROCESSES {
        if !covered_processes.contains(&proc_name.to_ascii_lowercase()) {
            report.missing_processes.push(proc_name.to_string());
        }
    }

    // 6. RT-P1-4：Claude 核心域 QUIC (UDP 443) 禁用规则审计彻底复用 `quic_audit::has_ordered_domain_quic_reject`（消除松散 contains 与 Fail-Open 正则）
    for &quic_domain in &["anthropic.com", "claude.ai", "withpersona.com"] {
        if !quic_audit::has_ordered_domain_quic_reject(rules, quic_domain) {
            report.quic_block_missing.push(quic_domain.to_string());
        }
    }

    // 7. v5 运行态核验：确认 AGY 精准遥测拦截、Google/AGY 关键域及全部 AGY QUIC 核心域在运行态 /rules 已实际热重载生效
    for &v5_domain in &["antigravity.google", "lens.l.google.com"] {
        if resolve_first_matching_rule_proxy(rules, v5_domain).as_deref() != Some("Claude-Fixed") {
            report.v5_google_agy_missing.push(v5_domain.to_string());
        }
    }
    let has_agy_tel_reject = rules.iter().any(|r| {
        let rtype = normalize_rule_type(r.get("type").and_then(|v| v.as_str()).unwrap_or(""));
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("").trim();
        let payload_low = r.get("payload").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        rtype == "and" && is_reject_proxy(proxy) && payload_low.contains("play.googleapis.com") && payload_low.contains("antigravity.exe")
    });
    if !has_agy_tel_reject {
        report.v5_google_agy_missing.push("AGY 遥测拦截(play.googleapis.com)".into());
    }
    for &agy_quic_domain in quic_audit::AGY_QUIC_CORE_DOMAINS {
        if !quic_audit::has_ordered_domain_quic_reject(rules, agy_quic_domain) {
            report.v5_google_agy_missing.push(format!("AGY QUIC 禁用({agy_quic_domain} UDP 443)"));
        }
    }

    report
}

/// 校验规则表中是否包含 Claude 核心域名指向 Claude-Fixed（保留兼容旧调用/单测）
pub fn verify_claude_rules(rules: &[Value]) -> (bool, usize) {
    let required = ["anthropic.com", "claude.ai"];
    let mut matched_count = 0usize;
    let mut hit_required = [false; 2];

    for r in rules {
        let payload = r.get("payload").and_then(|v| v.as_str()).unwrap_or("");
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("");
        if proxy == "Claude-Fixed" {
            matched_count += 1;
            for (idx, domain) in required.iter().enumerate() {
                if payload.eq_ignore_ascii_case(domain) {
                    hit_required[idx] = true;
                }
            }
        }
    }

    (hit_required.iter().all(|&x| x), matched_count)
}

/// 校验规则表中是否已包含出口 IP 监测域名（ip-api.com 等）指向 Claude-Fixed（保留兼容旧调用/单测）
pub fn verify_exit_probe_rules(rules: &[Value]) -> bool {
    rules.iter().any(|r| {
        let payload = r.get("payload").and_then(|v| v.as_str()).unwrap_or("");
        let proxy = r.get("proxy").and_then(|v| v.as_str()).unwrap_or("");
        proxy == "Claude-Fixed"
            && (payload.eq_ignore_ascii_case("ip-api.com")
                || payload.eq_ignore_ascii_case("ipapi.is")
                || payload.eq_ignore_ascii_case("ipinfo.io"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_region_filter_catches_hk_cn_ru_and_allows_us_jp() {
        assert!(is_blocked_node_name("HK-Edge-03"));
        assert!(is_blocked_node_name("香港 01 IPLC"));
        assert!(is_blocked_node_name("RU-Moscow-01"));
        assert!(is_blocked_node_name("Macau-Direct"));
        assert!(!is_blocked_node_name("US-LA-Static-01"));
        assert!(!is_blocked_node_name("JP-Tokyo-02"));
        assert!(!is_blocked_node_name("SG-Node-04"));
        assert!(!is_blocked_node_name("🇦🇺澳大利亚|原生"));
        assert!(is_blocked_country("hk"));
        assert!(!is_blocked_country("US"));
    }

    #[test]
    fn v047_carrier_prefix_overseas_nodes_allowed_while_hard_blocked_and_mainland_still_rejected() {
        // 国内运营商入口 + 明确海外合规落地：应安全放行（不再误杀）
        assert!(!is_blocked_node_name("🇸🇬中国移动|广电专用 新加坡|流媒体AI"));
        assert!(!is_blocked_node_name("🇺🇸中国移动|广电专用 美国|流媒体AI"));
        assert!(!is_blocked_node_name("中国联通 🇯🇵日本01"));
        assert!(!is_blocked_node_name("中国电信-US-原生"));
        assert!(!is_blocked_node_name("🇨🇳台湾1|流媒体AI"));

        // 硬禁区（香港/澳门/回国/中国大陆）与无海外落地标识的纯国内运营商名：必须严格拦截
        assert!(is_blocked_node_name("🇭🇰香港1|流媒体AI"));
        assert!(is_blocked_node_name("中国移动 香港01"));
        assert!(is_blocked_node_name("中国电信 回国专线"));
        assert!(is_blocked_node_name("中国大陆 CN01"));
        assert!(is_blocked_node_name("中国移动01"));
        assert!(is_blocked_node_name("中国联通直连"));
    }

    #[test]
    fn parses_standard_and_chunked_http_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\r\n";
        let (status, body) = parse_http_response(plain).unwrap();
        assert_eq!(status, 200);
        assert!(body.contains("{\"ok\":true}"));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (status2, body2) = parse_http_response(chunked).unwrap();
        assert_eq!(status2, 200);
        assert_eq!(body2, "hello world");
    }

    #[test]
    fn verifies_claude_rules_targeting_fixed_group() {
        let rules = vec![
            serde_json::json!({"type": "DomainSuffix", "payload": "anthropic.com", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "Process", "payload": "Claude.exe", "proxy": "Claude-Fixed"}),
        ];
        let (ok, count) = verify_claude_rules(&rules);
        assert!(ok);
        assert_eq!(count, 3);
    }

    #[test]
    fn classifies_dual_ai_claude_and_gemini_probe_responses() {
        assert_eq!(
            classify_gemini_probe_response(200, "https://aistudio.google.com/welcome", "<html>AI Studio</html>"),
            ("ok", "AGY 连通")
        );
        assert_eq!(
            classify_gemini_probe_response(400, "https://generativelanguage.googleapis.com/v1beta/models", r#"{"error":{"details":[{"reason":"API_KEY_INVALID"}]}}"#),
            ("ok", "AGY 连通")
        );
        assert_eq!(
            classify_gemini_probe_response(400, "https://generativelanguage.googleapis.com/v1beta/models", r#"{"error":{"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}"#),
            ("restricted", "AGY 限区")
        );
        assert_eq!(
            classify_gemini_probe_response(302, "https://www.google.com.hk/?gws_rd=ssl", ""),
            ("cn_redirect", "AGY 限区")
        );
        // P2 #6：空响应体 HTTP 200 与 generativelanguage 非预期响应体绝不假绿为 AGY 连通
        assert_eq!(
            classify_gemini_probe_response(200, "https://generativelanguage.googleapis.com/v1beta/models", ""),
            ("unknown", "AGY 待测")
        );
        assert_eq!(
            classify_gemini_probe_response(200, "https://generativelanguage.googleapis.com/v1beta/models", "<html>portal</html>"),
            ("unknown", "AGY 待测")
        );
        assert_eq!(
            classify_gemini_probe_response(200, "https://aistudio.google.com/welcome", "   "),
            ("unknown", "AGY 待测")
        );
        assert_eq!(
            classify_gemini_probe_response(200, "https://generativelanguage.googleapis.com/v1beta/models", r#"{"models":[]}"#),
            ("ok", "AGY 连通")
        );
        assert_eq!(
            classify_claude_probe_response(401, r#"{"type":"error","error":{"type":"authentication_error"}}"#),
            ("ok", "Claude ✓", false)
        );
        assert_eq!(
            classify_claude_probe_response(403, "Attention Required! Cloudflare CF-Ray"),
            ("cf_403", "Claude 拉黑", true)
        );
        assert!(is_claude_web_cf_challenge(403, "challenge", ""));
        assert!(is_claude_web_cf_challenge(403, "", "<title>Just a moment...</title>"));
        assert!(!is_claude_web_cf_challenge(200, "", "<html>Claude Login</html>"));

        let now = 1_763_900_000i64;
        let hist = vec![
            (now - 90_000, "JP:1.1.xx.xx".to_string()),
            (now - 3600, "JP:2.2.xx.xx".to_string()),
            (now - 1800, "JP:3.3.xx.xx".to_string()),
            (now - 600, "JP:3.3.xx.xx".to_string()),
            (now - 100, "JP:4.4.xx.xx".to_string()),
        ];
        assert_eq!(count_24h_landing_drifts(&hist, now), 2);
        assert_eq!(compute_real_jitter_ms(&[80, 90, 82]), Some(9));
    }

    #[tokio::test]
    #[ignore = "真机全量无感双平台节点测速实测"]
    async fn live_full_node_report_probe() {
        let t0 = Instant::now();
        let rep = build_node_report_with_options(true).await;
        println!(
            "=== LIVE NODE REPORT ({}ms): connected={} group={} current={} total={} valid={} blocked={} ===",
            t0.elapsed().as_millis(),
            rep.connected,
            rep.group_name,
            rep.current_node,
            rep.total_raw_nodes,
            rep.nodes.len(),
            rep.filtered_blocked_count
        );
        for n in &rep.nodes {
            println!(
                "  [{}] {} | {} | {} | {} | delay={:?}ms | score={} ({})",
                if n.is_current { "CUR" } else { "ALT" },
                n.name,
                n.claude_label,
                n.gemini_label,
                n.asn_short,
                n.delay_ms,
                n.score,
                n.recommendation
            );
        }
        assert!(rep.connected);
        assert!(!rep.nodes.is_empty());
        // 确认不再出现“未测假绿灯”：所有 Claude 可达节点（排除真实超时断流节点）均应有完整 AGY 探测结果，且当前节点绝非待测
        let cur_node = rep.nodes.iter().find(|n| n.is_current).expect("must have current node");
        assert!(
            !cur_node.gemini_label.contains("待测"),
            "current node should have real AGY probe result: {}",
            cur_node.gemini_label
        );
        let probed_count = rep.nodes.iter().filter(|n| !n.gemini_label.contains("待测")).count();
        assert!(probed_count > 0, "at least one node should have real dual-AI probe results");
    }

    #[test]
    fn drift_glitch_filter_rejects_cross_country_bleed_and_preserves_real_same_country_drift() {
        let mut map: HashMap<String, NodeStabilityRecord> = HashMap::new();
        map.insert(
            "🇦🇺澳大利亚|原生".to_string(),
            NodeStabilityRecord {
                rtt_samples: vec![200],
                probe_total: 3,
                probe_failures: 0,
                recent_outcomes: Vec::new(),
                landing_history: vec![
                    (1000, "AU:172.105.xx.xx".into()),
                    (1100, "KR:3.36.xx.xx".into()),
                    (1200, "AU:172.105.xx.xx".into()),
                    (1300, "KR:3.36.xx.xx".into()),
                    (1400, "AU:172.105.xx.xx".into()),
                ],
                ..Default::default()
            },
        );
        // 清洗后 AU 仅剩同国 AU 记录，假漂移归零
        assert!(sanitize_stability_map(&mut map));
        let au = map.get("🇦🇺澳大利亚|原生").unwrap();
        assert_eq!(count_24h_landing_drifts(&au.landing_history, 1500), 0);

        // 实时探测再遇跨国毛刺 KR → 拦截为 glitch
        assert!(is_cross_country_glitch("🇦🇺澳大利亚|原生", "KR", &au.landing_history));
        // 同国 AU 换新 IP → 绝不拦截，仍视为真实漂移
        assert!(!is_cross_country_glitch("🇦🇺澳大利亚|原生", "AU", &au.landing_history));
        let real_drift_history = vec![
            (1000, "AU:172.105.xx.xx".into()),
            (1500, "AU:45.76.xx.xx".into()),
        ];
        assert_eq!(count_24h_landing_drifts(&real_drift_history, 1600), 1);
    }

    #[test]
    fn t042_parses_clash_config_dir_from_mihomo_cmdline() {
        let lines = vec![
            r#""C:\Portable\ClashVerge\verge-mihomo.exe" -d "D:\My Tools\ClashData\.config\PORTABLE" -f "D:\My Tools\ClashData\clash-verge.yaml""#.to_string(),
        ];
        let parsed = parse_clash_config_dir_from_cmdlines(&lines).unwrap();
        assert_eq!(parsed, PathBuf::from(r"D:\My Tools\ClashData\.config\PORTABLE"));
    }

    #[test]
    fn batch1_p0_clash_verge_config_dir_never_panics_on_cold_boot_and_caches() {
        // 连续调用两次，覆盖首次初始化与缓存命中分支，确保绝不触发 Instant 减法 Panic
        let first = clash_verge_config_dir();
        let second = clash_verge_config_dir();
        assert_eq!(first, second);
    }

    #[test]
    fn v027_rejects_clash_verge_service_sandbox_as_config_dir() {
        let sandbox = PathBuf::from(
            r"C:\ProgramData\clash-verge-service\users\66b64146261caec4e13cfb7f76e58232ba78a886800d00e4b1b6a57caf845b19\runtime",
        );
        assert!(!is_valid_clash_verge_config_dir(&sandbox));
    }

    #[test]
    fn counts_both_subscription_name_blocked_and_measured_landing_blocked_nodes_without_double_count() {
        let mut proxies: HashMap<String, Value> = HashMap::new();
        // 订阅中被 Script.js 提前踢出 Claude-Fixed 的 2 个真实香港节点
        proxies.insert("🇭🇰香港1".into(), serde_json::json!({ "type": "Vless" }));
        proxies.insert("🇭🇰香港2".into(), serde_json::json!({ "type": "Vless" }));
        // 策略组本身不应被计入节点数
        proxies.insert("香港自动选择".into(), serde_json::json!({ "type": "URLTest" }));
        proxies.insert("🇺🇸美国2|流媒体AI".into(), serde_json::json!({ "type": "Vless" }));
        proxies.insert("🇨🇳台湾1|流媒体AI".into(), serde_json::json!({ "type": "AnyTLS" }));

        let group_candidates = vec!["🇺🇸美国2|流媒体AI".to_string(), "🇨🇳台湾1|流媒体AI".to_string()];
        let evaluated = vec![
            NodeItem {
                name: "🇺🇸美国2|流媒体AI".into(),
                region_code: "US".into(),
                region_label: "美国 · Vless".into(),
                node_type: "Vless".into(),
                delay_ms: Some(142),
                jitter_ms: 5,
                drop_rate_pct: 0.0,
                blocked: false,
                is_current: true,
                score: 98,
                recommendation: "推荐主节点".into(),
                asn_purity: "ISP 住宅".into(),
                asn_short: "ISP 住宅".into(),
                anthropic_probe: "Claude ✓".into(),
                cf_blocked: false,
                claude_status: "ok".into(),
                claude_label: "Claude ✓".into(),
                gemini_status: "ok".into(),
                gemini_label: "AGY ✓".into(),
                dual_ai_ok: true,
                drift_count_24h: 0,
                risk_level: "isp".into(),
                risk_detail: "无代理标记".into(),
                web_cf_challenge: false,
                claude_probe_detail: String::new(),
                multi_ip_pool: false,
                multi_ip_sample_count: 1,
                ipv6_leak_risk: false,
                ipv6_leak_detail: String::new(),
                masked_ip: "140.235.xx.xx".into(),
                base_score: 88,
                ip_delta: 5,
                attr_delta: 3,
                plat_delta: 2,
                ..Default::default()
            },
            NodeItem {
                name: "🇨🇳台湾1|流媒体AI".into(),
                region_code: "HK".into(),
                region_label: "香港 · AnyTLS".into(),
                node_type: "AnyTLS".into(),
                delay_ms: Some(117),
                jitter_ms: 7,
                drop_rate_pct: 0.0,
                blocked: true,
                is_current: false,
                score: 25,
                recommendation: "禁区不可用".into(),
                asn_purity: "ISP 住宅".into(),
                asn_short: "落地禁区".into(),
                anthropic_probe: "落地禁区（禁止使用）".into(),
                cf_blocked: true,
                claude_status: "blocked".into(),
                claude_label: "落地禁区".into(),
                gemini_status: "ok".into(),
                gemini_label: "AGY ✓".into(),
                dual_ai_ok: false,
                drift_count_24h: 0,
                risk_level: "isp".into(),
                risk_detail: "无代理标记".into(),
                web_cf_challenge: false,
                claude_probe_detail: "实测落地 HK 属于禁区".into(),
                multi_ip_pool: false,
                multi_ip_sample_count: 1,
                ipv6_leak_risk: false,
                ipv6_leak_detail: String::new(),
                masked_ip: "203.198.xx.xx".into(),
                base_score: 90,
                ip_delta: 0,
                attr_delta: -65,
                plat_delta: 0,
                ..Default::default()
            },
        ];

        // 2 个订阅香港节点 + 1 个假台湾落地香港节点 = 3 个（策略组不计入）
        assert_eq!(count_blocked_region_nodes(&proxies, &group_candidates, &evaluated), 3);
    }

    #[test]
    fn offline_verified_record_uses_short_5m_ttl_while_ok_stays_fresh() {
        let now = chrono::Utc::now().timestamp();
        let make_rec = |status: &str, age_secs: i64| VerifiedNodeRecord {
            country_code: "SG".into(),
            masked_ip: "1.2.xx.xx".into(),
            asn_org: "ISP".into(),
            asn_purity: "ISP 住宅".into(),
            risk_level: "isp".into(),
            risk_detail: "无代理标记".into(),
            blocked_country: false,
            claude_status: status.into(),
            claude_label: if status == "offline" { "Claude 超时".into() } else { "Claude ✓".into() },
            claude_probe_detail: "connect timeout".into(),
            gemini_status: "ok".into(),
            gemini_label: "AGY ✓".into(),
            agy_country_code: String::new(),
            gpt_status: "ok".into(),
            gpt_label: "GPT ✓".into(),
            gpt_probe_detail: String::new(),
            cf_blocked: false,
            web_cf_challenge: false,
            claude_delay_ms: Some(90),
            multi_ip_pool: false,
            multi_ip_sample_count: 1,
            exit_trace_success_count: 3,
            ipv6_leak_risk: false,
            ipv6_leak_detail: String::new(),
            verified_at_unix: now - age_secs,
            ai_probed_at_unix: now - age_secs,
            probe_schema_version: CURRENT_PROBE_SCHEMA_VERSION,
            consecutive_offline_rounds: 0,
        };
        let fresh_offline = make_rec("offline", 120);
        let expired_offline = make_rec("offline", OFFLINE_DISK_TTL_SECS + 10);
        let ok_12h = make_rec("ok", 12 * 3600);

        assert!(now - fresh_offline.verified_at_unix <= OFFLINE_DISK_TTL_SECS);
        assert!(now - expired_offline.verified_at_unix > OFFLINE_DISK_TTL_SECS);
        assert!(now - ok_12h.verified_at_unix <= VERIFIED_DISK_TTL_SECS);
    }

    #[test]
    fn blocked_region_regex_catches_alnum_underscore_emoji_and_sy_cu_without_false_positive() {
        for blocked in [
            "HK01",
            "HK_01",
            "hk-bgp-2",
            "CN01",
            "RU_02",
            "MO01",
            "SY01",
            "CU-1",
            "🇭🇰 节点1",
            "🇨🇳 回国专线",
            "Macao IEPL",
            "Syria Relay",
            "Cuba Direct",
        ] {
            assert!(
                is_blocked_node_name(blocked),
                "禁区节点名 {blocked} 必须被拦截"
            );
        }
        for safe in [
            "🇦🇺澳大利亚|原生",
            "🇺🇸 US01-ISP",
            "🇯🇵 Tokyo-02",
            "🇸🇬 SG_03",
            "🇬🇧 UK-London",
            "🇨🇦 Canada-01",
            "Custom-Node-01",
            "Symbol-US",
            "Missouri-US",
        ] {
            assert!(
                !is_blocked_node_name(safe),
                "合规节点名 {safe} 不得被误杀"
            );
        }
    }

    #[test]
    fn parse_external_controller_normalizes_wildcard_and_strips_yaml_comments() {
        let yaml = "external-controller: 0.0.0.0:9097 # lan listen\nsecret: \"my-secret-123\" # comment\n";
        let (ctrl, sec) = parse_external_controller_and_secret_yaml(yaml);
        assert_eq!(ctrl.as_deref(), Some("http://127.0.0.1:9097"));
        assert_eq!(sec.as_deref(), Some("my-secret-123"));

        let yaml_v6 = "external-controller: '[::]:9090'\nsecret: ''\n";
        let (ctrl2, sec2) = parse_external_controller_and_secret_yaml(yaml_v6);
        assert_eq!(ctrl2.as_deref(), Some("http://127.0.0.1:9090"));
        assert_eq!(sec2, None);
    }

    #[test]
    fn recent_drop_window_requires_min_samples_and_recovers_after_window_slides() {
        let (pct1, cnt1) = compute_recent_drop_stats(&[true, false], 2, 1);
        assert_eq!(cnt1, 2);
        assert!(pct1 > 40.0);
        // 样本不足 4 次时不会误拉黑；连续恢复后滑动窗口断连率归零
        let (pct2, cnt2) = compute_recent_drop_stats(&[true, true, true, true, true], 10, 1);
        assert_eq!(cnt2, 5);
        assert_eq!(pct2, 0.0);
    }

    #[test]
    fn v035_taiwan_flag_node_is_never_blocked_while_mainland_hk_and_huiguo_are_blocked() {
        // C7 回归：🇨🇳台湾 合规节点绝不得被误杀
        for safe in [
            "🇨🇳台湾1|流媒体AI",
            "🇨🇳台湾原生",
            "🇨🇳臺灣-02",
            "🇹🇼 Taiwan-ISP",
            "🇺🇸美国1|流媒体AI",
        ] {
            assert!(
                !is_blocked_node_name(safe),
                "合规台湾/海外节点不得被误杀: {safe}"
            );
        }
        for blocked in [
            "🇭🇰香港1|流媒体AI",
            "HK01",
            "🇨🇳中国直连",
            "🇨🇳 回国专线",
            "🇨🇳台湾香港中转",
            "MO01",
            "SY01",
            "CU-1",
        ] {
            assert!(
                is_blocked_node_name(blocked),
                "禁区/伪装中转节点必须被拦截: {blocked}"
            );
        }
    }

    #[test]
    fn v035_audit_claude_rules_catches_datadog_escape_cf_cross_group_hijack_and_passes_after_upgrade() {
        let mut proxies: HashMap<String, Value> = HashMap::new();
        proxies.insert(
            "Claude-Fixed".into(),
            serde_json::json!({ "type": "Selector", "now": "🇺🇸美国1|流媒体AI" }),
        );
        proxies.insert(
            "天悦云".into(),
            serde_json::json!({ "type": "Selector", "now": "🇺🇸美国2|流媒体AI" }),
        );

        // 1) 旧规则态：datadoghq.com 拦不住 browser-intake-datadoghq.com，CF 盾落入「天悦云(美国2)」，claude.ai 被顶部 DIRECT 截胡，find-process-mode=off
        let legacy_rules = vec![
            serde_json::json!({"type": "DomainSuffix", "payload": "datadoghq.com", "proxy": "REJECT"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "DIRECT"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "anthropic.com", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "challenges.cloudflare.com", "proxy": "天悦云"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "browser-intake-datadoghq.com", "proxy": "天悦云"}),
            serde_json::json!({"type": "Match", "payload": "", "proxy": "天悦云"}),
        ];
        let bad_cfg = MihomoConfigs {
            mixed_port: 7897,
            ipv6: false,
            tun_enable: true,
            dns_enhanced_mode: "fake-ip".into(),
            mode: "rule".into(),
            dns_ipv6: Some(true),
            find_process_mode: Some("off".into()),
        };
        let rep_on = audit_claude_rules(&legacy_rules, Some(&proxies), Some(&bad_cfg), true);
        assert!(rep_on.has_hard_core_failure());
        assert!(rep_on.has_required_upgrade_gap());
        assert!(rep_on
            .core_domains_hijacked
            .iter()
            .any(|(d, p)| d == "claude.ai" && p == "DIRECT"));
        assert!(rep_on
            .telemetry_escape_items
            .iter()
            .any(|(d, p)| d == "browser-intake-datadoghq.com" && p == "天悦云"));
        assert!(rep_on.cross_group_conflicts.iter().any(|c| {
            c.domain == "challenges.cloudflare.com"
                && c.matched_group == "天悦云"
                && c.matched_node == "🇺🇸美国2|流媒体AI"
                && c.claude_fixed_node == "🇺🇸美国1|流媒体AI"
                && c.required
        }));
        assert!(rep_on.find_process_mode_off);
        assert!(rep_on.dns_ipv6_enabled);

        // 2) 关闭 CF/Stripe 开关时：challenges.cloudflare.com 跨组仅进非阻断 advisory
        let rep_off = audit_claude_rules(&legacy_rules, Some(&proxies), Some(&bad_cfg), false);
        assert!(rep_off.optional_cf_stripe_missing.is_empty());
        assert!(rep_off
            .advisory_cross_group_conflicts()
            .iter()
            .any(|c| c.domain == "challenges.cloudflare.com"));

        // 3) 注入完整新版规则后全部通过，且 statsig.anthropic.com 首命中走 Claude-Fixed（绝不误拦）
        let mut upgraded_rules = Vec::new();
        for &d in &["anthropic.com", "claude.ai", "withpersona.com"] {
            upgraded_rules.push(serde_json::json!({
                "type": "AND",
                "payload": format!("((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d}))"),
                "proxy": "REJECT"
            }));
        }
        for &d in TELEMETRY_REJECT_DOMAINS {
            upgraded_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "REJECT"}));
        }
        for &d in CLAUDE_CORE_DOMAINS {
            upgraded_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        for &d in CF_STRIPE_OPTIONAL_DOMAINS {
            upgraded_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        for &d in EXIT_PROBE_DOMAINS {
            upgraded_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        for &p in REQUIRED_CLAUDE_PROCESSES {
            upgraded_rules.push(serde_json::json!({"type": "Process", "payload": p, "proxy": "Claude-Fixed"}));
        }
        upgraded_rules.push(serde_json::json!({
            "type": "AND",
            "payload": "((DOMAIN,play.googleapis.com),(PROCESS-NAME,Antigravity.exe))",
            "proxy": "REJECT"
        }));
        for &d in &["antigravity.google", "lens.l.google.com"] {
            upgraded_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        let good_cfg = MihomoConfigs {
            mixed_port: 7897,
            ipv6: false,
            tun_enable: true,
            dns_enhanced_mode: "fake-ip".into(),
            mode: "rule".into(),
            dns_ipv6: Some(false),
            find_process_mode: Some("strict".into()),
        };
        // 未含 cloudcode-pa.googleapis.com QUIC 规则（哪怕存在相邻的 daily-cloudcode-pa.googleapis.com）时仍必须报缺口
        let mut with_only_daily_quic = upgraded_rules.clone();
        with_only_daily_quic.insert(0, serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com))",
            "proxy": "REJECT"
        }));
        let rep_missing_agy_quic = audit_claude_rules(&with_only_daily_quic, Some(&proxies), Some(&good_cfg), true);
        assert!(
            rep_missing_agy_quic
                .v5_google_agy_missing
                .iter()
                .any(|m| m.contains("cloudcode-pa.googleapis.com")),
            "缺少精确 cloudcode-pa.googleapis.com QUIC 规则时不得被 daily-cloudcode-pa 子串绕过: {:?}",
            rep_missing_agy_quic.v5_google_agy_missing
        );
        // 仅含单个 cloudcode-pa.googleapis.com 而缺失其余 AGY QUIC 核心域时仍必须报缺口（P2 #12a）
        let mut with_only_cloudcode_quic = upgraded_rules.clone();
        with_only_cloudcode_quic.push(serde_json::json!({
            "type": "AND",
            "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com))",
            "proxy": "REJECT"
        }));
        let rep_partial_agy_quic = audit_claude_rules(&with_only_cloudcode_quic, Some(&proxies), Some(&good_cfg), true);
        assert!(
            rep_partial_agy_quic
                .v5_google_agy_missing
                .iter()
                .any(|m| m.contains("aistudio.google.com")),
            "仅含单个 AGY QUIC 域时必须检出其余核心域缺口: {:?}",
            rep_partial_agy_quic.v5_google_agy_missing
        );
        for &agy_dom in quic_audit::AGY_QUIC_CORE_DOMAINS {
            upgraded_rules.push(serde_json::json!({
                "type": "AND",
                "payload": format!("((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{agy_dom}))"),
                "proxy": "REJECT"
            }));
        }
        upgraded_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": "challenges.cloudflare.com", "proxy": "天悦云"}));
        upgraded_rules.push(serde_json::json!({"type": "Match", "payload": "", "proxy": "天悦云"}));

        let rep_ok = audit_claude_rules(&upgraded_rules, Some(&proxies), Some(&good_cfg), true);
        assert!(!rep_ok.has_hard_core_failure(), "升级后不应有核心失败: {:?}", rep_ok);
        assert!(!rep_ok.has_required_upgrade_gap(), "升级后不应有待升级缺口: {:?}", rep_ok.required_gap_messages());
        assert_eq!(
            resolve_first_matching_rule_proxy(&upgraded_rules, "statsig.anthropic.com").as_deref(),
            Some("Claude-Fixed"),
            "statsig.anthropic.com 必须走 Claude-Fixed，绝不可被 REJECT"
        );
    }

    #[test]
    fn nd01_quic_reject_rules_audit_and_rollback_matcher() {
        // 1) AND UDP 443 REJECT 规则不应误干扰主域名首命中判定
        let rules = vec![
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai))", "proxy": "REJECT"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
        ];
        assert_eq!(
            resolve_first_matching_rule_proxy(&rules, "claude.ai").as_deref(),
            Some("Claude-Fixed")
        );

        // 2) 仅匹配本工具注入的 QUIC 拦截规则，绝不误伤用户自己的其他 AND 规则
        for &r in QUIC_REJECT_RULES {
            assert!(is_guard_quic_reject_rule(r), "应精准识别本工具 QUIC 规则: {r}");
        }
        assert!(!is_guard_quic_reject_rule(
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT"
        ));
    }

    #[test]
    fn nd05_custom_domain_validation_blocks_core_reject_and_ip() {
        assert_eq!(
            normalize_and_validate_custom_domain("https://New-Relay.Example.COM:443/path", "claude_fixed")
                .unwrap(),
            "new-relay.example.com"
        );
        assert!(normalize_and_validate_custom_domain("1.2.3.4", "claude_fixed").is_err());
        assert!(normalize_and_validate_custom_domain("localhost", "claude_fixed").is_err());
        assert!(normalize_and_validate_custom_domain("bad,domain.com", "claude_fixed").is_err());
        // 核心域禁止误加入 REJECT
        assert!(normalize_and_validate_custom_domain("api.anthropic.com", "reject").is_err());
        assert!(normalize_and_validate_custom_domain("claude.ai", "reject").is_err());
        assert!(normalize_and_validate_custom_domain("statsig.anthropic.com", "reject").is_err());
        assert_eq!(
            normalize_and_validate_custom_domain("tracker.thirdparty.io", "reject").unwrap(),
            "tracker.thirdparty.io"
        );
    }

    #[test]
    fn nd06_multi_ip_pool_and_remote_ipv6_leak_detection() {
        let trace = "fl=11f\nh=cloudflare.com\nip=104.28.1.10\nloc=US\ntls=TLSv1.3\n";
        assert_eq!(
            parse_cloudflare_trace_ip_and_loc(trace),
            Some(("104.28.1.10".into(), "US".into()))
        );

        // 3 次相同 IP -> 非动态池
        let stable = vec![
            ("104.28.1.10".into(), "US".into()),
            ("104.28.1.10".into(), "US".into()),
            ("104.28.1.10".into(), "US".into()),
        ];
        assert_eq!(evaluate_multi_ip_pool_samples(&stable), (false, 1));

        // 3 次出现 2 个不同 IP -> 动态轮询池
        let rotating = vec![
            ("104.28.1.10".into(), "US".into()),
            ("104.28.2.20".into(), "US".into()),
            ("104.28.1.10".into(), "US".into()),
        ];
        assert_eq!(evaluate_multi_ip_pool_samples(&rotating), (true, 2));

        // 远程 IPv6 落禁区或跨国分裂均必须告警，同国正常放行
        assert!(evaluate_remote_ipv6_leak("US", Some("HK")).0);
        assert!(evaluate_remote_ipv6_leak("US", Some("JP")).0);
        assert!(!evaluate_remote_ipv6_leak("US", Some("US")).0);
        assert!(!evaluate_remote_ipv6_leak("US", None).0);
    }

    // score02_strict_purity_grading_rewards_pure_fixed_and_caps_rotating_or_unverified 已迁至 node_health_policy_tests.rs

    #[test]
    fn v0418_redteam_transit_node_allowed_quic_order_enforced_and_wildcard_hijack_caught() {
        // NET-P0-1：含 "IEPL中转" 的海外合规节点不得被误杀，香港中转仍必拦截
        assert!(!is_blocked_node_name("IEPL中转 🇺🇸美国1"));
        assert!(!is_blocked_node_name("中转专线-日本01"));
        assert!(is_blocked_node_name("🇨🇳台湾香港中转"));
        assert!(is_blocked_node_name("国内直连节点"));

        // NET-P0-3：QUIC REJECT 排在 DOMAIN-SUFFIX,claude.ai,Claude-Fixed 之后必须判缺口
        let reversed_rules = vec![
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
            serde_json::json!({"type": "AND", "payload": "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai))", "proxy": "REJECT"}),
        ];
        let rep = audit_claude_rules(&reversed_rules, None, None, false);
        assert!(
            rep.quic_block_missing.iter().any(|d| d == "claude.ai"),
            "QUIC 规则排在放行规则之后必须判定失效: {:?}",
            rep.quic_block_missing
        );

        // NET-P0-3：前置 DOMAIN-WILDCARD / GEOSITE 截胡 claude.ai 必须被首命中审计捕获
        let hijacked_rules = vec![
            serde_json::json!({"type": "DomainWildcard", "payload": "+.claude.ai", "proxy": "DIRECT"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
        ];
        assert_eq!(
            resolve_first_matching_rule_proxy(&hijacked_rules, "claude.ai").as_deref(),
            Some("DIRECT")
        );
    }

    #[test]
    fn r2_p1_5_and_6_audit_catches_geosite_ai_and_blocked_region_handles_hk01_hktw_and_cn2() {
        // R2-P1-5：GEOSITE,category-ai-!cn 与 RULE-SET,openai 排在 Claude-Fixed 前必须判为前置截胡
        let rules_geosite = vec![
            serde_json::json!({"type": "Geosite", "payload": "category-ai-!cn", "proxy": "PROXY"}),
            serde_json::json!({"type": "DomainSuffix", "payload": "claude.ai", "proxy": "Claude-Fixed"}),
        ];
        assert_eq!(
            resolve_first_matching_rule_proxy(&rules_geosite, "claude.ai").as_deref(),
            Some("PROXY")
        );

        // R2-P1-6：HK01 / HK-TW / RU-TW / IR-US 必须必拦，而 🇺🇸 美国 CN2 GIA 必须放行
        assert!(is_blocked_node_name("HK01"));
        assert!(is_blocked_node_name("HK-TW"));
        assert!(is_blocked_node_name("RU-TW"));
        assert!(is_blocked_node_name("CN01"));
        assert!(!is_blocked_node_name("🇺🇸 美国 CN2 GIA"));
        assert!(!is_blocked_node_name("🇯🇵 日本 CN2 专线"));
    }

    #[test]
    fn v0422_redteam_blocked_node_golden_matrix() {
        // 必须放行的高频合规海外节点（联通 CU9929/4837、Powered by、US-MO、海外直连、台湾、CN2 GIA）
        for safe in [
            "🇺🇸 美国 CU9929 原生",
            "🇺🇸 洛杉矶 CU4837",
            "🇩🇪 德国 CU-9929",
            "🇺🇸 美国 | Powered by AWS",
            "🇯🇵 日本 Hosted by Vultr",
            "🇺🇸 US-MO-StLouis-01",
            "🇯🇵 日本三网直连",
            "🇺🇸 美国直连",
            "🇨🇳台湾1|流媒体AI",
            "🇸🇬中国移动|广电专用 新加坡",
            "🇺🇸 美国 CN2 GIA",
        ] {
            assert!(
                !is_blocked_node_name(safe),
                "合规海外节点绝不应被误杀: {safe}"
            );
        }
        // 必须拦截的禁区节点（裸 🇨🇳 + 大陆/制裁国城市、纯国内运营商、裸 CN2、独立大写禁区 ISO、纯直连）
        for blocked in [
            "🇨🇳 深圳 01",
            "🇨🇳 上海 BGP",
            "Beijing-01",
            "Shanghai-IEPL",
            "Moscow-01",
            "Tehran-01",
            "CN2-01",
            "中国移动01",
            "国内直连 01",
            "直连 01",
            "BY-01",
            "CU-01",
            "MO-01",
            "HK01",
            "HK-TW",
            "RU-TW",
        ] {
            assert!(
                is_blocked_node_name(blocked),
                "禁区节点必须严格拦截: {blocked}"
            );
        }
    }

    #[test]
    fn v0425_redteam_rule_target_rewrite_primary_group_isolation_and_v5_audit() {
        // 1. 规则目标改写完整兼容 ,no-resolve / 空格 / MATCH / AND，且绝不误改 Binance-Proxy
        let cases = [
            (
                "IP-CIDR,142.250.0.0/15,Google-Fixed,no-resolve",
                "IP-CIDR,142.250.0.0/15,Claude-Fixed,no-resolve",
                true,
            ),
            (
                "GEOIP,google,Google-Fixed,no-resolve",
                "GEOIP,google,Claude-Fixed,no-resolve",
                true,
            ),
            (
                "DOMAIN-SUFFIX,google.com, Google-Fixed ",
                "DOMAIN-SUFFIX,google.com, Claude-Fixed ",
                true,
            ),
            ("MATCH,Google-Fixed", "MATCH,Claude-Fixed", true),
            (
                "AND,((DOMAIN,a.com),(NETWORK,TCP)),Google-Fixed",
                "AND,((DOMAIN,a.com),(NETWORK,TCP)),Claude-Fixed",
                true,
            ),
            (
                "DOMAIN-SUFFIX,binance.com,Binance-Proxy",
                "DOMAIN-SUFFIX,binance.com,Binance-Proxy",
                false,
            ),
        ];
        for (raw, expected, changed_exp) in cases {
            let (out, changed) = rewrite_clash_rule_target_group(raw, "Google-Fixed", "Claude-Fixed");
            assert_eq!(out, expected, "raw={raw}");
            assert_eq!(changed, changed_exp, "raw={raw}");
            assert!(
                !rule_references_group(&out, "Google-Fixed"),
                "改写后绝不应再引用 Google-Fixed: {out}"
            );
        }

        // 2. 主策略组识别严格隔离中文/英文交易所与流媒体独立分流组
        let mut proxies = HashMap::new();
        proxies.insert(
            "Binance-Proxy".into(),
            serde_json::json!({"type": "Selector", "all": ["🇸🇬 新加坡", "🇺🇸 美国", "🇯🇵 日本", "🇹🇼 台湾"]}),
        );
        proxies.insert(
            "币安专线".into(),
            serde_json::json!({"type": "Selector", "all": ["🇸🇬 新加坡", "🇺🇸 美国", "🇯🇵 日本", "🇹🇼 台湾"]}),
        );
        proxies.insert(
            "OKX 交易所".into(),
            serde_json::json!({"type": "Selector", "all": ["🇸🇬 新加坡", "🇺🇸 美国", "🇯🇵 日本", "🇹🇼 台湾"]}),
        );
        proxies.insert(
            "🎥 Netflix".into(),
            serde_json::json!({"type": "Selector", "all": ["🇸🇬 新加坡", "🇺🇸 美国", "🇯🇵 日本", "🇹🇼 台湾"]}),
        );
        proxies.insert(
            "天悦云".into(),
            serde_json::json!({"type": "Selector", "all": ["🇺🇸 美国", "🇯🇵 日本"]}),
        );
        assert_eq!(
            pick_primary_user_selector_group(&proxies).as_deref(),
            Some("天悦云"),
            "必须跳过所有交易所/流媒体独立分流组，精准选出唯一主策略组"
        );

        // 3. 运行态规则审计必须检出缺失 v5 AGY/Google 规则（防磁盘 Script.js 已更新但 Mihomo 未重载的假绿）
        let mut v4_only_rules = Vec::new();
        for &d in &["anthropic.com", "claude.ai", "withpersona.com"] {
            v4_only_rules.push(serde_json::json!({
                "type": "AND",
                "payload": format!("((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d}))"),
                "proxy": "REJECT"
            }));
        }
        for &d in TELEMETRY_REJECT_DOMAINS {
            v4_only_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "REJECT"}));
        }
        for &d in CLAUDE_CORE_DOMAINS {
            v4_only_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        for &d in CF_STRIPE_OPTIONAL_DOMAINS {
            v4_only_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        for &d in EXIT_PROBE_DOMAINS {
            v4_only_rules.push(serde_json::json!({"type": "DomainSuffix", "payload": d, "proxy": "Claude-Fixed"}));
        }
        for &p in REQUIRED_CLAUDE_PROCESSES {
            v4_only_rules.push(serde_json::json!({"type": "Process", "payload": p, "proxy": "Claude-Fixed"}));
        }
        let rep = audit_claude_rules(&v4_only_rules, None, None, true);
        assert!(
            !rep.v5_google_agy_missing.is_empty() && rep.has_required_upgrade_gap(),
            "运行态缺少 v5 Google/AGY 规则时绝不允许报假绿: {:?}",
            rep
        );
    }

    #[test]
    fn rt2_p0_mihomo_hyphenless_and_rules_audit_and_strip_symmetry() {
        // 实证模拟 Mihomo 官方 GET /rules 返回的无连字符 AND 序列化格式：((DomainSuffix,x) && (ProcessName,y))
        let mut live_rules = Vec::new();
        for &d in TELEMETRY_REJECT_DOMAINS {
            for &p in REQUIRED_CLAUDE_PROCESSES {
                live_rules.push(serde_json::json!({
                    "type": "AND",
                    "payload": format!("((DomainSuffix,{d}) && (ProcessName,{p}))"),
                    "proxy": "REJECT"
                }));
            }
        }
        // 同时测试仅缺 1 个必需进程（cowork-svc.exe）必须被抓出逃逸
        let mut incomplete_rules = live_rules.clone();
        incomplete_rules.retain(|r| {
            !r.get("payload")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .contains("cowork-svc.exe")
        });

        let full_rep = audit_claude_rules(&live_rules, None, None, false);
        assert!(
            full_rep.telemetry_escape_items.is_empty(),
            "Mihomo 无连字符 AND 规则覆盖全部必需进程时必须 0 逃逸，实际={:?}",
            full_rep.telemetry_escape_items
        );
        let inc_rep = audit_claude_rules(&incomplete_rules, None, None, false);
        assert!(
            !inc_rep.telemetry_escape_items.is_empty(),
            "缺失任一必需 Claude 进程的遥测规则时必须报逃逸"
        );
        // 撤回剥离原语兼容空格/新旧格式
        assert!(is_guard_claude_telemetry_reject_rule(
            "AND, ((DOMAIN-SUFFIX, sentry.io), (PROCESS-NAME, Claude.exe)), REJECT"
        ));
        assert!(is_guard_claude_telemetry_reject_rule("DOMAIN-SUFFIX, sentry.io, REJECT"));
        assert!(!is_guard_claude_telemetry_reject_rule("DOMAIN-SUFFIX, claude.ai, Claude-Fixed"));
    }

    #[test]
    fn v0435_redteam_blocked_region_catches_iata3_shenhk_and_preserves_safe_overseas() {
        for blocked in [
            "HKG-01",
            "MFM-02",
            "CHN-01",
            "PRC-01",
            "RUS-01",
            "BLR-01",
            "DPRK-01",
            "IRN-01",
            "SYR-01",
            "CUB-01",
            "深港IEPL 01",
            "广港专线",
            "沪港02",
            "港01",
            "澳01",
            "俄01",
            "台湾-北京",
            "TW-Shanghai",
            "北京 IPLC",
            "Crimea-01",
        ] {
            assert!(
                is_blocked_node_name(blocked),
                "禁区高频命名 {blocked} 必须被拦截"
            );
        }

        for safe in [
            "🇨🇳台湾 01",
            "🇺🇸美国1|流媒体AI",
            "加拿大 CAN-01",
            "日本直连 01",
            "台湾直连 02",
            "CU9929 日本 01",
            "中国移动 新加坡 01",
            "US-MO 圣路易斯",
        ] {
            assert!(
                !is_blocked_node_name(safe),
                "合规海外节点 {safe} 绝不得被误杀"
            );
        }

        // R5-P0-1 / R5-P1-2 / P2 #7-8：严格 Fail-Closed 终端节点解析、不安全内置代理、台湾冲突组合与 domainregex 一致性
        for bad in ["GLOBAL", "COMPATIBLE", "PASS", "REJECT-DROP", "DIRECT", "深港IEPL 01", "Taiwan-CN-01", "Taiwan-MO", "🇨🇳台湾直连", "中国台湾"] {
            assert!(is_unsafe_mihomo_terminal_node(bad), "必须拦截不安全终端/禁区冲突: {bad}");
        }
        assert!(!is_unsafe_mihomo_terminal_node("🇺🇸美国1"));
        assert!(!is_blocked_node_name("🇨🇳台湾2|流媒体AI"));
        assert!(match_domain_regex_fail_closed(r"^\D+\.ai$", "claude.ai"));
        assert!(match_domain_regex_fail_closed("[invalid-regex", "claude.ai"));

        let mut proxies = HashMap::new();
        // 1) 缺失起始组 -> None（绝不返回 Some("Claude-Fixed")）
        assert_eq!(resolve_terminal_proxy_node(&proxies, "Claude-Fixed"), None);

        // 2) LoadBalance 无 now 带 all -> None（绝不放行聚合组）
        proxies.insert(
            "Claude-Fixed".into(),
            serde_json::json!({ "now": "LB-Group", "all": ["LB-Group"] }),
        );
        proxies.insert(
            "LB-Group".into(),
            serde_json::json!({ "all": ["深港IEPL 01", "DIRECT"] }),
        );
        assert_eq!(resolve_terminal_proxy_node(&proxies, "Claude-Fixed"), None);
        assert_eq!(resolve_final_proxy_node(&proxies, "Claude-Fixed"), "");
        assert_eq!(resolve_final_proxy_node(&proxies, "COMPATIBLE"), "COMPATIBLE");

        // 3) 超 8 层深嵌套未到叶子 -> None
        let mut deep = HashMap::new();
        for i in 0..12 {
            deep.insert(
                format!("G{i}"),
                serde_json::json!({ "now": format!("G{}", i + 1), "all": [format!("G{}", i + 1)] }),
            );
        }
        deep.insert("G12".into(), serde_json::json!({ "type": "Shadowsocks" }));
        assert_eq!(resolve_terminal_proxy_node(&deep, "G0"), None);

        // 4) 合法 2 跳嵌套到叶子节点 -> 返回真实叶子名
        let mut ok_nested = HashMap::new();
        ok_nested.insert(
            "Claude-Fixed".into(),
            serde_json::json!({ "now": "子组A", "all": ["子组A"] }),
        );
        ok_nested.insert(
            "子组A".into(),
            serde_json::json!({ "now": "🇺🇸美国1", "all": ["🇺🇸美国1"] }),
        );
        ok_nested.insert("🇺🇸美国1".into(), serde_json::json!({ "type": "Trojan" }));
        assert_eq!(
            resolve_terminal_proxy_node(&ok_nested, "Claude-Fixed").as_deref(),
            Some("🇺🇸美国1")
        );
    }

    #[test]
    fn rt_p1_2_lock_recheck_and_p2_4b_blocked_clears_agy_infer_verified() {
        let mut live_proxies = HashMap::new();
        live_proxies.insert("Claude-Fixed".into(), serde_json::json!({ "now": "🇺🇸节点A", "all": ["🇺🇸节点A", "🇯🇵节点B"] }));
        assert!(is_proxies_snapshot_locked_on_node(&live_proxies, "Claude-Fixed", "🇺🇸节点A"));
        assert!(!is_proxies_snapshot_locked_on_node(&live_proxies, "Claude-Fixed", "🇯🇵节点B"));
        let mut item = NodeItem { name: "__test_hk_p2_4b".into(), region_code: "HK".into(), agy_infer_verified: true, ..Default::default() };
        item = apply_agy_auth_to_node_item(item);
        assert!(!item.agy_infer_verified, "非 verified_ok 或禁区覆盖时 agy_infer_verified 必须同步清零");
        let mut newer = gpt_probe::unknown_dual_ai_result("");
        newer.claude_status = "ok".into();
        newer.verified_at_unix = 3000;
        newer.probed_at_ms = 3_000_500;
        let mut older = gpt_probe::unknown_dual_ai_result("");
        older.claude_status = "offline".into();
        older.verified_at_unix = 2900;
        older.probed_at_ms = 2_900_500;
        let mut same_ts_unknown = gpt_probe::unknown_dual_ai_result("");
        same_ts_unknown.verified_at_unix = 3000;
        same_ts_unknown.probed_at_ms = 3_000_900;
        upsert_dual_ai_cache_monotonic("__test_mono_r2p17", newer);
        upsert_dual_ai_cache_monotonic("__test_mono_r2p17", older);
        upsert_dual_ai_cache_monotonic("__test_mono_r2p17", same_ts_unknown);
        assert_eq!(dual_ai_cache().read().unwrap().get("__test_mono_r2p17").unwrap().claude_status, "ok");
        assert!(has_definite_dual_ai_cache("__test_mono_r2p17"));
        // P1-A5：VerifiedNodeGeo & RuntimeIntegrityObs 单调时间戳校验
        upsert_verified_geo_monotonic("__test_geo_mono", VerifiedNodeGeo { country_code: "US".into(), masked_ip: "1.1.xx.xx".into(), asn_purity: "ISP".into(), risk_level: "isp".into(), risk_detail: String::new(), blocked_country: false, verified_at_unix: 4000, updated_at: Instant::now() });
        upsert_verified_geo_monotonic("__test_geo_mono", VerifiedNodeGeo { country_code: "JP".into(), masked_ip: "2.2.xx.xx".into(), asn_purity: "机房".into(), risk_level: "hosting".into(), risk_detail: String::new(), blocked_country: false, verified_at_unix: 3900, updated_at: Instant::now() });
        assert_eq!(verified_geo_cache().read().unwrap().get("__test_geo_mono").unwrap().country_code, "US");
        upsert_runtime_integrity_monotonic("__test_rt_mono", RuntimeIntegrityObs { multi_ip_pool: true, multi_ip_sample_count: 3, exit_trace_success_count: 3, ipv6_leak_risk: false, ipv6_leak_detail: String::new(), verified_at_unix: 4000 });
        upsert_runtime_integrity_monotonic("__test_rt_mono", RuntimeIntegrityObs { multi_ip_pool: false, multi_ip_sample_count: 1, exit_trace_success_count: 1, ipv6_leak_risk: false, ipv6_leak_detail: String::new(), verified_at_unix: 3900 });
        assert!(runtime_integrity_cache().read().unwrap().get("__test_rt_mono").unwrap().multi_ip_pool);
        // P2-3 & P2-5：词边界前缀防误判 & A->B->A 环路 Fail-Closed 返回空串
        assert_eq!(extract_region_code("HK-01"), "HK");
        assert_eq!(extract_region_code("HKG-01"), "GL");
        assert_eq!(extract_region_code("USAGE-01"), "GL");
        assert_eq!(extract_region_code("CAKE-01"), "GL");
        assert_eq!(extract_region_code("DEAL-01"), "GL");
        let mut cyc = HashMap::new();
        cyc.insert("A".into(), serde_json::json!({ "now": "B", "all": ["B"] }));
        cyc.insert("B".into(), serde_json::json!({ "now": "A", "all": ["A"] }));
        assert_eq!(resolve_final_proxy_node(&cyc, "A"), "");
    }
}

#[cfg(test)]
#[path = "s1_filter_tests.rs"]
mod s1_filter_tests;

#[cfg(test)]
#[path = "agy_auth_verify_tests.rs"]
mod agy_auth_verify_tests;
