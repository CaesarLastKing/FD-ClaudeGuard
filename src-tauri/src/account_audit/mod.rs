//! 账户审计统一聚合模块（`T-058`）。
//!
//! 职责：
//! 1. 高辨识自适应脱敏邮箱（`mask_email_readable`）与跨洲属地一致性判定；
//! 2. 持久化脱敏云端缓存（`%LOCALAPPDATA%\FDClaudeGuard\account-audit-cache.json`，按 `profile_id` 命名空间隔离，7 天时效衰减且 `workspaceGeo` 永久有效）；
//! 3. 3 层零风控额度提精（本地缓存 + 离线 `.jsonl` 过窗校正 + 按需云端校准）；
//! 4. 面向桌面端的统一 `AccountAuditReport` 聚合与修复动作（First-Write-Wins 可撤回）；
//! 5. 面向外部的唯一极简只读脱敏 API 契约（`POST /v1/audit/check-sk` DTO 与纯异步处理器）。

pub mod cloud_probe;
pub mod disambiguate;
pub mod local_scan;
pub mod log_line_classifier;
mod obs;
pub mod orca_quota;
pub mod score;
pub mod statusline_bridge;
pub mod subscription_label;

use chrono::{DateTime, Utc};
#[cfg(test)]
use subscription_label::estimate_next_renew_mmdd;
use subscription_label::{
    pick_trusted_cloud_subscription_date, resolve_subscription_renew_label,
};
use cloud_probe::{
    probe_session_key_readonly, CloudProbeError, CloudProbeErrorCode, CloudProbeOptions,
    CloudProbeSnapshot,
};
use disambiguate::{disambiguate_403, AccountFacts, DataSource, Log403Input};
use local_scan::{
    scan_local_profile, LocalAccountAudit, ProfileContext, ACTIVE_SCHEDULED_TASKS_WARN_THRESHOLD,
    API_ENDPOINT_ENV_KEYS, PRIVACY_ENV_KEYS,
};
use score::{
    compute_risk_score, has_severe_cloud_flag, RiskScoreInput, ScoreConfidenceMode, ScoreResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// 账户审计缓存文件进程内读写锁，防止并发审计/核验/删除导致 Lost Update 或半截 JSON 覆写
fn audit_cache_io_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// 复用全仓统一安全原子替换工具（Windows 原生 MoveFileExW + 唯一临时文件）
fn atomic_write_text(path: &Path, content: &str, err_prefix: &str) -> Result<(), String> {
    crate::config::atomic_write_text_safe(path, content, err_prefix)
}

/// 云端状态时效衰减周期（7 天）
pub const CLOUD_CACHE_TTL_MS: i64 = 7 * 86_400_000;
/// 本地缓存 5h 窗口过期判定阈值
const FIVE_HOUR_MS: i64 = 5 * 3_600_000;

/// 高辨识自适应脱敏邮箱（自适应保留首尾字符）：
/// - `len >= 8` → 前 4 + `***` + 后 2（如 `stev***88@gmail.com`）
/// - `5..=7` → 前 3 + `***` + 后 2
/// - `3..=4` → 前 2 + `***` + 后 1
/// - `<= 2` → 前 1 + `***`
pub fn mask_email_readable(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "***".to_string();
    };
    let chars: Vec<char> = local.chars().collect();
    let len = chars.len();
    let masked_local = if len >= 8 {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[len - 2..].iter().collect();
        format!("{head}***{tail}")
    } else if len >= 5 {
        let head: String = chars[..3].iter().collect();
        let tail: String = chars[len - 2..].iter().collect();
        format!("{head}***{tail}")
    } else if len >= 3 {
        let head: String = chars[..2].iter().collect();
        let tail: String = chars[len - 1..].iter().collect();
        format!("{head}***{tail}")
    } else if len >= 1 {
        format!("{}***", chars[0])
    } else {
        "***".to_string()
    };
    format!("{masked_local}@{domain}")
}

/// 国家/地区码映射至大洲，用于精准区分「同区一致 / 同洲异国 / 跨洲错配」
pub fn country_to_continent(code: &str) -> Option<&'static str> {
    match code.trim().to_ascii_uppercase().as_str() {
        "US" | "CA" | "MX" => Some("NA"),
        "GB" | "UK" | "DE" | "FR" | "NL" | "IE" | "CH" | "SE" | "NO" | "FI" | "IT" | "ES"
        | "PL" | "AT" | "BE" => Some("EU"),
        "JP" | "SG" | "KR" | "TW" | "IN" | "MY" | "TH" | "VN" | "ID" | "PH" | "HK" | "CN" => {
            Some("AS")
        }
        "AU" | "NZ" => Some("OC"),
        "BR" | "AR" | "CL" | "CO" => Some("SA"),
        _ => None,
    }
}

/// 归属地 × 出口一致性比较结果
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoConsistency {
    Pending,
    Match,
    SameContinentDiffCountry,
    CrossContinentMismatch,
}

/// 比对账户归属地与当前代理出口国家码
pub fn evaluate_geo_consistency(
    workspace_geo: Option<&str>,
    exit_country: Option<&str>,
) -> GeoConsistency {
    let Some(wg) = workspace_geo.map(str::trim).filter(|s| !s.is_empty()) else {
        return GeoConsistency::Pending;
    };
    let Some(ec) = exit_country
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("GL"))
    else {
        return GeoConsistency::Pending;
    };
    if wg.eq_ignore_ascii_case(ec) {
        return GeoConsistency::Match;
    }
    match (country_to_continent(wg), country_to_continent(ec)) {
        (Some(c1), Some(c2)) if c1 == c2 => GeoConsistency::SameContinentDiffCountry,
        _ => GeoConsistency::CrossContinentMismatch,
    }
}

// ==================== 持久化脱敏云端缓存（按 profile_id 隔离） ====================

/// 持久化已知脱敏账号索引条目（严禁存明文邮箱、Token 或 Cookie，仅用于反查 8 位 org 前缀对应的脱敏展示）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownAccountMeta {
    pub org_prefix8: String,
    pub email_masked: Option<String>,
    pub plan: Option<String>,
    /// 来源标签（如 "云端核验" / "CLI" / "桌面端"）
    pub source: String,
    pub updated_at_ms: i64,
}

/// 单个档案持久化的脱敏云端核验缓存（严禁存明文 sk 或完整邮箱）
const BAN_LATCHED_SUFFIX: &str = "#ban_latched";
const BAN_RESIDUE_ONLY_SUFFIX: &str = "#ban_residue_unattributed";

fn mark_cache_ban_latched(cache: &mut ProfileCloudCache) {
    if !cache.profile_id.ends_with(BAN_LATCHED_SUFFIX) {
        cache.profile_id.push_str(BAN_LATCHED_SUFFIX);
    }
}

fn mark_cache_unattributed_ban_residue(cache: &mut ProfileCloudCache) {
    if !cache.profile_id.ends_with(BAN_LATCHED_SUFFIX)
        && !cache.profile_id.ends_with(BAN_RESIDUE_ONLY_SUFFIX)
    {
        cache.profile_id.push_str(BAN_RESIDUE_ONLY_SUFFIX);
    }
}

fn is_cache_ban_latched(cache: Option<&ProfileCloudCache>) -> bool {
    cache
        .map(|c| c.profile_id.ends_with(BAN_LATCHED_SUFFIX))
        .unwrap_or(false)
}

fn is_cache_any_ban_contamination(cache: Option<&ProfileCloudCache>) -> bool {
    cache
        .map(|c| {
            c.profile_id.ends_with(BAN_LATCHED_SUFFIX)
                || c.profile_id.ends_with(BAN_RESIDUE_ONLY_SUFFIX)
        })
        .unwrap_or(false)
}

pub fn is_profile_cache_ban_latched(cache: Option<&ProfileCloudCache>) -> bool {
    is_cache_ban_latched(cache)
}

/// FIX-03 + P1-2：判断桌面端本地封号命中是否确实归属给指定 `primary_org`：
/// - 存在已知 `cur_org` 时，无同行 `orgId` 证据的 `unattributed_ban_hits` 绝不直接把 `cur_org` 判为 15 分永封（统一走 `<=55` 环境残留污染警告提示清理旧日志）；
/// - 仅当 `banned_org_hits` 明确命中 `cur_org`（或无已知 `cur_org`，或兼容仅手工置 `account_banned_hits > 0` 的单组织单测夹具）才判当前号实锤封禁。
pub fn does_local_ban_apply_to_org(
    desktop: &local_scan::DesktopLogsSummary,
    primary_org: Option<&str>,
    total_observed_orgs: usize,
) -> bool {
    if desktop.account_banned_hits == 0 {
        return false;
    }
    let Some(cur) = primary_org.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if desktop.banned_org_hits.keys().any(|k| k.eq_ignore_ascii_case(cur)) {
        return true;
    }
    if !desktop.banned_org_hits.is_empty() || desktop.unattributed_ban_hits > 0 {
        return false;
    }
    // 兼容未填充 banned_org_hits / unattributed_ban_hits 的旧单组织单测夹具
    total_observed_orgs <= 1
}

/// 只读快查当前 `~/.claude.json` 中的 CLI 活跃 `organizationUuid` 8 位小写前缀（供仅清理桌面端时保护 CLI 封号闩锁）
pub fn peek_local_cli_org_prefix8() -> Option<String> {
    let p = crate::config::resolve_claude_json_path()?;
    let raw = match obs::read_text_shared(&p) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let val: Value = match serde_json::from_str(raw.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(_) => return None,
    };
    val.get("oauthAccount")
        .and_then(|o| o.get("organizationUuid"))
        .and_then(|s| s.as_str())
        .map(|s| s.chars().take(8).collect::<String>().to_ascii_lowercase())
        .filter(|s| s.len() == 8)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileCloudCache {
    pub profile_id: String,
    /// 已绑定的官方注册归属地（永久有效，不随 7 天衰减清除）
    pub bound_workspace_geo: Option<String>,
    pub bound_org_prefix8: Option<String>,
    pub verify_count: u32,
    pub last_verified_at_ms: Option<i64>,
    pub last_snapshot: Option<CloudProbeSnapshot>,
}

/// 单条历史已审计账号的持久化快照（严禁存明文 sk / Cookie / 完整邮箱）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountHistoryRecord {
    pub org_prefix8: String,
    pub updated_at_ms: i64,
    pub report: AccountAuditReport,
}

/// 左栏「历史归档」展示用精简摘要卡片 DTO
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchivedAccountSummary {
    pub org_prefix8: String,
    pub email_masked: String,
    pub plan: String,
    #[serde(default)]
    pub merchant_channel: String,
    pub workspace_geo: Option<String>,
    pub exit_country: Option<String>,
    pub score: i32,
    pub score_level: String,
    pub score_level_label: String,
    pub score_color_token: String,
    pub cloud_verified: bool,
    pub verify_count: u32,
    pub has_danger_issue: bool,
    pub pending_issue_count: usize,
    pub persona_kyc_status: Option<String>,
    pub has_monitoring_notice: bool,
    pub is_banned: bool,
    pub portal_hold: bool,
    pub five_hour_pct: Option<u32>,
    pub seven_day_pct: Option<u32>,
    pub audited_at_ms: i64,
    pub has_full_report: bool,
}

/// 历史档案最多保留条数（超出后淘汰最久未更新的记录，控制缓存体积）
const MAX_ACCOUNT_HISTORY_ENTRIES: usize = 30;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditCacheStore {
    version: u32,
    profiles: HashMap<String, ProfileCloudCache>,
    /// 按 org_prefix8（小写）分桶存储云端核验快照，切号时不串号、切回老号可复用缓存
    #[serde(default)]
    org_snapshots: HashMap<String, ProfileCloudCache>,
    /// org_prefix8 (小写) -> 脱敏账号元数据（云端核验自动登记，供桌面端/控制台单号锁/清理弹窗反查显示）
    #[serde(default)]
    known_accounts: HashMap<String, KnownAccountMeta>,
    /// org_prefix8 (小写) -> 历史完整脱敏审计快照（清理登录态与切换新号时永久保留，仅用户手动删除时移除）
    #[serde(default)]
    account_history: HashMap<String, AccountHistoryRecord>,
    /// AUDIT-03：已捕获本地实锤 `account_banned` 的组织前缀锁存表（直至执行桌面端登录态清理或封号后重新通过健康云端核验才解锁，杜绝仅删 `.log` 洗白）
    #[serde(default)]
    latched_banned_orgs: std::collections::BTreeSet<String>,
    /// AUDIT-03b：每个被锁存组织的最近封号捕获毫秒时间戳（防封号前的旧健康云端快照在删 `.log` 后误解除封号闩锁）
    #[serde(default)]
    latched_banned_at_ms: HashMap<String, i64>,
}

/// 缓存文件路径：`%LOCALAPPDATA%\FDClaudeGuard\account-audit-cache.json`
pub fn default_audit_cache_path() -> PathBuf {
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("FDClaudeGuard")
        .join("account-audit-cache.json")
}

pub fn load_profile_cloud_cache(path: &Path, profile_id: &str) -> Option<ProfileCloudCache> {
    let raw = obs::read_cache(path).ok()?;
    let store: AuditCacheStore = obs::tap_json("cache_parse_failed", serde_json::from_str(raw.trim_start_matches('\u{feff}'))).ok()?;
    sanitize_audit_cache_store(store).profiles.get(profile_id).cloned()
}

/// 按本地当前活跃组织精准匹配云端缓存（防止新号登录后继续被老号缓存锁死）：
/// - 若本地识别到当前活跃组织（桌面端最新活跃 org 或 CLI org），优先按该 org 分桶命中；
/// - 若该新号从未做过 sk 核验，则返回 `None`（由前端/报告如实展示新号「待 sk 核验」），绝不张冠李戴套用老号快照；
/// - 若本机桌面端与 CLI 均未检测到任何登录态（纯网页端用户），仍沿用 profile 默认槽位缓存。
pub fn load_profile_cloud_cache_for_local(
    path: &Path,
    profile_id: &str,
    local: &LocalAccountAudit,
) -> Option<ProfileCloudCache> {
    let active_org = local
        .desktop
        .latest_active_org_prefix
        .as_deref()
        .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str))
        .or(local.claude_json.org_uuid_prefix8.as_deref())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    // AUDIT-03 + FIX-03：按明确归属的 orgId 原子锁存封号记录（已存在时不覆写更早时间戳），绝不将旧组织封号嫁祸给新登录活跃 org
    if local.desktop.account_banned_hits > 0 {
        let mut to_latch: Vec<(String, i64)> = Vec::new();
        for (org_k, hit_ts) in &local.desktop.banned_org_hits {
            let norm = org_k.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                let ts = if *hit_ts > 0 { *hit_ts } else { local.scanned_at_ms.max(1) };
                to_latch.push((norm, ts));
            }
        }
        if local.desktop.unattributed_ban_hits > 0 {
            to_latch.push((
                "__unattributed_local_ban__".to_string(),
                local.scanned_at_ms.max(1),
            ));
        } else if to_latch.is_empty() {
            // 兼容旧单测夹具（手工仅设置 account_banned_hits > 0）
            let fallback_key = active_org
                .clone()
                .unwrap_or_else(|| "__unattributed_local_ban__".to_string());
            to_latch.push((fallback_key, local.scanned_at_ms.max(1)));
        }
        if let Some(parent) = path.parent() {
            obs::swallow("cache_mkdir_failed", fs::create_dir_all(parent));
        }
        let _ = mutate_audit_cache_store(path, |store| { // 写失败已在 mutate_audit_cache_store 内留痕（cache_write_failed）；缓存落盘失败不阻断审计主流程
            let mut dirty = false;
            for (k, ts) in &to_latch {
                if store.latched_banned_orgs.insert(k.clone()) {
                    dirty = true;
                }
                let prev_ts = store.latched_banned_at_ms.get(k).copied().unwrap_or(0);
                // 已存在有效闩锁时间戳时绝不覆写更早时间戳（若发现更早真实日志时间戳可向前校准）
                if prev_ts <= 0 || (*ts > 0 && *ts < prev_ts) {
                    store.latched_banned_at_ms.insert(k.clone(), *ts);
                    dirty = true;
                }
            }
            (dirty, ())
        });
    }

    let raw = obs::read_cache(path).ok()?;
    let store = sanitize_audit_cache_store(obs::tap_json("cache_parse_failed", serde_json::from_str(raw.trim_start_matches('\u{feff}'))).ok()?);
    if let Some(ref cur_org) = active_org {
        let exact_org_latched = store.latched_banned_orgs.contains(cur_org);
        let unattributed_latched =
            !exact_org_latched && store.latched_banned_orgs.contains("__unattributed_local_ban__");
        let latched_at_opt = store.latched_banned_at_ms.get(cur_org).copied();
        let unattr_latched_at = store
            .latched_banned_at_ms
            .get("__unattributed_local_ban__")
            .copied()
            .unwrap_or(0);
        let cur_org_still_banned_in_logs =
            does_local_ban_apply_to_org(&local.desktop, Some(cur_org), local.all_observed_org_prefixes.len());
        let is_cloud_confirmed_healthy = |c: &ProfileCloudCache| -> bool {
            !cur_org_still_banned_in_logs
                && latched_at_opt.is_some_and(|latched_ts| {
                    c.last_snapshot.as_ref().is_some_and(|s| {
                        s.verified_at_ms > latched_ts
                            && !s.is_banned
                            && s.chat_available
                            && s.chat_probe_state == "ok"
                    })
                })
        };
        let is_unattr_cleared_by_healthy_cloud = |c: &ProfileCloudCache| -> bool {
            local.desktop.unattributed_ban_hits == 0
                && c.last_snapshot.as_ref().is_some_and(|s| {
                    s.verified_at_ms > unattr_latched_at
                        && !s.is_banned
                        && s.chat_available
                        && s.chat_probe_state == "ok"
                })
        };
        if let Some(mut bucket) = store.org_snapshots.get(cur_org).cloned() {
            if exact_org_latched && !is_cloud_confirmed_healthy(&bucket) {
                mark_cache_ban_latched(&mut bucket);
            } else if unattributed_latched && !is_unattr_cleared_by_healthy_cloud(&bucket) {
                mark_cache_unattributed_ban_residue(&mut bucket);
            }
            return Some(bucket);
        }
        if let Some(prof) = store.profiles.get(profile_id) {
            let cached_org = prof
                .last_snapshot
                .as_ref()
                .and_then(|s| s.org_id_prefix8.as_deref())
                .or(prof.bound_org_prefix8.as_deref())
                .map(|s| s.trim().to_ascii_lowercase());
            if cached_org.as_deref() == Some(cur_org.as_str()) {
                let mut cloned = prof.clone();
                if exact_org_latched && !is_cloud_confirmed_healthy(&cloned) {
                    mark_cache_ban_latched(&mut cloned);
                } else if unattributed_latched && !is_unattr_cleared_by_healthy_cloud(&cloned) {
                    mark_cache_unattributed_ban_residue(&mut cloned);
                }
                return Some(cloned);
            }
        }
        if exact_org_latched || unattributed_latched {
            let mut latched_only = ProfileCloudCache {
                profile_id: profile_id.to_string(),
                bound_org_prefix8: Some(cur_org.clone()),
                ..Default::default()
            };
            if exact_org_latched {
                mark_cache_ban_latched(&mut latched_only);
            } else {
                // 无归属旧封号残留遇到新登录的不同 cur_org 时，仅作为 <=55 环境污染残留提醒，不直接误锁新健康号为 <=15 永封
                mark_cache_unattributed_ban_residue(&mut latched_only);
            }
            return Some(latched_only);
        }
        return None;
    }

    let has_any_local_auth = !local.desktop.org_id_prefixes.is_empty()
        || local.credentials.exists
        || local.claude_json.org_uuid_prefix8.is_some();
    let mut fallback = store.profiles.get(profile_id).cloned();
    if has_any_local_auth && !store.latched_banned_orgs.is_empty() {
        let entry = fallback.get_or_insert_with(|| ProfileCloudCache {
            profile_id: profile_id.to_string(),
            ..Default::default()
        });
        mark_cache_ban_latched(entry);
    }
    fallback
}

/// 双端完整清理登录态后使默认主档案云端缓存失效，并全量解除本地封禁锁存
pub fn invalidate_profile_cloud_cache(path: &Path, profile_id: &str) {
    invalidate_profile_cloud_cache_scoped(path, profile_id, true, true, None);
}

/// FIX-06 S6：按实际双端清理范围或剩余活跃 CLI `org` 精准解锁 `latched_banned_orgs`，避免只清桌面端时把仍残留在 CLI 的被封 `org` 洗白
pub fn invalidate_profile_cloud_cache_scoped(
    path: &Path,
    profile_id: &str,
    cleaned_desktop_auth: bool,
    cleaned_cli_auth: bool,
    remaining_cli_org: Option<&str>,
) {
    if !path.exists() {
        return;
    }
    let keep_cli = if !cleaned_cli_auth {
        remaining_cli_org
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let _ = mutate_audit_cache_store(path, |store| { // 写失败已在 mutate_audit_cache_store 内留痕（cache_write_failed）；缓存落盘失败不阻断审计主流程
        let removed = store.profiles.remove(profile_id).is_some();
        let mut cleared_latch = false;
        if cleaned_desktop_auth && cleaned_cli_auth {
            cleared_latch =
                !store.latched_banned_orgs.is_empty() || !store.latched_banned_at_ms.is_empty();
            store.latched_banned_orgs.clear();
            store.latched_banned_at_ms.clear();
        } else if cleaned_desktop_auth {
            let before_len = store.latched_banned_orgs.len();
            if let Some(ref keep_org) = keep_cli {
                store.latched_banned_orgs.retain(|k| k == keep_org);
                store.latched_banned_at_ms.retain(|k, _| k == keep_org);
            } else {
                store.latched_banned_orgs.clear();
                store.latched_banned_at_ms.clear();
            }
            cleared_latch = store.latched_banned_orgs.len() != before_len;
        }
        (removed || cleared_latch, ())
    });
}

/// 仅失效指定 `profile_id` 槽位的云端缓存，严格保留桌面端 `latched_banned_orgs` 封号闩锁（供仅清 `logs` 或单项清理 CLI 凭据使用，防洗白桌面端封号残留）
pub fn invalidate_profile_cloud_cache_preserve_ban_latch(path: &Path, profile_id: &str) {
    if !path.exists() {
        return;
    }
    let _ = mutate_audit_cache_store(path, |store| { // 写失败已在 mutate_audit_cache_store 内留痕（cache_write_failed）；缓存落盘失败不阻断审计主流程
        let removed = store.profiles.remove(profile_id).is_some();
        (removed, ())
    });
}

/// BUG-07 统一原语：按实际双端清理范围幂等失效云端缓存与封号闩锁（双端全清全解；仅清桌面端保留剩余 CLI org；仅清 CLI/日志保留全部闩锁）
pub fn invalidate_audit_cache_after_cleanup(
    path: &Path,
    profile_id: &str,
    touches_desktop_auth: bool,
    touches_cli_auth: bool,
    remaining_cli_org: Option<&str>,
) {
    if touches_desktop_auth && touches_cli_auth {
        invalidate_profile_cloud_cache(path, profile_id);
    } else if touches_desktop_auth {
        invalidate_profile_cloud_cache_scoped(path, profile_id, true, false, remaining_cli_org);
    } else {
        invalidate_profile_cloud_cache_preserve_ban_latch(path, profile_id);
    }
}

/// BAN-02b：只读核查审计缓存中是否存在针对当前备份目录活跃组织（或全局未归因）的封号实证，防止删 `.log` 或云端检出封号后借 `manual`/`clean`/`pre-restore` 备份绕过污染拦截
pub fn has_cached_ban_evidence_for_orgs(path: &Path, active_orgs: &[String]) -> bool {
    let Ok(raw) = obs::read_cache(path) else {
        return false;
    };
    let Ok(store) = obs::tap_json("cache_parse_failed", serde_json::from_str::<AuditCacheStore>(raw.trim_start_matches('\u{feff}')))
    else {
        return false;
    };
    if store
        .latched_banned_orgs
        .contains("__unattributed_local_ban__")
    {
        return true;
    }
    if active_orgs.is_empty() {
        if !store.latched_banned_orgs.is_empty() {
            return true;
        }
        return store
            .profiles
            .values()
            .any(|c| c.last_snapshot.as_ref().is_some_and(|s| s.is_banned));
    }
    for org in active_orgs {
        let norm = org.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if store.latched_banned_orgs.contains(&norm) {
            return true;
        }
        if store
            .org_snapshots
            .get(&norm)
            .is_some_and(|c| c.last_snapshot.as_ref().is_some_and(|s| s.is_banned))
        {
            return true;
        }
        if store.profiles.values().any(|c| {
            let p_org = c
                .last_snapshot
                .as_ref()
                .and_then(|s| s.org_id_prefix8.as_deref())
                .or(c.bound_org_prefix8.as_deref())
                .map(|s| s.trim().to_ascii_lowercase());
            p_org.as_deref() == Some(norm.as_str())
                && c.last_snapshot.as_ref().is_some_and(|s| s.is_banned)
        }) {
            return true;
        }
    }
    false
}

/// 读取已持久化的脱敏账号反查表（org_prefix8 -> KnownAccountMeta）
pub fn load_known_accounts_map(path: &Path) -> HashMap<String, KnownAccountMeta> {
    let Ok(raw) = obs::read_cache(path) else {
        return HashMap::new();
    };
    let Ok(store) = obs::tap_json("cache_parse_failed", serde_json::from_str::<AuditCacheStore>(raw.trim_start_matches('\u{feff}')))
    else {
        return HashMap::new();
    };
    let mut map = store.known_accounts;
    // 兼容历史缓存：把已保存的 profile.last_snapshot 也补进反查表
    for prof in store.profiles.values() {
        if let Some(ref snap) = prof.last_snapshot {
            if let Some(ref org) = snap.org_id_prefix8 {
                let key = org.to_ascii_lowercase();
                map.entry(key.clone()).or_insert(KnownAccountMeta {
                    org_prefix8: key,
                    email_masked: snap.email_masked.clone(),
                    plan: Some(snap.plan.clone()).filter(|p| !p.is_empty() && p != "未知"),
                    source: "云端已识".into(),
                    updated_at_ms: snap.verified_at_ms,
                });
            }
        }
    }
    map
}

/// 全仓共用：在审计缓存中按 `org_prefix8`（或单号默认主档案）查找对应云端核验快照（优先 `org_snapshots`，再回退 `profiles` 与 `bound_org_prefix8`）
fn find_cached_snapshot_for_org<'a>(
    store: &'a AuditCacheStore,
    org_prefix8: Option<&str>,
) -> Option<&'a CloudProbeSnapshot> {
    if let Some(org) = org_prefix8.map(str::trim).filter(|s| !s.is_empty()) {
        let key = org.to_ascii_lowercase();
        store
            .org_snapshots
            .get(&key)
            .and_then(|c| c.last_snapshot.as_ref())
            .or_else(|| {
                store.profiles.values().find_map(|p| {
                    let s = p.last_snapshot.as_ref()?;
                    let matches_org = s
                        .org_id_prefix8
                        .as_deref()
                        .map(|o| o.eq_ignore_ascii_case(&key))
                        .unwrap_or(false)
                        || p.bound_org_prefix8
                            .as_deref()
                            .map(|o| o.eq_ignore_ascii_case(&key))
                            .unwrap_or(false);
                    if matches_org {
                        Some(s)
                    } else {
                        None
                    }
                })
            })
    } else {
        // ACC-P0-4：无明确 org_prefix8 时，若缓存存在多个历史组织，严禁跨号借用老 Free 快照静默降噪
        if store.org_snapshots.len() > 1 || store.known_accounts.len() > 1 {
            return None;
        }
        store
            .profiles
            .get("default")
            .and_then(|p| p.last_snapshot.as_ref())
            .or_else(|| {
                if store.org_snapshots.len() == 1 {
                    store
                        .org_snapshots
                        .values()
                        .next()
                        .and_then(|c| c.last_snapshot.as_ref())
                } else {
                    None
                }
            })
    }
}

/// 判断缓存中指定组织（或默认主档案）是否已由官方云端核验为「安全 Free 套餐」（无封禁、无 Portal 拦截、无待完成/过期 KYC）。
/// 仅供后台 `watchdog` 与 `account_audit` 统一 Free 套餐背景 OAuth 403 / auth_error 降噪口径，严禁对未知套餐、Pro/Max 或 KYC 异常账号放水。
pub fn is_known_safe_free_org_in_cache_path(path: &Path, org_prefix8: Option<&str>) -> bool {
    let Ok(raw) = obs::read_cache(path) else {
        return false;
    };
    let Ok(store) = obs::tap_json("cache_parse_failed", serde_json::from_str::<AuditCacheStore>(raw.trim_start_matches('\u{feff}')))
    else {
        return false;
    };

    let Some(snap) = find_cached_snapshot_for_org(&store, org_prefix8) else {
        return false;
    };
    // ACC-P0-4：强制校验 7 天 TTL，过期或未来异常时间戳 Free 快照永久失效，绝不压制后续新发生的真实 403
    let now_ms = chrono::Utc::now().timestamp_millis();
    let Some(snap_age_ms) = crate::config::elapsed_ms_checked(snap.verified_at_ms, now_ms) else {
        return false;
    };
    if snap_age_ms > CLOUD_CACHE_TTL_MS as u64 {
        return false;
    }
    if !snap.plan.eq_ignore_ascii_case("Free") {
        return false;
    }
    // 若本地台账已观测到该组织在旧云端核验后升级为付费套餐，绝不继续按旧 Free 快照放水降噪
    let lookup_org = org_prefix8
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| snap.org_id_prefix8.as_ref().map(|s| s.to_ascii_lowercase()));
    if let Some(ref k) = lookup_org {
        if let Some(known) = store.known_accounts.get(k) {
            if let Some(ref known_plan) = known.plan {
                if !known_plan.eq_ignore_ascii_case("Free")
                    && known_plan != "未知"
                    && known.updated_at_ms > snap.verified_at_ms
                {
                    return false;
                }
            }
        }
    }
    if snap.is_banned
        || snap.portal_hold
        || snap.appeals_redirect_enabled
        || !snap.chat_available
        || !snap.kyc_probe_ok
        || has_severe_cloud_flag(&snap.active_flag_types)
    {
        return false;
    }
    if disambiguate::is_kyc_blocked_status(snap.persona_kyc_status.as_deref()) {
        return false;
    }
    true
}

/// 单一原语：判断字符串是否为有效付费套餐标签（排除空串 / Free / 未知）
fn is_paid_plan_label(p: &str) -> bool {
    let t = p.trim();
    !t.is_empty() && !t.eq_ignore_ascii_case("Free") && t != "未知"
}

/// 单一原语：当云端缓存仍停留在旧 `Free` 快照时，联合检查本地桌面端与同组织 CLI 是否已观测到更新的付费套餐跃迁；
/// 若命中返回 `Some((付费套餐标签, 推断升级时间戳ms))`，主报告、HUD 与后台 watchdog 100% 复用此判定。
pub(crate) fn resolve_local_paid_override_for_cloud_free(
    local: &LocalAccountAudit,
    cloud_snap: Option<&CloudProbeSnapshot>,
    primary_matches_cli: bool,
) -> Option<(String, Option<i64>)> {
    let snap = cloud_snap?;
    if !snap.plan.eq_ignore_ascii_case("Free") {
        return None;
    }
    let cloud_verified_at_ms = snap.verified_at_ms;

    // 1. 桌面端付费信号（套餐日志或 plan-usage-history.json Free(u:{}) → 付费(fh/sd) 跃迁）
    let desktop_detected_paid = local
        .desktop
        .detected_plan
        .as_deref()
        .filter(|p| is_paid_plan_label(p));
    let desktop_plan_newer = desktop_detected_paid.is_some()
        && local
            .desktop
            .detected_plan_at_ms
            .map(|ts| ts > cloud_verified_at_ms)
            .unwrap_or(false);
    let desktop_usage_newer = local
        .desktop
        .inferred_paid_upgrade_at_ms
        .map(|ts| ts > cloud_verified_at_ms)
        .unwrap_or(false);
    if desktop_plan_newer || desktop_usage_newer {
        let label = desktop_detected_paid
            .map(ToString::to_string)
            .unwrap_or_else(|| "已付费".to_string());
        let upgrade_ts = local
            .desktop
            .inferred_paid_upgrade_at_ms
            .filter(|&ts| ts > cloud_verified_at_ms)
            .or_else(|| local.desktop.detected_plan_at_ms.filter(|&ts| ts > cloud_verified_at_ms));
        return Some((label, upgrade_ts));
    }

    // 2. 同组织 CLI 本地凭据 / ~/.claude.json 付费信号（解决纯 CLI 或仅 CLI 升级被旧 Free 快照锁死 7 天的问题）
    if primary_matches_cli {
        let cli_paid_label = local
            .claude_json
            .plan_label
            .as_deref()
            .filter(|p| is_paid_plan_label(p))
            .map(ToString::to_string)
            .or_else(|| {
                local_scan::normalize_plan_label(
                    None,
                    local.credentials.subscription_type.as_deref(),
                    local.credentials.rate_limit_tier.as_deref(),
                )
                .filter(|p| is_paid_plan_label(p))
            });
        if let Some(plan) = cli_paid_label {
            let sub_created_ms = local
                .claude_json
                .subscription_created_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.timestamp_millis());
            let latest_cli_ts = [
                sub_created_ms,
                local.claude_json.modified_at_ms,
                local.credentials.modified_at_ms,
            ]
            .into_iter()
            .flatten()
            .max();
            if latest_cli_ts.map(|ts| ts > cloud_verified_at_ms).unwrap_or(false) {
                return Some((plan, sub_created_ms.filter(|&ts| ts > cloud_verified_at_ms).or(latest_cli_ts)));
            }
        }
    }

    None
}

/// 使用默认审计缓存路径判断指定组织（或默认主档案）是否为安全 Free 套餐；
/// 额外轻量核对当前本地 CLI 与桌面端 `plan-usage-history` 升级信号，防止用户在旧 Free 缓存有效期内升级 Pro 后被后台 watchdog 误吞真实 OAuth 403。
pub fn is_known_safe_free_org_from_cache(org_prefix8: Option<&str>) -> bool {
    let cache_path = default_audit_cache_path();
    let cli_dir = crate::config::resolve_claude_cli_dir();
    let claude_json_path = crate::config::resolve_claude_json_path();
    let desktop_roots = local_scan::discover_desktop_data_dirs(
        dirs::data_local_dir().as_deref(),
        dirs::config_dir().as_deref(),
    );
    is_known_safe_free_org_with_local_signals(
        &cache_path,
        org_prefix8,
        cli_dir.as_deref(),
        claude_json_path.as_deref(),
        &desktop_roots,
    )
}

/// 可参数化单测的 Free 安全降噪判定原语（与 `is_known_safe_free_org_in_cache_path` 共用 `find_cached_snapshot_for_org` 100% 同源，并同步核查桌面端 `plan-usage-history` 升级信号）
pub(crate) fn is_known_safe_free_org_with_local_signals(
    cache_path: &Path,
    org_prefix8: Option<&str>,
    cli_dir: Option<&Path>,
    claude_json_path: Option<&Path>,
    desktop_roots: &[local_scan::DesktopDataRoot],
) -> bool {
    if !is_known_safe_free_org_in_cache_path(cache_path, org_prefix8) {
        return false;
    }
    let store = load_audit_cache_store(cache_path);
    let Some(snap) = find_cached_snapshot_for_org(&store, org_prefix8) else {
        return false;
    };
    let now_ms = Utc::now().timestamp_millis();
    let claude_json = local_scan::scan_claude_json(claude_json_path, now_ms);
    let credentials = local_scan::scan_credentials_meta(cli_dir, now_ms);
    let target_org = org_prefix8
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(snap.org_id_prefix8.as_deref());
    let matches_cli = match (claude_json.org_uuid_prefix8.as_deref(), target_org) {
        (Some(c), Some(t)) => c.eq_ignore_ascii_case(t),
        (None, _) => credentials.exists,
        _ => false,
    };
    let mut desktop = local_scan::DesktopLogsSummary::default();
    if !desktop_roots.is_empty() {
        let usage_detail = local_scan::scan_desktop_plan_usage_detail_for_org(
            desktop_roots,
            target_org,
        );
        desktop.inferred_paid_upgrade_at_ms = usage_detail.inferred_paid_upgrade_at_ms;
        desktop.inferred_upgrade_org_prefix8 = usage_detail.inferred_upgrade_org_prefix8;
    }
    let probe_local = LocalAccountAudit {
        claude_json,
        credentials,
        desktop,
        ..Default::default()
    };
    resolve_local_paid_override_for_cloud_free(&probe_local, Some(snap), matches_cli).is_none()
}

/// 单独登记一条脱敏账号元数据（即使本次核验因需切换确认未覆盖主档案，也保留脱敏邮箱映射供提示与清理弹窗使用）
pub fn record_known_account_meta(path: &Path, meta: KnownAccountMeta) {
    let key = meta.org_prefix8.trim().to_ascii_lowercase();
    if key.is_empty() {
        return;
    }
    let _guard = audit_cache_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(parent) = path.parent() {
        obs::swallow("cache_mkdir_failed", fs::create_dir_all(parent));
    }
    let mut store = load_audit_cache_store_unlocked(path);
    store.version = 2;
    store.known_accounts.insert(key, meta);
    if let Ok(body) = serde_json::to_string_pretty(&store) {
        obs::swallow("known_accounts_write_failed", atomic_write_text(path, &body, "保存已知账号映射失败"));
    }
}

fn write_audit_cache_store_unlocked(path: &Path, store: &AuditCacheStore) -> Result<(), String> {
    let body = serde_json::to_string_pretty(store)
        .map_err(|e| format!("序列化账户审计缓存失败: {e}"))?;
    atomic_write_text(path, &body, "保存账户审计缓存失败")
}

/// 在单把进程内互斥锁下完成「加载 → 修改 → 原子落盘」完整事务，杜绝并发审计/核验/删除的 Lost Update
fn mutate_audit_cache_store<R, F>(path: &Path, f: F) -> Result<R, String>
where
    F: FnOnce(&mut AuditCacheStore) -> (bool, R),
{
    let _guard = audit_cache_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_audit_cache_store_unlocked(path);
    let (dirty, res) = f(&mut store);
    if dirty {
        store.version = 2;
        obs::tap("cache_write_failed", "serialize_or_io", write_audit_cache_store_unlocked(path, &store))?;
    }
    Ok(res)
}

fn empty_audit_cache_store() -> AuditCacheStore {
    AuditCacheStore {
        version: 2,
        profiles: HashMap::new(),
        org_snapshots: HashMap::new(),
        known_accounts: HashMap::new(),
        account_history: HashMap::new(),
        latched_banned_orgs: std::collections::BTreeSet::new(),
        latched_banned_at_ms: HashMap::new(),
    }
}

fn sanitize_audit_cache_store(mut store: AuditCacheStore) -> AuditCacheStore {
    for prof in store.profiles.values_mut().chain(store.org_snapshots.values_mut()) {
        if let Some(ref mut snap) = prof.last_snapshot {
            subscription_label::sanitize_legacy_cloud_snapshot_subscription_cycle(snap);
        }
    }
    for rec in store.account_history.values_mut() {
        subscription_label::sanitize_historical_audit_report_subscription_cycle(&mut rec.report);
    }
    store
}
fn load_audit_cache_store_unlocked(path: &Path) -> AuditCacheStore {
    let Ok(raw) = obs::read_cache(path) else { return empty_audit_cache_store(); };
    match serde_json::from_str::<AuditCacheStore>(raw.trim_start_matches('\u{feff}')) {
        Ok(store) => sanitize_audit_cache_store(store),
        Err(e) => {
            // 缓存 JSON 损坏时先保留 .corrupt 备份副本供手工抢救，绝不无痕抹空
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let corrupt_backup = path.with_file_name(format!(
                "{}.corrupt-{ts}",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "account-audit-cache.json".into())
            ));
            obs::swallow("cache_corrupt_backup_failed", crate::config::backup_file_safe(path, &corrupt_backup, 16 * 1024 * 1024));
            crate::logger::log_warn(
                "account_audit",
                format!("账户审计缓存 JSON 解析失败({e})，已保留损坏副本 {:?} 并以空态降级恢复", corrupt_backup),
            );
            empty_audit_cache_store()
        }
    }
}

fn load_audit_cache_store(path: &Path) -> AuditCacheStore {
    let _guard = audit_cache_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    load_audit_cache_store_unlocked(path)
}

/// 按 org_prefix8 读取该账号专属云端核验缓存（用于避免跨号串累加 verifyCount）
pub fn load_org_cloud_cache(path: &Path, org_prefix8: &str) -> Option<ProfileCloudCache> {
    let key = org_prefix8.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    let store = load_audit_cache_store(path);
    if let Some(bucket) = store.org_snapshots.get(&key) {
        return Some(bucket.clone());
    }
    for prof in store.profiles.values() {
        let cached_org = prof
            .last_snapshot
            .as_ref()
            .and_then(|s| s.org_id_prefix8.as_deref())
            .or(prof.bound_org_prefix8.as_deref())
            .map(|s| s.trim().to_ascii_lowercase());
        if cached_org.as_deref() == Some(key.as_str()) {
            return Some(prof.clone());
        }
    }
    None
}

pub fn save_profile_cloud_cache(
    path: &Path,
    raw_cache: &ProfileCloudCache,
) -> Result<(), String> {
    let mut cleaned = raw_cache.clone();
    for suf in [BAN_LATCHED_SUFFIX, BAN_RESIDUE_ONLY_SUFFIX] {
        if let Some(stripped) = cleaned.profile_id.strip_suffix(suf) {
            cleaned.profile_id = stripped.to_string();
        }
    }
    let cache = &cleaned;
    mutate_audit_cache_store(path, |store| {
        // 覆盖 profiles[profile_id] 之前，先抢救原有旧号快照至 org_snapshots 与 known_accounts，绝不丢历史！
        if let Some(prev_prof) = store.profiles.get(&cache.profile_id).cloned() {
            let prev_org = prev_prof
                .last_snapshot
                .as_ref()
                .and_then(|s| s.org_id_prefix8.as_deref())
                .or(prev_prof.bound_org_prefix8.as_deref())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(old_key) = prev_org {
                store.org_snapshots.entry(old_key.clone()).or_insert_with(|| prev_prof.clone());
                if let Some(ref snap) = prev_prof.last_snapshot {
                    store.known_accounts.entry(old_key.clone()).or_insert(KnownAccountMeta {
                        org_prefix8: old_key,
                        email_masked: snap.email_masked.clone(),
                        plan: Some(snap.plan.clone()).filter(|p| !p.is_empty() && p != "未知"),
                        source: "云端已识".into(),
                        updated_at_ms: snap.verified_at_ms,
                    });
                }
            }
        }

        if let Some(ref snap) = cache.last_snapshot {
            // R2-P1-1：无 UUID 封号二次确认落盘时（snap.org_id_prefix8 == None）同步按 bound_org_prefix8 覆写 org_snapshots，
            // 杜绝重载/刷新时被旧健康 org_snapshots 覆写回弹为假绿灯
            let effective_org = snap
                .org_id_prefix8
                .as_deref()
                .or(cache.bound_org_prefix8.as_deref())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(key) = effective_org {
                store.org_snapshots.insert(key.clone(), cache.clone());
                if snap.org_id_prefix8.is_some() {
                    store.known_accounts.insert(
                        key.clone(),
                        KnownAccountMeta {
                            org_prefix8: key,
                            email_masked: snap.email_masked.clone(),
                            plan: Some(snap.plan.clone()).filter(|p| !p.is_empty() && p != "未知"),
                            source: "云端已识".into(),
                            updated_at_ms: snap.verified_at_ms,
                        },
                    );
                }
            }
        }
        store.profiles.insert(cache.profile_id.clone(), cache.clone());
        (true, ())
    })
}

/// 将完整脱敏审计报告按 `org_id_prefix8` 持久化到历史档案库（严禁存任何明文 sk/Cookie；清空登录态时保留）
pub fn upsert_account_history_from_report(
    path: &Path,
    report: &AccountAuditReport,
) -> Result<(), String> {
    let Some(org_key) = report
        .org_id_prefix8
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };

    mutate_audit_cache_store(path, |store| {
        // 确保存入历史快照的报告本身不嵌套 archived_accounts，防止 JSON 膨胀
        let mut snap_report = report.clone();
        snap_report.archived_accounts.clear();

        // 若该 org 此前已有云端核验过的历史记录，而当前仅是未核验本地扫描且没有更新的云端快照，
        // 仅在当前也是云端已核验、或原历史未核验时覆盖，避免离线回扫抹掉旧云端快照详情
        let preserve_prev_cloud = store
            .account_history
            .get(&org_key)
            .map(|prev| prev.report.cloud_verified && !snap_report.cloud_verified)
            .unwrap_or(false);
        if !preserve_prev_cloud {
            store.account_history.insert(
                org_key.clone(),
                AccountHistoryRecord {
                    org_prefix8: org_key.clone(),
                    updated_at_ms: snap_report.audited_at_ms,
                    report: snap_report.clone(),
                },
            );
        }

        // 同步维护脱敏元数据索引（仅当包含真实脱敏邮箱 `@` 且非占位标签时才更新，绝不拿占位文案覆盖已有真脱敏邮箱）
        let entry_email = if snap_report.email_masked.contains('@')
            && !snap_report.email_masked.starts_with("桌面端账号")
            && !snap_report.email_masked.starts_with("桌面端+CLI 账号")
            && !snap_report.email_masked.starts_with("已核验账号")
            && !snap_report.email_masked.starts_with("CLI 账号")
            && snap_report.email_masked != "未检测到本机账号"
        {
            Some(snap_report.email_masked.clone())
        } else {
            None
        };
        let entry_plan = Some(snap_report.plan.clone()).filter(|p| !p.is_empty() && p != "未知");
        store
            .known_accounts
            .entry(org_key.clone())
            .and_modify(|existing| {
                if entry_email.is_some() {
                    existing.email_masked = entry_email.clone();
                }
                if entry_plan.is_some() {
                    existing.plan = entry_plan.clone();
                }
                existing.updated_at_ms = existing.updated_at_ms.max(snap_report.audited_at_ms);
            })
            .or_insert(KnownAccountMeta {
                org_prefix8: org_key,
                email_masked: entry_email,
                plan: entry_plan,
                source: if snap_report.cloud_verified {
                    "云端已识".into()
                } else {
                    "本地已识".into()
                },
                updated_at_ms: snap_report.audited_at_ms,
            });

        // 控制历史档案最大数量，超过上限按最久未更新淘汰
        if store.account_history.len() > MAX_ACCOUNT_HISTORY_ENTRIES {
            let mut keys_by_age: Vec<(String, i64)> = store
                .account_history
                .iter()
                .map(|(k, v)| (k.clone(), v.updated_at_ms))
                .collect();
            keys_by_age.sort_by_key(|(_, ts)| *ts);
            let remove_cnt = store.account_history.len() - MAX_ACCOUNT_HISTORY_ENTRIES;
            for (old_k, _) in keys_by_age.into_iter().take(remove_cnt) {
                store.account_history.remove(&old_k);
            }
        }
        (true, ())
    })
}

fn summary_from_history_report(org_key: &str, r: &AccountAuditReport, has_full: bool) -> ArchivedAccountSummary {
    ArchivedAccountSummary {
        org_prefix8: org_key.to_string(),
        email_masked: r.email_masked.clone(),
        plan: r.plan.clone(),
        merchant_channel: r.merchant_channel.clone(),
        workspace_geo: r.workspace_geo.clone(),
        exit_country: r.exit_country.clone(),
        score: r.score_result.score,
        score_level: r.score_result.level.clone(),
        score_level_label: r.score_result.level_label.clone(),
        score_color_token: r.score_result.color_token.clone(),
        cloud_verified: r.cloud_verified,
        verify_count: r.verify_count,
        has_danger_issue: r.has_danger_issue,
        pending_issue_count: r.pending_issue_count,
        persona_kyc_status: r
            .cloud_snapshot
            .as_ref()
            .and_then(|s| s.persona_kyc_status.clone()),
        has_monitoring_notice: r
            .cloud_snapshot
            .as_ref()
            .map(|s| s.has_monitoring_notice)
            .unwrap_or(false),
        is_banned: r
            .cloud_snapshot
            .as_ref()
            .map(|s| s.is_banned)
            .unwrap_or(false),
        portal_hold: r
            .cloud_snapshot
            .as_ref()
            .map(|s| s.portal_hold)
            .unwrap_or(false),
        five_hour_pct: r.quota.five_hour_pct,
        seven_day_pct: r.quota.seven_day_pct,
        audited_at_ms: r.audited_at_ms,
        has_full_report: has_full,
    }
}

/// 合成一份仅基于历史云端快照/脱敏元数据的只读历史报告（向下兼容 v1 升级前的老号记录）
fn synthesize_legacy_history_report(
    org_key: &str,
    cloud_cache: Option<&ProfileCloudCache>,
    known: Option<&KnownAccountMeta>,
) -> AccountAuditReport {
    let now_ms = cloud_cache
        .and_then(|c| c.last_verified_at_ms)
        .or_else(|| known.map(|k| k.updated_at_ms))
        .unwrap_or_else(|| Utc::now().timestamp_millis());
    let mut local = LocalAccountAudit {
        profile_id: format!("history:{org_key}"),
        scanned_at_ms: now_ms,
        ..Default::default()
    };
    local.desktop.latest_active_org_prefix = Some(org_key.to_string());
    local.desktop.org_id_prefixes = vec![org_key.to_string()];

    let mut known_map = HashMap::new();
    if let Some(k) = known {
        known_map.insert(org_key.to_string(), k.clone());
    }
    let runtime = RuntimeGuardContext {
        clash_port: 7890,
        clash_online: true,
        tun_online: true,
        group_rules_ok: true,
        fake_ip_dns_ok: true,
        auto_kill_switch_enabled: true,
        exit_country: cloud_cache
            .and_then(|c| c.last_snapshot.as_ref())
            .and_then(|s| s.edge_country.clone()),
        exit_colo: cloud_cache
            .and_then(|c| c.last_snapshot.as_ref())
            .and_then(|s| s.edge_colo.clone()),
        ..Default::default()
    };
    let mut report = build_account_audit_report_with_known(local, cloud_cache, &runtime, &known_map);
    if report.email_masked.starts_with("桌面端账号") {
        if let Some(em) = known.and_then(|k| k.email_masked.clone()) {
            report.email_masked = em;
        }
    }
    if report.plan == "未知" {
        if let Some(pl) = known.and_then(|k| k.plan.clone()) {
            report.plan = pl;
        }
    }
    report.audited_at_ms = now_ms;
    report.archived_accounts.clear();
    report
}

/// 汇总所有历史已审计账号摘要（排除当前主号，按最后审计时间倒序；自动兼容 v1 老号记录与 org_snapshots 融合）
pub fn load_archived_account_summaries(
    path: &Path,
    exclude_org: Option<&str>,
) -> Vec<ArchivedAccountSummary> {
    let store = load_audit_cache_store(path);
    let exclude_lower = exclude_org
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut map: HashMap<String, ArchivedAccountSummary> = HashMap::new();

    for (org_key, rec) in &store.account_history {
        let lower = org_key.trim().to_ascii_lowercase();
        if lower.is_empty() || exclude_lower.as_deref() == Some(lower.as_str()) {
            continue;
        }
        // B5 修复：若旧 history 为未核验本地快照但 org_snapshots 已有云端快照，优先融合展示云端实证
        if !rec.report.cloud_verified {
            if let Some(org_cache) = store.org_snapshots.get(&lower) {
                let synth = synthesize_legacy_history_report(
                    &lower,
                    Some(org_cache),
                    store.known_accounts.get(&lower),
                );
                map.insert(
                    lower.clone(),
                    summary_from_history_report(&lower, &synth, true),
                );
                continue;
            }
        }
        map.insert(
            lower.clone(),
            summary_from_history_report(&lower, &rec.report, true),
        );
    }

    for (org_key, cache) in &store.org_snapshots {
        let lower = org_key.trim().to_ascii_lowercase();
        if lower.is_empty()
            || exclude_lower.as_deref() == Some(lower.as_str())
            || map.contains_key(&lower)
        {
            continue;
        }
        let synth = synthesize_legacy_history_report(
            &lower,
            Some(cache),
            store.known_accounts.get(&lower),
        );
        map.insert(
            lower.clone(),
            summary_from_history_report(&lower, &synth, true),
        );
    }

    for (org_key, meta) in &store.known_accounts {
        let lower = org_key.trim().to_ascii_lowercase();
        if lower.is_empty()
            || exclude_lower.as_deref() == Some(lower.as_str())
            || map.contains_key(&lower)
        {
            continue;
        }
        let synth = synthesize_legacy_history_report(&lower, None, Some(meta));
        map.insert(
            lower.clone(),
            summary_from_history_report(&lower, &synth, false),
        );
    }

    let mut list: Vec<ArchivedAccountSummary> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.audited_at_ms
            .cmp(&a.audited_at_ms)
            .then_with(|| a.org_prefix8.cmp(&b.org_prefix8))
    });
    list
}

/// 读取指定历史账号的完整脱敏只读报告快照（供用户点击切换查看历史评分与账户状态；自动融合 org_snapshots）
pub fn load_account_history_report(path: &Path, org_prefix8: &str) -> Option<AccountAuditReport> {
    let key = org_prefix8.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    let store = load_audit_cache_store(path);
    if let Some(rec) = store.account_history.get(&key) {
        if !rec.report.cloud_verified {
            if let Some(org_cache) = store.org_snapshots.get(&key) {
                return Some(synthesize_legacy_history_report(
                    &key,
                    Some(org_cache),
                    store.known_accounts.get(&key),
                ));
            }
        }
        return Some(rec.report.clone());
    }
    if let Some(cache) = store.org_snapshots.get(&key) {
        return Some(synthesize_legacy_history_report(
            &key,
            Some(cache),
            store.known_accounts.get(&key),
        ));
    }
    if let Some(meta) = store.known_accounts.get(&key) {
        return Some(synthesize_legacy_history_report(&key, None, Some(meta)));
    }
    None
}

/// 删除单条历史账号归档记录（同步移除 history / org_snapshots / known_accounts 中该组织条目，并保留其余账号完好）
pub fn delete_account_history_entry(path: &Path, org_prefix8: &str) -> Result<bool, String> {
    let key = org_prefix8.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Ok(false);
    }
    mutate_audit_cache_store(path, |store| {
        let mut removed = false;
        if store.account_history.remove(&key).is_some() {
            removed = true;
        }
        if store.org_snapshots.remove(&key).is_some() {
            removed = true;
        }
        if store.known_accounts.remove(&key).is_some() {
            removed = true;
        }
        let matching_profiles: Vec<String> = store
            .profiles
            .iter()
            .filter_map(|(pid, prof)| {
                let p_org = prof
                    .last_snapshot
                    .as_ref()
                    .and_then(|s| s.org_id_prefix8.as_deref())
                    .or(prof.bound_org_prefix8.as_deref())
                    .map(|s| s.trim().to_ascii_lowercase());
                if p_org.as_deref() == Some(key.as_str()) {
                    Some(pid.clone())
                } else {
                    None
                }
            })
            .collect();
        for pid in matching_profiles {
            store.profiles.remove(&pid);
            removed = true;
        }
        (removed, removed)
    })
}

/// 统一格式化任意 `org_prefix8` 的脱敏可读账号标签（绝不再只显示孤立的 8 位组织号）
pub fn format_org_account_label(
    org_prefix8: &str,
    local: &LocalAccountAudit,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> String {
    let key = org_prefix8.trim().to_ascii_lowercase();
    if key.is_empty() {
        return "未知账号".into();
    }
    let in_desktop = local
        .desktop
        .org_id_prefixes
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&key));
    let in_cli = local
        .claude_json
        .org_uuid_prefix8
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case(&key))
        .unwrap_or(false);

    let source_tag = match (in_desktop, in_cli) {
        (true, true) => "桌面端+CLI",
        (true, false) => "桌面端",
        (false, true) => "CLI",
        (false, false) => "本机记录",
    };

    // 1. CLI 当前 ~/.claude.json
    if in_cli {
        if let Some(ref em) = local.claude_json.email_masked {
            let plan = local.claude_json.plan_label.as_deref().unwrap_or("");
            return if !plan.is_empty() && plan != "未知" {
                format!("{em} ({plan} · {source_tag} · {key})")
            } else {
                format!("{em} ({source_tag} · {key})")
            };
        }
    }

    // 2. CLI 历史备份 ~/.claude/backups/
    if let Some(b) = local
        .hygiene
        .backup_accounts
        .iter()
        .find(|b| b.org_prefix.eq_ignore_ascii_case(&key))
    {
        if let Some(ref em) = b.email_masked {
            let plan = b.plan_label.as_deref().unwrap_or("");
            let src = if in_desktop { "桌面端/备份" } else { "CLI备份" };
            return if !plan.is_empty() && plan != "未知" {
                format!("{em} ({plan} · {src} · {key})")
            } else {
                format!("{em} ({src} · {key})")
            };
        }
    }

    // 3. 脱敏云端缓存反查表（曾核验过该组织的桌面端/网页端号）
    if let Some(known) = known_map.get(&key) {
        if let Some(ref em) = known.email_masked {
            let plan = known.plan.as_deref().unwrap_or("");
            return if !plan.is_empty() && plan != "未知" {
                format!("{em} ({plan} · {source_tag} · {key})")
            } else {
                format!("{em} ({source_tag} · {key})")
            };
        }
    }

    // 4. 纯桌面端日志/配置未含邮箱时，明确标出端来源，不让用户只看一串冷冰冰的哈希
    if in_desktop {
        format!("桌面端账号 (本地不含邮箱 · org {key})")
    } else if in_cli {
        format!("CLI 账号 (org {key})")
    } else {
        format!("未识别邮箱账号 (org {key})")
    }
}

/// 控制台专用脱敏账号显示标签（严禁输出任何 8 位组织号、`org xxx` 或主号字样）
pub fn format_org_account_label_for_console(
    org_prefix8: &str,
    local: &LocalAccountAudit,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> String {
    let key = org_prefix8.trim().to_ascii_lowercase();
    if key.is_empty() {
        return "当前已登录账号".into();
    }
    let in_desktop = local
        .desktop
        .org_id_prefixes
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&key));
    let in_cli = local
        .claude_json
        .org_uuid_prefix8
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case(&key))
        .unwrap_or(false);

    let source_tag = match (in_desktop, in_cli) {
        (true, true) => "桌面端+CLI",
        (true, false) => "桌面端",
        (false, true) => "CLI",
        (false, false) => "本机记录",
    };

    if in_cli {
        if let Some(ref em) = local.claude_json.email_masked {
            let plan = local.claude_json.plan_label.as_deref().unwrap_or("");
            return if !plan.is_empty() && plan != "未知" {
                format!("{em}（{plan} · {source_tag}）")
            } else {
                format!("{em}（{source_tag}）")
            };
        }
    }

    if let Some(b) = local
        .hygiene
        .backup_accounts
        .iter()
        .find(|b| b.org_prefix.eq_ignore_ascii_case(&key))
    {
        if let Some(ref em) = b.email_masked {
            let plan = b.plan_label.as_deref().unwrap_or("");
            let src = if in_desktop { "桌面端/备份" } else { "CLI 备份" };
            return if !plan.is_empty() && plan != "未知" {
                format!("{em}（{plan} · {src}）")
            } else {
                format!("{em}（{src}）")
            };
        }
    }

    if let Some(known) = known_map.get(&key) {
        if let Some(ref em) = known.email_masked {
            let plan = known.plan.as_deref().unwrap_or("");
            return if !plan.is_empty() && plan != "未知" {
                format!("{em}（{plan} · {source_tag}）")
            } else {
                format!("{em}（{source_tag}）")
            };
        }
    }

    if in_desktop {
        "桌面端已登录账号".into()
    } else if in_cli {
        "CLI 已登录账号".into()
    } else {
        "本机已登录账号".into()
    }
}

/// 前端可视化展示用的多端已识别脱敏账号摘要
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedAccountBadge {
    pub org_prefix8: String,
    pub email_masked: Option<String>,
    pub plan: Option<String>,
    /// 来源端（如 "桌面端" / "CLI" / "桌面端+CLI" / "CLI备份" / "网页云端"）
    pub client_source: String,
    pub display_label: String,
    pub is_primary: bool,
}

/// 本机多端账号卫生 6 态穷举（控制台单号锁、账户审计、清理引导 100% 单一真源，杜绝打补丁与假绿谎报）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountHygieneState {
    /// 1. 双端均空（桌面端与 CLI 均无活跃登录态与污染残留），可安全登录新主号
    #[default]
    CleanEmpty,
    /// 2. 双端同号一致（桌面端与 CLI 均已登录且为同一健康账号，无失效凭据与内部跨号缓存）
    CleanSyncedSingle,
    /// 3. 单端活跃且另一端彻底干净（文案如实标明仅某端登录，绝不谎称“两端一致”）
    SingleSurfaceClean,
    /// 4. 单端存在失效凭据 / 同文件跨号交叉污染 / 旧号会话目录残留（黄灯预警，引导清理防连坐）
    SingleSurfaceStaleOrPolluted,
    /// 5. 双端混登不同账号或单端检出多个不同组织（红灯阻断，引导分项清理并可自主保留单端）
    CrossSurfaceMix,
    /// 6. 命中实锤封禁 / Portal 验证 / 跨组织 404 竞态（最高危红灯阻断）
    HighRiskBanContamination,
}

/// 本机多端账号拓扑（单一真源 DTO）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAccountTopology {
    pub hygiene_state: AccountHygieneState,
    pub headline: String,
    pub detail: String,
    /// "empty" | "single" | "multi"
    pub desktop_status: String,
    pub desktop_accounts: Vec<String>,
    /// "empty" | "active" | "stale_or_polluted"
    pub cli_status: String,
    pub cli_account: Option<String>,
    pub cli_stale_reasons: Vec<String>,
    pub session_dir_orphans: Vec<String>,
    /// 只要存在 CLI 登录态 / 缓存 / 凭据 / 历史备份任意一项即为 true，确保用户永远有权清理旧号
    pub has_cli_cleanup_target: bool,
}

fn collect_cli_stale_reasons(local: &LocalAccountAudit) -> Vec<String> {
    let cli_org = local.claude_json.org_uuid_prefix8.as_deref();
    let has_cli_cached_usage = local.claude_json.cached_usage.is_some();
    let mut cli_stale_reasons: Vec<String> = Vec::new();
    if local.claude_json.internal_account_mismatch {
        let a = local
            .claude_json
            .account_uuid_prefix8
            .as_deref()
            .unwrap_or("?");
        let b = local
            .claude_json
            .cached_usage_account_uuid_prefix8
            .as_deref()
            .unwrap_or("?");
        cli_stale_reasons.push(format!(
            "~/.claude.json 内部双账号交叉污染（oauth={a} ≠ cachedUsage={b}）"
        ));
    }
    if local.credentials.exists && local.credentials.is_expired == Some(true) {
        cli_stale_reasons.push("CLI 登录凭据 (.credentials.json) 已失效/过期".into());
    }
    if cli_org.is_none() && (local.credentials.exists || has_cli_cached_usage) {
        cli_stale_reasons.push("CLI 未登录但残留旧凭据或缓存".into());
    }
    if local.hygiene.backup_accounts.len() > 1 {
        cli_stale_reasons.push(format!(
            "~/.claude/backups/ 含 {} 个不同历史账号旧备份",
            local.hygiene.backup_accounts.len()
        ));
    } else if cli_org.is_none() && local.hygiene.backup_file_count > 0 {
        cli_stale_reasons.push(format!(
            "~/.claude/backups/ 仍残留 {} 份旧号备份",
            local.hygiene.backup_file_count
        ));
    }
    cli_stale_reasons
}

fn collect_session_dir_orphans(local: &LocalAccountAudit, cli_org: Option<&str>) -> Vec<String> {
    let mut active_prefixes: Vec<String> = local
        .desktop
        .org_id_prefixes
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if let Some(c) = cli_org {
        active_prefixes.push(c.to_ascii_lowercase());
    }
    if let Some(ref a) = local.claude_json.account_uuid_prefix8 {
        active_prefixes.push(a.to_ascii_lowercase());
    }
    local
        .desktop
        .session_dir_org_prefixes
        .iter()
        .filter(|p| {
            local.desktop.org_id_prefixes.is_empty()
                || !active_prefixes.iter().any(|a| a.eq_ignore_ascii_case(p))
        })
        .cloned()
        .collect()
}

/// 纯函数：基于本地扫描 + 受限号清单 + 跨号竞态数 + 已知脱敏映射，严格输出唯一 `LocalAccountTopology`
pub fn evaluate_account_topology(
    local: &LocalAccountAudit,
    restricted_orgs: &[String],
    cross_race_hits: usize,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> LocalAccountTopology {
    let fmt = |o: &str| format_org_account_label(o, local, known_map);

    // 1. 桌面端盘点
    let desktop_accounts: Vec<String> = local.desktop.org_id_prefixes.iter().map(|o| fmt(o)).collect();
    let desktop_status = match local.desktop.org_id_prefixes.len() {
        0 => "empty",
        1 => "single",
        _ => "multi",
    }
    .to_string();

    // 2. CLI 盘点（登录态、失效凭据、同文件跨号交叉缓存、历史旧备份）
    let cli_org = local.claude_json.org_uuid_prefix8.as_deref();
    let cli_account = cli_org.map(fmt);
    let has_cli_cached_usage = local.claude_json.cached_usage.is_some();
    let has_cli_presence = cli_org.is_some() || local.credentials.exists || has_cli_cached_usage;
    let has_cli_cleanup_target =
        has_cli_presence || local.hygiene.backup_file_count > 0;
    let cli_stale_reasons = collect_cli_stale_reasons(local);

    let cli_status = if !has_cli_presence && cli_stale_reasons.is_empty() {
        "empty"
    } else if !cli_stale_reasons.is_empty() {
        "stale_or_polluted"
    } else {
        "active"
    }
    .to_string();

    // 3. 桌面端 Claude-Data 会话目录残留提示（排除当前活跃账号自身目录）
    let session_dir_orphans = collect_session_dir_orphans(local, cli_org);

    // 4. 严格 6 态归类（P1-1：与 preflight 100% 同源豁免单一 accountId 关联多组织场景的多号混登误报）
    let mut merged_orgs_topo: Vec<String> = local.desktop.org_id_prefixes.clone();
    if let Some(c) = cli_org {
        if !merged_orgs_topo.iter().any(|x| x.eq_ignore_ascii_case(c)) {
            merged_orgs_topo.push(c.to_string());
        }
    }
    let total_cross_race = cross_race_hits + local.desktop.cross_org_404_hits;
    let has_ban_or_portal =
        local.desktop.account_banned_hits > 0 || !restricted_orgs.is_empty() || total_cross_race > 0;
    let same_account_multi_org = log_line_classifier::is_verified_same_account_multi_org(
        &merged_orgs_topo,
        &[],
        local,
        restricted_orgs,
        total_cross_race > 0,
        known_map,
    );
    let is_multi_or_cross_mix = !same_account_multi_org
        && (local.cross_client_org_mismatch || local.desktop.org_id_prefixes.len() > 1);

    let (hygiene_state, headline, detail) = if has_ban_or_portal {
        let mut reasons = Vec::new();
        if total_cross_race > 0 {
            reasons.push(format!("跨组织竞态 {total_cross_race} 次"));
        }
        if !restricted_orgs.is_empty() {
            let r_labels: Vec<String> = restricted_orgs.iter().map(|o| fmt(o)).collect();
            reasons.push(format!("含已受限/封禁号（{}）", r_labels.join(" / ")));
        } else if local.desktop.account_banned_hits > 0 {
            reasons.push(format!("封禁残留 {} 条", local.desktop.account_banned_hits));
        }
        (
            AccountHygieneState::HighRiskBanContamination,
            format!("高危连坐预警：{}，建议立即双端彻底备份清理", reasons.join("，")),
            "检测到实锤封禁/待验证记录或跨 orgId 竞态；登录健康新号前请先通过分项清单双端彻底清理残留。".into(),
        )
    } else if is_multi_or_cross_mix {
        let desk_str = if desktop_accounts.is_empty() {
            "无".into()
        } else {
            desktop_accounts.join(" / ")
        };
        let cli_str = cli_account.as_deref().unwrap_or("未登录");
        (
            AccountHygieneState::CrossSurfaceMix,
            format!("跨端混登预警：桌面端 [{desk_str}] 与 CLI [{cli_str}] 账号不一致"),
            "桌面端与 CLI 当前记录属于不同账号；打开分项清理弹窗可默认双端全清，也可取消勾选保留你想留的那一端。".into(),
        )
    } else if !cli_stale_reasons.is_empty() {
        let cli_str = cli_account.as_deref().unwrap_or("CLI 旧残留");
        let desk_note = if local.desktop.org_id_prefixes.is_empty() {
            "桌面端已清空"
        } else {
            "桌面端已登录"
        };
        (
            AccountHygieneState::SingleSurfaceStaleOrPolluted,
            format!(
                "{desk_note}，但 CLI 仍残留失效/跨号旧数据（{cli_str}）：{}",
                cli_stale_reasons.join("；")
            ),
            "若该 CLI 旧号已停用或封禁，继续在本机登录新号极易触发同机连坐！建议立即点击「清理 CLI 凭据与备份」或打开分项清理彻底洗净。".into(),
        )
    } else if local.desktop.org_id_prefixes.is_empty() && cli_org.is_none() {
        if !session_dir_orphans.is_empty() {
            (
                AccountHygieneState::SingleSurfaceStaleOrPolluted,
                format!(
                    "桌面端与 CLI 登录态已清空，但 Claude-Data 仍残留 {} 个历史账号会话目录（{}）",
                    session_dir_orphans.len(),
                    session_dir_orphans.join(" / ")
                ),
                "旧账号绑定的本地会话目录仍携带组织标识；登录新主号前建议打开分项清理勾选「账号绑定会话历史」彻底清空防跨号关联。".into(),
            )
        } else {
            (
                AccountHygieneState::CleanEmpty,
                "本机桌面端与 CLI 均已清空，无登录态与会话残留，可安全登录新主号".into(),
                "桌面端与 CLI 均未检测到活跃登录态或污染记录。".into(),
            )
        }
    } else if !local.desktop.org_id_prefixes.is_empty() && cli_org.is_some() {
        let same_label = desktop_accounts
            .first()
            .cloned()
            .or_else(|| cli_account.clone())
            .unwrap_or_else(|| "单一主号".into());
        if same_account_multi_org {
            (
                AccountHygieneState::CleanSyncedSingle,
                format!(
                    "同一账号关联 {} 个工作空间/组织（{}），单号多空间无跨号混登",
                    merged_orgs_topo.len(),
                    desktop_accounts.join(" / ")
                ),
                "桌面端与 CLI 实证归属同一 accountId 下的多个关联组织（如个人空间与 Team 组织），并非多账号混登。".into(),
            )
        } else {
            (
                AccountHygieneState::CleanSyncedSingle,
                format!("桌面端与 CLI 同号一致（{same_label}），无混登或跨 orgId 竞态"),
                "双端组织完全一致、无失效凭据与跨号残留。".into(),
            )
        }
    } else if !local.desktop.org_id_prefixes.is_empty() {
        let d_label = desktop_accounts[0].clone();
        if same_account_multi_org {
            (
                AccountHygieneState::SingleSurfaceClean,
                format!(
                    "仅桌面端已登录 · 同一账号关联 {} 个组织（{}），单号多空间无混登",
                    merged_orgs_topo.len(),
                    desktop_accounts.join(" / ")
                ),
                "当前单一 accountId 下关联多个工作空间/组织（如个人空间与 Team 组织），CLI 已清空，无多账号混登风险。".into(),
            )
        } else {
            (
                AccountHygieneState::SingleSurfaceClean,
                format!("仅桌面端已登录（{d_label}）· CLI 已清空，单端环境纯净"),
                "当前仅桌面端存在单一登录态，CLI 未登录且无残留，无跨端混登风险。".into(),
            )
        }
    } else {
        let c_label = cli_account.clone().unwrap_or_else(|| "CLI 账号".into());
        (
            AccountHygieneState::SingleSurfaceClean,
            format!("桌面端已清空 · 仅 CLI 保留登录态（{c_label}），如准备换新号请先清理 CLI 旧号"),
            "桌面端当前无登录态，仅 CLI 仍保留账号记录；若你打算在桌面端登录另一个新号，务必先一键清理 CLI 凭据与旧备份防连坐。".into(),
        )
    };

    LocalAccountTopology {
        hygiene_state,
        headline,
        detail,
        desktop_status,
        desktop_accounts,
        cli_status,
        cli_account,
        cli_stale_reasons,
        session_dir_orphans,
        has_cli_cleanup_target,
    }
}

/// 读取默认档案已持久化的永久绑定归属地（BUG-P1-16：优先按当前活跃 org 分桶查找，绝不把老号属地张冠李戴给新号）
pub fn load_bound_workspace_geo(profile_id: &str) -> Option<String> {
    let cache_path = default_audit_cache_path();
    let ctx = local_scan::ProfileContext::default_local(Some(profile_id.to_string()), None, None);
    let local = local_scan::scan_local_profile(&ctx);
    load_profile_cloud_cache_for_local(&cache_path, profile_id, &local)
        .and_then(|c| c.bound_workspace_geo)
}

/// 判断云端快照是否超过 7 天时效（系统时钟回拨时钳位为 0，绝不溢出为 u64::MAX）
pub fn cloud_cache_age_days(verified_at_ms: i64, now_ms: i64) -> u64 {
    let diff = now_ms.saturating_sub(verified_at_ms).max(0);
    (diff / 86_400_000) as u64
}

pub fn is_cloud_cache_stale(verified_at_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(verified_at_ms) > CLOUD_CACHE_TTL_MS
}

// ==================== 桌面端聚合审计报告 DTO ====================

/// 3 层零风控额度展示结果
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaDisplaySummary {
    pub five_hour_pct: Option<u32>,
    pub seven_day_pct: Option<u32>,
    /// 5h 滚动窗口重置时间（ISO-8601 UTC 字符串）
    #[serde(default)]
    pub five_hour_resets_at: Option<String>,
    /// 7d 滚动窗口重置时间（ISO-8601 UTC 字符串）
    #[serde(default)]
    pub seven_day_resets_at: Option<String>,
    /// 紧凑时间标签（如 "刚刚" / "2分钟前" / "9天前" / "暂无"）
    pub stamp_short: String,
    /// 数据来源短标签（如 "状态栏实时" / "桌面端缓存" / "CLI 缓存" / "手动核验" / "离线校正"）
    #[serde(default)]
    pub source_label: String,
    /// 完整来源悬浮提示（如 "状态栏实时 · 刚刚同步" / "桌面端缓存 · 2分钟前采样"）
    pub stamp_tooltip: String,
    /// 若缓存已过期且双端无活动/有活动，给出诚实校正提示
    pub five_hour_offline_note: Option<String>,
    /// 若 7d 窗口缓存已过 resets_at，给出诚实校正/旧缓存提示
    #[serde(default)]
    pub seven_day_offline_note: Option<String>,
    pub soft_locked: bool,
    pub source: DataSource,
}

/// 桌面端「实时异常日志流」单条消歧后事件
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogFlowItem {
    pub id: String,
    pub cat: String, // "403" | "net" | "other"
    pub denoised: bool,
    pub chip_label: String,
    pub chip_tone: String, // "danger" | "warn" | "neutral"
    pub title: String,
    pub desc: String,
    pub time_label: String,
    pub raw_sanitized: String,
    pub count: usize,
}

/// 桌面端运行时上下文（由 Tauri AppState 注入，核心逻辑不依赖 `AppHandle`）
#[derive(Debug, Clone, Default)]
pub struct RuntimeGuardContext {
    pub clash_online: bool,
    pub clash_port: u16,
    pub tun_online: bool,
    /// 策略组与全家桶规则是否已锁死（`node_group == Ok`）
    pub group_rules_ok: bool,
    /// Clash Fake-IP DNS 防泄漏是否已实测通过（`node_dns == Ok`）
    pub fake_ip_dns_ok: bool,
    /// 是否已开启「运行中自动 4 层热熔断」兜底
    pub auto_kill_switch_enabled: bool,
    /// 当前活跃 Claude 实时异常连接数（直连 / 非锁定节点）
    pub live_flow_anomalies: usize,
    pub current_node: Option<String>,
    pub exit_country: Option<String>,
    pub exit_colo: Option<String>,
    pub exit_ip_purity: Option<String>,
    /// 出口 IP 风险等级：`"hosting"`（常规机房）/ `"proxy"`（共享代理）/ `"abuser"`（高危滥用）/ `"clean"`
    pub exit_ip_risk_level: Option<String>,
    pub exit_is_datacenter: bool,
    pub drift_count_24h: u32,
    /// 本机近 7 天是否检测到多号额度用尽高频接替痕迹
    pub multi_acct_quota_relay_suspected: bool,
    pub multi_acct_quota_relay_detail: Option<String>,
    pub bg_claude_procs: u32,
    pub kill_hold_active: bool,
    pub kill_hold_remaining_secs: u32,
    /// 运行态分流规则深度审计发现的必选缺口（遥测逃逸、关联域/KYC 缺失、跨组双 IP 串线、进程规则失效等）
    pub rule_audit_gaps: Vec<String>,
    /// 当用户关闭 CF/Stripe 同步锁但存在跨节点双 IP 时的非阻断提醒
    pub advisory_cross_group_conflicts: Vec<String>,
    /// AUDIT-01：本机系统时区暴露禁区 IANA 标识（如 Asia/Shanghai）或与代理出口时差 > 4h
    pub timezone_iana_mismatch: bool,
    pub timezone_mismatch_detail: Option<String>,
}

/// 纯函数：严格 5 重条件评估「Clash 断连回传 Cookie 403 防护」是否存在真实漏链缺口
///
/// 判定准则：
/// - 基础硬防线：Clash 在线 + TUN 在线（任一离线必判漏链）；
/// - 规则深度审计：若存在遥测逃逸、关联/KYC 域缺口或必选跨组双 IP 串线，直接纳入缺口提示；
/// - 当 Claude 正在运行（`bg_claude_procs > 0 && !kill_hold_active`）时，绝不因「进程存活」本身误判漏链，
///   而是严格核验 5 重运行护航条件：① Clash 在线、② TUN 在线、③ 策略组与全家桶规则锁死、
///   ④ Fake-IP DNS 防泄漏通过且 0 条实时异常连接、⑤ 已开启运行中自动 4 层热熔断兜底；
///   5 重全绿即返回空缺口（防护就绪 · 运行护航中），任一缺口立即明确指出。
pub fn evaluate_disconnect_guard_strict(runtime: &RuntimeGuardContext) -> Vec<String> {
    let mut gaps = Vec::new();
    if !runtime.clash_online {
        gaps.push("Clash 代理引擎离线".into());
    }
    if !runtime.tun_online {
        gaps.push("Clash TUN 虚拟网卡未接管".into());
    }
    for gap in &runtime.rule_audit_gaps {
        if !gap.trim().is_empty() && !gaps.contains(gap) {
            gaps.push(gap.clone());
        }
    }
    for adv in &runtime.advisory_cross_group_conflicts {
        if !adv.trim().is_empty() && !gaps.contains(adv) {
            gaps.push(adv.clone());
        }
    }
    if runtime.bg_claude_procs > 0 && !runtime.kill_hold_active {
        if !runtime.group_rules_ok && runtime.rule_audit_gaps.is_empty() {
            gaps.push("策略组与全家桶规则未锁死".into());
        }
        if !runtime.fake_ip_dns_ok {
            gaps.push("Fake-IP DNS 防泄漏未通过".into());
        }
        if runtime.live_flow_anomalies > 0 {
            gaps.push(format!(
                "实时连接存在 {} 条直连/非锁定节点异常",
                runtime.live_flow_anomalies
            ));
        }
        if !runtime.auto_kill_switch_enabled {
            gaps.push("未开启「运行中自动 4 层热熔断」兜底".into());
        }
    }
    gaps
}

/// 桌面端「账户审计」页完整聚合报告 DTO
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountAuditReport {
    pub profile_id: String,
    pub audited_at_ms: i64,
    pub email_masked: String,
    pub org_id_prefix8: Option<String>,
    pub plan: String,
    pub merchant_channel: String,
    pub account_age_days: Option<u64>,
    #[serde(default)]
    pub account_age_hours: Option<u64>,
    pub subscription_age_days: Option<u64>,
    #[serde(default)]
    pub subscription_age_hours: Option<u64>,
    pub local_device_age_days: Option<u64>,
    #[serde(default)]
    pub local_device_age_hours: Option<u64>,
    /// 未输 sk 时本地推算（带 `~`），输 sk 后为官方准确到期日
    pub subscription_renew_label: String,
    pub subscription_renew_is_estimated: bool,

    pub workspace_geo: Option<String>,
    pub exit_country: Option<String>,
    pub exit_colo: Option<String>,
    pub exit_ip_purity: Option<String>,
    /// 出口 IP 风险等级：`"hosting"` / `"proxy"` / `"abuser"` / `"clean"`
    #[serde(default)]
    pub exit_ip_risk_level: Option<String>,
    pub geo_consistency: GeoConsistency,

    pub cloud_verified: bool,
    pub cloud_stale: bool,
    pub cloud_age_days: Option<u64>,
    pub verify_count: u32,
    pub cloud_snapshot: Option<CloudProbeSnapshot>,

    pub quota: QuotaDisplaySummary,
    pub score_result: ScoreResult,
    pub local: LocalAccountAudit,
    pub runtime_clash_port: u16,
    pub runtime_proxy_ok: bool,
    pub runtime_bg_procs: u32,
    pub runtime_kill_hold_active: bool,
    pub runtime_kill_hold_secs: u32,
    /// 5 重严格防漏链判定是否全部就绪（true 表示无漏链缺口，即便 Claude 运行中也不误报）
    #[serde(default)]
    pub runtime_disconnect_guard_ok: bool,
    /// 若 5 重严格防漏链存在缺口，逐条列出精确原因
    #[serde(default)]
    pub runtime_disconnect_gaps: Vec<String>,

    pub denoised_oauth_403_count: usize,
    pub log_flow_items: Vec<AuditLogFlowItem>,
    pub pending_issue_count: usize,
    pub has_danger_issue: bool,
    /// 后端单一真源：当前是否处于新号观察窗 (<7天)
    #[serde(default)]
    pub in_new_acct_window: bool,
    /// 后端单一真源：当前是否处于支付复审高敏窗 (<24h，含本地 24h 内 Free→付费 跃迁)
    #[serde(default)]
    pub in_pay_window: bool,
    /// 后端单一真源：当前是否处于过 Persona KYC 复核观察窗 (<72h)
    #[serde(default)]
    pub in_kyc_72h_window: bool,
    /// 后端单一真源：本地是否观测到当前主号 24h 内 Free→付费 跃迁
    #[serde(default)]
    pub recent_local_upgrade_24h: bool,
    /// 主力档案来源标注（"desktop_web" | "cli_and_desktop" | "cli" | "cli_stale" | "none"）
    #[serde(default)]
    pub primary_source: String,
    /// 本机所有端已识别到的脱敏账号清单（用于在卡片、混登排查、清理前透明呈现）
    #[serde(default)]
    pub detected_accounts: Vec<DetectedAccountBadge>,
    /// 单一真源：本机多端账号拓扑与 6 态卫生结论
    #[serde(default)]
    pub topology: LocalAccountTopology,
    /// 本机多号额度用尽高频接替检测结果
    #[serde(default)]
    pub multi_acct_quota_relay_suspected: bool,
    #[serde(default)]
    pub multi_acct_quota_relay_detail: Option<String>,
    /// 持久化的其他历史已审计账号摘要清单（用于左栏多历史账号点击切换与删除）
    #[serde(default)]
    pub archived_accounts: Vec<ArchivedAccountSummary>,
}

/// 修复操作返回 DTO
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountAuditActionResult {
    pub ok: bool,
    pub action: String,
    pub message: String,
    pub report: Option<AccountAuditReport>,
}

fn format_short_age(ts_ms: i64, now_ms: i64) -> String {
    let diff_secs = now_ms.saturating_sub(ts_ms) / 1000;
    if diff_secs < 120 {
        "刚刚".into()
    } else if diff_secs < 3600 {
        format!("{}分钟前", diff_secs / 60)
    } else if diff_secs < 86400 {
        format!("{}小时前", diff_secs / 3600)
    } else {
        format!("{}天前", diff_secs / 86400)
    }
}

/// 有效当前订阅周期起点的胜出真源（确保订阅时长与预计续费日永远同源，杜绝同页分裂）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubscriptionAnchorSource {
    Cli,
    Cloud,
    /// 明确实证晚于旧周期的本地复购（覆盖旧 Free / 严格晚于已知 created_at / 晚于缺 created_at 的旧云端核验）
    InferredReupgrade,
    /// 仅在完全无其他日期真源时的保守兜底（不覆盖云端既有 subscription_age_days 老号缓存）
    InferredFallback,
}

/// 统一「有效当前订阅周期起点」解析原语（P1-4 + R3-P1-1/P1-2 + R4-P1-1 单一真源）：
/// 同步驱动 `subscription_age_days/hours` 与 `estimate_next_renew_mmdd`，消除同页口径分裂。
fn resolve_effective_subscription_anchor_iso(
    cli_sub_created_iso: Option<&str>,
    cloud_sub_created_iso: Option<&str>,
    cloud_verified_at_ms: Option<i64>,
    inferred_upgrade_at_ms: Option<i64>,
    allow_cli_ages: bool,
    prefer_inferred_upgrade: bool,
    now_ms: i64,
) -> (Option<String>, Option<SubscriptionAnchorSource>) {
    let valid_inferred_ms = inferred_upgrade_at_ms
        .filter(|&ts| ts > 0 && crate::config::elapsed_ms_checked(ts, now_ms).is_some());
    let inferred_iso = valid_inferred_ms
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .map(|dt| dt.to_rfc3339());

    if prefer_inferred_upgrade && inferred_iso.is_some() {
        return (inferred_iso, Some(SubscriptionAnchorSource::InferredReupgrade));
    }

    let scoped_cli_iso = if allow_cli_ages {
        cli_sub_created_iso
    } else {
        None
    };

    let parsed_cli = scoped_cli_iso.and_then(|iso| {
        DateTime::parse_from_rfc3339(iso)
            .inspect_err(|_| obs::degrade("subscription_anchor_degraded", "cli_iso_unparsable", serde_json::json!({})))
            .ok()
            .filter(|dt| crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms).is_some())
            .map(|dt| (dt.timestamp_millis(), iso, SubscriptionAnchorSource::Cli))
    });
    let parsed_cloud = cloud_sub_created_iso.and_then(|iso| {
        DateTime::parse_from_rfc3339(iso)
            .inspect_err(|_| obs::degrade("subscription_anchor_degraded", "cloud_iso_unparsable", serde_json::json!({})))
            .ok()
            .filter(|dt| crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms).is_some())
            .map(|dt| (dt.timestamp_millis(), iso, SubscriptionAnchorSource::Cloud))
    });
    let latest_known = match (parsed_cli, parsed_cloud) {
        (Some(a), Some(b)) => Some(if b.0 >= a.0 { b } else { a }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if let Some(inf_ms) = valid_inferred_ms {
        match latest_known {
            Some((base_ms, _, _)) if inf_ms > base_ms => {
                return (inferred_iso, Some(SubscriptionAnchorSource::InferredReupgrade));
            }
            None => {
                // R3-P1-2：历史云端 Pro 快照缺少 subscription_created_at 时，若复购严格晚于上次云端核验时间，仍判为新周期复购
                if cloud_verified_at_ms.is_some_and(|v_ms| inf_ms > v_ms) {
                    return (inferred_iso, Some(SubscriptionAnchorSource::InferredReupgrade));
                }
            }
            _ => {}
        }
    }

    if let Some((_, iso, src)) = latest_known {
        return (Some(iso.to_string()), Some(src));
    }
    if let Some(inf) = inferred_iso {
        return (Some(inf), Some(SubscriptionAnchorSource::InferredFallback));
    }
    (None, None)
}

/// 安全红队 P0-6 + R4-P0-1 + R5-P0-1 纯函数：校验实时 Mihomo 状态是否允许携带明文 `sessionKey` 发起云端只读核验
/// 强制 Fail-Closed：严禁 `DIRECT`/`COMPATIBLE`/`PASS`/`REJECT-DROP`/禁区节点、严禁 `Rule` 模式缺失 `claude.ai -> Claude-Fixed` 首命中
fn validate_clash_route_for_cloud_sk_probe(
    clash_mode: &str,
    global_terminal_node: Option<&str>,
    claude_fixed_terminal_node: Option<&str>,
    claude_ai_rule_target: Option<&str>,
) -> Result<(), String> {
    let mode = clash_mode.trim().to_ascii_lowercase();
    if mode == "direct" {
        return Err("已拦截本次 sk 云端核验：当前 Clash Verge 处于 DIRECT 全局直连模式，直接发送 sessionKey 会暴露本机真实公网 IP。请切回 Rule 模式并锁定合规海外节点后再重试。".into());
    }
    if mode == "global" {
        let g = global_terminal_node.map(str::trim).unwrap_or("");
        if crate::mihomo::is_unsafe_mihomo_terminal_node(g) {
            return Err(format!(
                "已拦截本次 sk 云端核验：当前 Clash GLOBAL 模式最终出口不安全（{}），存在暴露真实 IP 或命中禁区风险。请切回 Rule 模式并锁定 Claude-Fixed 合规海外节点后再重试。",
                if g.is_empty() { "未知/未解析叶子节点" } else { g }
            ));
        }
        return Ok(());
    }
    if let Some(target) = claude_ai_rule_target {
        if !target.trim().eq_ignore_ascii_case("Claude-Fixed") {
            return Err(format!(
                "已拦截本次 sk 云端核验：当前 claude.ai 首命中规则指向「{}」而非 Claude-Fixed，存在直连或串线风险。请先在控制台一键注入 Claude 安全规则后再重试。",
                target.trim()
            ));
        }
    } else {
        return Err("已拦截本次 sk 云端核验：未在 Mihomo 规则表中检测到 claude.ai -> Claude-Fixed 路由规则，为防止泄露已终止发送。".into());
    }
    let Some(node) = claude_fixed_terminal_node
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("已拦截本次 sk 云端核验：未检测到 Claude-Fixed 有效最终叶子节点（可能为缺失、空组或负载均衡聚合组），无法保证 sessionKey 经合规固定海外节点出口。".into());
    };
    if crate::mihomo::is_unsafe_mihomo_terminal_node(node) {
        return Err(format!(
            "已拦截本次 sk 云端核验：当前 Claude-Fixed 最终落地节点「{node}」属于禁区或非代理出口，已阻断发网防止触发封号。请切换合规海外节点后再重试。"
        ));
    }
    Ok(())
}

/// 纯函数：检测本机近 7 天是否存在「多号额度用尽高频接替」特征
///
/// 判定准则：
/// - 扫描近 7 天内已审计/归档的其他组织（与当前活跃 `org_prefix8` 不同）；
/// - 若存在任意历史组织 5h 或 7d 额度占用 >= 90%，说明前号接近耗尽后在本机切号接力；
/// - 或近 7 天内本机切过 >= 2 个其他组织（含当前共 >= 3 个组织）且其中存在 >= 85% 高占用记录。
pub fn detect_multi_account_quota_relay(
    archived: &[ArchivedAccountSummary],
    current_org_prefix8: Option<&str>,
    now_ms: i64,
) -> (bool, Option<String>) {
    const SEVEN_DAYS_MS: i64 = 7 * 86_400_000;
    let cur_lower = current_org_prefix8
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let recent_others: Vec<&ArchivedAccountSummary> = archived
        .iter()
        .filter(|item| {
            let key = item.org_prefix8.trim().to_ascii_lowercase();
            if key.is_empty() {
                return false;
            }
            if cur_lower.as_deref() == Some(key.as_str()) {
                return false;
            }
            crate::config::elapsed_ms_checked(item.audited_at_ms, now_ms)
                .map(|elapsed| elapsed <= SEVEN_DAYS_MS as u64)
                .unwrap_or(false)
        })
        .collect();

    if recent_others.is_empty() {
        return (false, None);
    }

    let exhausted: Vec<&ArchivedAccountSummary> = recent_others
        .iter()
        .copied()
        .filter(|item| {
            item.five_hour_pct.unwrap_or(0) >= 90 || item.seven_day_pct.unwrap_or(0) >= 90
        })
        .collect();

    if !exhausted.is_empty() {
        let samples: Vec<String> = exhausted
            .iter()
            .take(2)
            .map(|a| {
                let pct = a.five_hour_pct.max(a.seven_day_pct).unwrap_or(90);
                format!("组织 {} ({}%)", a.org_prefix8, pct)
            })
            .collect();
        return (
            true,
            Some(format!(
                "近 7 天本机检测到前号额度接近耗尽后切号接替（{}），多号接力易触发同设备连坐风控",
                samples.join("、")
            )),
        );
    }

    let high_usage_cnt = recent_others
        .iter()
        .filter(|item| {
            item.five_hour_pct.unwrap_or(0) >= 85 || item.seven_day_pct.unwrap_or(0) >= 85
        })
        .count();
    if recent_others.len() >= 2 && high_usage_cnt > 0 {
        return (
            true,
            Some(format!(
                "近 7 天同设备出现 {} 个其他组织记录且含高额度占用（≥85%），建议避免高频轮换切号",
                recent_others.len()
            )),
        );
    }

    (false, None)
}

/// 汇总本地扫描 + 脱敏云端缓存 + 运行时代理态 → 生成桌面端完整 `AccountAuditReport`
pub fn build_account_audit_report(
    local: LocalAccountAudit,
    cache: Option<&ProfileCloudCache>,
    runtime: &RuntimeGuardContext,
) -> AccountAuditReport {
    let known = load_known_accounts_map(&default_audit_cache_path());
    build_account_audit_report_with_known(local, cache, runtime, &known)
}

/// 可注入已知脱敏账号映射表的完整报告构造（便于确定性单元测试）
pub fn build_account_audit_report_with_known(
    local: LocalAccountAudit,
    cache: Option<&ProfileCloudCache>,
    runtime: &RuntimeGuardContext,
    known_map: &HashMap<String, KnownAccountMeta>,
) -> AccountAuditReport {
    let now_ms = local.scanned_at_ms;
    // 动态随 now_ms 推进缓存里的注册天数、订阅天数与 KYC 已过小时数，并修正 Free 账号误标订阅天数
    let mut cloud_snap = cache.and_then(|c| c.last_snapshot.clone());
    if let Some(ref mut snap) = cloud_snap {
        let elapsed_ms = crate::config::elapsed_ms_checked(snap.verified_at_ms, now_ms).unwrap_or(0);
        let elapsed_days = elapsed_ms / 86_400_000;
        let elapsed_hours = elapsed_ms / 3_600_000;
        let calc_hours_from_iso = |iso: Option<&str>| -> Option<u64> {
            let dt = DateTime::parse_from_rfc3339(iso?).ok()?;
            let elapsed = crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms)?;
            Some(elapsed / 3_600_000)
        };
        if let Some(h) = calc_hours_from_iso(snap.account_created_at.as_deref()) {
            snap.account_age_hours = Some(h);
            snap.account_age_days = Some(h / 24);
        } else {
            if let Some(prev_h) = snap.account_age_hours {
                let next_h = prev_h.saturating_add(elapsed_hours);
                snap.account_age_hours = Some(next_h);
                snap.account_age_days = Some(next_h / 24);
            } else if let Some(prev_d) = snap.account_age_days {
                snap.account_age_days = Some(prev_d.saturating_add(elapsed_days));
            }
        }
        subscription_label::sanitize_legacy_cloud_snapshot_subscription_cycle(snap);
        if !snap.plan.eq_ignore_ascii_case("Free") {
            if let Some(h) = calc_hours_from_iso(snap.subscription_created_at.as_deref()) {
                snap.subscription_age_hours = Some(h);
                snap.subscription_age_days = Some(h / 24);
            } else if let Some(prev_h) = snap.subscription_age_hours {
                let next_h = prev_h.saturating_add(elapsed_hours);
                snap.subscription_age_hours = Some(next_h);
                snap.subscription_age_days = Some(next_h / 24);
            } else if let Some(prev_d) = snap.subscription_age_days {
                snap.subscription_age_days = Some(prev_d.saturating_add(elapsed_days));
            }
        }
        if let Some(iso) = snap.persona_kyc_completed_at.as_deref() {
            if let Ok(dt) = DateTime::parse_from_rfc3339(iso) {
                snap.persona_kyc_age_hours =
                    crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms)
                        .map(|elapsed| elapsed / 3_600_000);
            }
        } else if let Some(prev_h) = snap.persona_kyc_age_hours {
            snap.persona_kyc_age_hours = Some(prev_h.saturating_add(elapsed_hours));
        }
    }
    let last_verified_ms = cache.and_then(|c| c.last_verified_at_ms);
    let cloud_verified = cloud_snap.is_some() && last_verified_ms.is_some();
    let cloud_age_days = last_verified_ms.map(|ts| cloud_cache_age_days(ts, now_ms));
    let cloud_stale = last_verified_ms
        .map(|ts| is_cloud_cache_stale(ts, now_ms))
        .unwrap_or(false);

    // 绑定属地永久有效不衰减
    let workspace_geo = cache
        .and_then(|c| c.bound_workspace_geo.clone())
        .or_else(|| cloud_snap.as_ref().and_then(|s| s.workspace_geo.clone()));

    let (exit_country, exit_colo) = match runtime
        .exit_country
        .clone()
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("GL"))
    {
        Some(live_country) => (Some(live_country), runtime.exit_colo.clone()),
        None => (
            cloud_snap.as_ref().and_then(|s| s.edge_country.clone()),
            runtime
                .exit_colo
                .clone()
                .or_else(|| cloud_snap.as_ref().and_then(|s| s.edge_colo.clone())),
        ),
    };

    // BUG-P0-13 + AUDIT-03：统一计算单一真源 6 态拓扑，若缓存锁存了本地实锤封禁 org 也一并注入 restricted_orgs 防删 .log 洗白
    let mut restricted_for_topology = local.desktop.portal_org_prefixes.clone();
    if is_cache_any_ban_contamination(cache) {
        if let Some(latched_org) = cache
            .and_then(|c| c.bound_org_prefix8.clone())
            .or_else(|| local.desktop.latest_active_org_prefix.clone())
            .or_else(|| local.desktop.org_id_prefixes.first().cloned())
            .or_else(|| local.claude_json.org_uuid_prefix8.clone())
        {
            if !restricted_for_topology
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&latched_org))
            {
                restricted_for_topology.push(latched_org);
            }
        }
    }
    let topology =
        evaluate_account_topology(&local, &restricted_for_topology, 0, known_map);

    let cli_org = local.claude_json.org_uuid_prefix8.clone();
    // 优先采用本地按最新时间/lastActiveOrg 识别出的当前活跃桌面账号，避免 BTreeSet 字母序把新号排在老号后面
    let desktop_first_org = local
        .desktop
        .latest_active_org_prefix
        .clone()
        .or_else(|| local.desktop.org_id_prefixes.first().cloned());
    // 优先采用快照自身 org_id_prefix8，封号快照缺失 UUID 时回退认领缓存绑定的 bound_org_prefix8
    let cloud_org = cloud_snap
        .as_ref()
        .and_then(|s| s.org_id_prefix8.clone())
        .or_else(|| cache.and_then(|c| c.bound_org_prefix8.clone()));
    let cloud_matches_cli = match (cloud_org.as_deref(), cli_org.as_deref()) {
        (Some(co), Some(cl)) => co.eq_ignore_ascii_case(cl),
        _ => false,
    };
    let cloud_matches_desktop = match (cloud_org.as_deref(), desktop_first_org.as_deref()) {
        (Some(co), Some(de)) => co.eq_ignore_ascii_case(de),
        _ => false,
    };
    // 只有当云端快照与本机当前活跃桌面账号一致（或桌面未登录且与 CLI 一致/无 CLI 冲突）时，才采用云端缓存作为主档案；
    // 特例：若封号快照因 401/403 未拿到云端 org (cloud_org == None)，仅当它通过 bound_org_prefix8 绑定了当前活跃 org，
    // 或本机无任何已识别 org 时生效，绝不跨账号张冠李戴污染新登录的健康账号！
    let bound_org_matches_primary = cache
        .and_then(|p| p.bound_org_prefix8.as_deref())
        .map(|bo| {
            desktop_first_org
                .as_deref()
                .map(|de| bo.eq_ignore_ascii_case(de))
                .unwrap_or_else(|| {
                    cli_org
                        .as_deref()
                        .map(|ce| bo.eq_ignore_ascii_case(ce))
                        .unwrap_or(false)
                })
        })
        .unwrap_or(false);
    let unattributed_ban_snap = cloud_snap
        .as_ref()
        .map(|s| {
            s.is_banned
                && cloud_org.is_none()
                && (bound_org_matches_primary
                    || (desktop_first_org.is_none() && cli_org.is_none()))
        })
        .unwrap_or(false);
    let cloud_applies_to_primary = cloud_verified
        && (unattributed_ban_snap
            || if desktop_first_org.is_some() {
                cloud_matches_desktop
            } else {
                cli_org.is_none() || cloud_matches_cli
            });

    let desktop_known = desktop_first_org
        .as_deref()
        .and_then(|o| known_map.get(&o.to_ascii_lowercase()));

    let (org_id_prefix8, email_masked, primary_source) = if cloud_applies_to_primary {
        let org = cloud_org
            .clone()
            .or_else(|| desktop_first_org.clone())
            .or_else(|| cli_org.clone());
        let email = cloud_snap
            .as_ref()
            .and_then(|s| s.email_masked.clone())
            .or_else(|| {
                if cloud_matches_cli {
                    local.claude_json.email_masked.clone()
                } else {
                    None
                }
            })
            .unwrap_or_else(|| {
                org.as_deref()
                    .map(|o| format!("已核验账号 (org {o})"))
                    .unwrap_or_else(|| "未检测到本机账号".into())
            });
        let src = if cloud_matches_cli && !local.desktop.org_id_prefixes.is_empty() {
            "cli_and_desktop"
        } else {
            "desktop_web"
        };
        (org, email, src.to_string())
    } else if let Some(ref d_org) = desktop_first_org {
        let desktop_same_as_cli = cli_org
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case(d_org))
            .unwrap_or(false);
        if desktop_same_as_cli {
            (
                Some(d_org.clone()),
                local
                    .claude_json
                    .email_masked
                    .clone()
                    .or_else(|| desktop_known.and_then(|k| k.email_masked.clone()))
                    .unwrap_or_else(|| format!("桌面端+CLI 账号 (org {d_org})")),
                "cli_and_desktop".to_string(),
            )
        } else if let Some(k) = desktop_known.filter(|k| k.email_masked.is_some()) {
            (
                Some(d_org.clone()),
                k.email_masked.clone().unwrap(),
                "desktop_web".to_string(),
            )
        } else if let Some(ref c_org) = cli_org {
            (
                Some(c_org.clone()),
                local
                    .claude_json
                    .email_masked
                    .clone()
                    .unwrap_or_else(|| format!("CLI 账号 (org {c_org})")),
                if topology.cli_status == "stale_or_polluted" {
                    "cli_stale".to_string()
                } else {
                    "cli".to_string()
                },
            )
        } else {
            (
                Some(d_org.clone()),
                format!("桌面端账号 (本地不含邮箱 · org {d_org})"),
                "desktop_web".to_string(),
            )
        }
    } else if let Some(ref c_org) = cli_org {
        (
            Some(c_org.clone()),
            local
                .claude_json
                .email_masked
                .clone()
                .unwrap_or_else(|| format!("CLI 账号 (org {c_org})")),
            if topology.cli_status == "stale_or_polluted" {
                "cli_stale".to_string()
            } else {
                "cli".to_string()
            },
        )
    } else {
        (None, "未检测到本机账号".into(), "none".to_string())
    };

    // 若本地桌面端新登录了与旧云端缓存不同的 orgId，则本次报告不应用老号云端快照，让界面诚实展示新号「待 sk 核验」
    let cloud_snap = if cloud_applies_to_primary {
        cloud_snap
    } else {
        None
    };
    let cloud_verified = cloud_applies_to_primary;
    let last_verified_ms = if cloud_applies_to_primary {
        last_verified_ms
    } else {
        None
    };
    let cloud_age_days = if cloud_applies_to_primary {
        cloud_age_days
    } else {
        None
    };
    let cloud_stale = if cloud_applies_to_primary {
        cloud_stale
    } else {
        false
    };
    let workspace_geo = if cloud_applies_to_primary {
        workspace_geo
    } else {
        None
    };
    let geo_consistency =
        evaluate_geo_consistency(workspace_geo.as_deref(), exit_country.as_deref());

    let primary_matches_cli = match (org_id_prefix8.as_deref(), cli_org.as_deref()) {
        (Some(p), Some(c)) => p.eq_ignore_ascii_case(c),
        (None, Some(_)) => true,
        _ => false,
    };
    // 复用全仓唯一「本地桌面端 + 同组织 CLI 付费跃迁覆盖旧 Free 云端快照」原语，解除 7 天锁死
    let local_paid_override = resolve_local_paid_override_for_cloud_free(
        &local,
        cloud_snap.as_ref(),
        primary_matches_cli,
    );
    let local_paid_overrides_cloud_free = local_paid_override.is_some();

    // 本地观测到的精确升级时间：严格同号隔离（仅当 desktop 跃迁 org 与主号 org 一致或未分号时才采纳，防桌面副号污染 CLI 主号 24h 高敏窗）
    let desktop_upgrade_matches_primary = match (
        org_id_prefix8.as_deref(),
        local.desktop.inferred_upgrade_org_prefix8.as_deref(),
    ) {
        (Some(p), Some(u)) if !p.is_empty() && !u.is_empty() => p.eq_ignore_ascii_case(u),
        (Some(_), None) if local.cross_client_org_mismatch && primary_source == "cli" => false,
        _ => true,
    };
    let inferred_local_upgrade_at_ms = if desktop_upgrade_matches_primary {
        local.desktop.inferred_paid_upgrade_at_ms
    } else {
        None
    }
    .or_else(|| local_paid_override.as_ref().and_then(|(_, ts)| *ts));

    let plan = if let Some((paid_label, _)) = local_paid_override {
        paid_label
    } else {
        cloud_snap
            .as_ref()
            .map(|s| s.plan.clone())
            .filter(|p| !p.is_empty() && p != "未知")
            .or_else(|| {
                if matches!(primary_source.as_str(), "desktop_web" | "cli_and_desktop") {
                    local
                        .desktop
                        .detected_plan
                        .clone()
                        .filter(|p| !p.is_empty() && p != "未知")
                } else {
                    None
                }
            })
            .or_else(|| {
                if primary_source == "desktop_web" {
                    let has_desktop_paid_usage = local
                        .desktop
                        .cached_usage
                        .as_ref()
                        .map(|u| u.five_hour_pct.is_some() || u.seven_day_pct.is_some())
                        .unwrap_or(false);
                    desktop_known
                        .and_then(|k| k.plan.clone())
                        .filter(|p| !(has_desktop_paid_usage && p.eq_ignore_ascii_case("Free")))
                } else {
                    None
                }
            })
            .or_else(|| {
                if matches!(primary_source.as_str(), "cli" | "cli_stale" | "cli_and_desktop") {
                    local.claude_json.plan_label.clone()
                } else {
                    None
                }
            })
            .or_else(|| {
                if matches!(primary_source.as_str(), "cli" | "cli_stale" | "cli_and_desktop") {
                    local_scan::normalize_plan_label(
                        None,
                        local.credentials.subscription_type.as_deref(),
                        local.credentials.rate_limit_tier.as_deref(),
                    )
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "未知".into())
    };

    let merchant_channel = if local_paid_overrides_cloud_free {
        if matches!(primary_source.as_str(), "cli" | "cli_stale" | "cli_and_desktop") {
            local
                .claude_json
                .merchant_channel
                .clone()
                .unwrap_or_else(|| "已升级（待核渠道）".into())
        } else {
            "已升级（待核渠道）".into()
        }
    } else {
        cloud_snap
            .as_ref()
            .and_then(|s| s.merchant_channel.clone())
            .or_else(|| {
                if matches!(primary_source.as_str(), "cli" | "cli_stale" | "cli_and_desktop") {
                    local.claude_json.merchant_channel.clone()
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "渠道未知".into())
    };

    // 单一原语：按源成对解析 (days, hours)，只要高优先级源已提供 days 或 hours 即锁定该源，严禁 hours 单独穿透到低优先级源造成旧缓存分裂
    let pick_age_pair = |candidates: &[(Option<u64>, Option<u64>)]| -> (Option<u64>, Option<u64>) {
        for &(days, hours) in candidates {
            if days.is_some() || hours.is_some() {
                return (days.or_else(|| hours.map(|h| h / 24)), hours);
            }
        }
        (None, None)
    };
    // 严格遵守单号隔离：仅当主档案源自 CLI/双端同号且（未核验或云端同号）时才允许采用 ~/.claude.json 的注册/订阅年龄
    let allow_cli_ages = matches!(
        primary_source.as_str(),
        "cli" | "cli_stale" | "cli_and_desktop"
    ) && (!cloud_verified || cloud_matches_cli);

    let cli_acct_pair = if allow_cli_ages {
        (
            local.claude_json.account_age_days,
            local.claude_json.account_age_hours,
        )
    } else {
        (None, None)
    };
    let cloud_acct_pair = (
        cloud_snap.as_ref().and_then(|s| s.account_age_days),
        cloud_snap.as_ref().and_then(|s| s.account_age_hours),
    );
    let (account_age_days, account_age_hours) = pick_age_pair(&[cli_acct_pair, cloud_acct_pair]);

    let inferred_sub_age_hours = if !plan.eq_ignore_ascii_case("Free") {
        inferred_local_upgrade_at_ms
            .and_then(|ts| crate::config::elapsed_ms_checked(ts, now_ms))
            .map(|elapsed| elapsed / 3_600_000)
    } else {
        None
    };
    let inferred_sub_age_days = inferred_sub_age_hours.map(|h| h / 24);
    let inferred_sub_pair = (inferred_sub_age_days, inferred_sub_age_hours);
    // R2-UX-1：严禁使用本地 ~/.claude.json 的历史首次订阅日推算当期周期天数或续费日；
    // 当期周期起点仅采信官方当期字段（current_period_start）或本机观测到的新升级跃迁。
    let cloud_sub_pair = (
        cloud_snap.as_ref().and_then(|s| s.subscription_age_days),
        cloud_snap.as_ref().and_then(|s| s.subscription_age_hours),
    );
    let has_recent_inferred_upgrade_24h = !plan.eq_ignore_ascii_case("Free")
        && inferred_local_upgrade_at_ms
            .and_then(|ts| crate::config::elapsed_ms_checked(ts, now_ms))
            .is_some_and(|e| e < 86_400_000);
    let primary_is_free = plan.eq_ignore_ascii_case("Free");
    let prefer_inferred_upgrade =
        local_paid_overrides_cloud_free || (!cloud_verified && has_recent_inferred_upgrade_24h);
    let (_effective_sub_anchor_iso, anchor_source) = if primary_is_free {
        (None, None)
    } else {
        resolve_effective_subscription_anchor_iso(
            None,
            cloud_snap
                .as_ref()
                .and_then(|s| s.subscription_created_at.as_deref()),
            cloud_snap.as_ref().map(|s| s.verified_at_ms),
            inferred_local_upgrade_at_ms,
            false,
            prefer_inferred_upgrade,
            now_ms,
        )
    };
    let (subscription_age_days, subscription_age_hours) = if primary_is_free {
        // Free 账号顶层强制清零订阅时长，避免降级/残留泄漏旧付费订阅时长
        (None, None)
    } else if anchor_source == Some(SubscriptionAnchorSource::InferredReupgrade) {
        inferred_sub_pair
    } else {
        pick_age_pair(&[cloud_sub_pair, inferred_sub_pair])
    };
    let local_device_age_days = local.claude_json.local_device_age_days;
    let local_device_age_hours = local.claude_json.local_device_age_hours;

    // 汇总本机全部已识别脱敏账号清单（供 UI 多端展示）
    let mut detected_accounts: Vec<DetectedAccountBadge> = Vec::new();
    let mut seen_orgs: Vec<String> = Vec::new();
    let mut push_org_badge = |org: &str| {
        let lower = org.trim().to_ascii_lowercase();
        if lower.is_empty() || seen_orgs.contains(&lower) {
            return;
        }
        seen_orgs.push(lower.clone());
        let in_desktop = local
            .desktop
            .org_id_prefixes
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&lower));
        let in_cli = cli_org
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case(&lower))
            .unwrap_or(false);
        let in_cloud = cloud_org
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case(&lower))
            .unwrap_or(false);
        let src = match (in_desktop || in_cloud, in_cli) {
            (true, true) => "桌面端+CLI",
            (true, false) if in_desktop => "桌面端",
            (true, false) => "网页/云端",
            (false, true) => "CLI",
            (false, false) => "CLI备份",
        };
        let email_m = if in_cloud && cloud_snap.as_ref().and_then(|s| s.email_masked.as_ref()).is_some() {
            cloud_snap.as_ref().and_then(|s| s.email_masked.clone())
        } else if in_cli && local.claude_json.email_masked.is_some() {
            local.claude_json.email_masked.clone()
        } else if let Some(b) = local
            .hygiene
            .backup_accounts
            .iter()
            .find(|b| b.org_prefix.eq_ignore_ascii_case(&lower))
        {
            b.email_masked.clone()
        } else {
            known_map.get(&lower).and_then(|k| k.email_masked.clone())
        };
        let is_primary = org_id_prefix8
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case(&lower))
            .unwrap_or(false);
        let plan_m = if is_primary && plan != "未知" {
            Some(plan.clone())
        } else if in_cloud {
            cloud_snap
                .as_ref()
                .map(|s| s.plan.clone())
                .filter(|p| !p.is_empty() && p != "未知")
        } else if in_cli {
            local.claude_json.plan_label.clone()
        } else if let Some(b) = local
            .hygiene
            .backup_accounts
            .iter()
            .find(|b| b.org_prefix.eq_ignore_ascii_case(&lower))
        {
            b.plan_label.clone()
        } else {
            known_map.get(&lower).and_then(|k| k.plan.clone())
        };
        let display_label = format_org_account_label(&lower, &local, known_map);
        detected_accounts.push(DetectedAccountBadge {
            org_prefix8: lower,
            email_masked: email_m,
            plan: plan_m,
            client_source: src.to_string(),
            display_label,
            is_primary,
        });
    };
    if let Some(ref o) = org_id_prefix8 {
        push_org_badge(o);
    }
    for d in &local.desktop.org_id_prefixes {
        push_org_badge(d);
    }
    if let Some(ref c) = cli_org {
        push_org_badge(c);
    }
    for b in &local.hygiene.backup_accounts {
        push_org_badge(&b.org_prefix);
    }

    // BUG-P1-16 + v0.4.35 + P1-4 + R2-P1：预计续费与订阅时长共用前置唯一 `effective_sub_anchor_iso`；
    // 若本地复购覆盖旧 Free 快照或云端快照核验时间早于新复购时间，绝不展示旧周期过期的 `subscription_ends_at`
    let trusted_cloud_date = pick_trusted_cloud_subscription_date(
        cloud_snap.as_ref(),
        local_paid_overrides_cloud_free,
        anchor_source == Some(SubscriptionAnchorSource::InferredReupgrade),
        inferred_local_upgrade_at_ms,
    );
    let (subscription_renew_label, subscription_renew_is_estimated) =
        resolve_subscription_renew_label(primary_is_free, trusted_cloud_date, &merchant_channel);

    // 3 层零风控额度计算（跨端不同号或桌面 Free 号绝不误借 CLI 旧号额度缓存）
    let allow_cli_usage_fallback = !primary_is_free && primary_matches_cli;
    let active_org_prefix = org_id_prefix8.as_deref();
    let quota = build_quota_summary(
        &local,
        cloud_snap.as_ref(),
        last_verified_ms,
        cloud_stale,
        now_ms,
        allow_cli_usage_fallback,
        primary_is_free,
        active_org_prefix,
    );

    // 7 类 403 消歧日志流组装
    let facts = AccountFacts {
        plan: if plan == "未知" { None } else { Some(plan.clone()) },
        plan_source: if cloud_verified && !local_paid_overrides_cloud_free {
            DataSource::OfficialProbe
        } else if local_paid_overrides_cloud_free
            || local.desktop.detected_plan.is_some()
            || local.claude_json.plan_label.is_some()
            || local.credentials.subscription_type.is_some()
        {
            DataSource::LocalConfig
        } else {
            DataSource::Unknown
        },
        kyc_status: cloud_snap
            .as_ref()
            .and_then(|s| s.persona_kyc_status.clone()),
        kyc_source: if cloud_verified
            && cloud_snap
                .as_ref()
                .map(|s| s.kyc_probe_ok)
                .unwrap_or(false)
        {
            DataSource::OfficialProbe
        } else {
            DataSource::Unknown
        },
        is_banned: cloud_snap.as_ref().map(|s| s.is_banned).or({
            if does_local_ban_apply_to_org(&local.desktop, org_id_prefix8.as_deref(), local.all_observed_org_prefixes.len()) {
                Some(true)
            } else {
                None
            }
        }),
    };

    let mut log_flow_items = Vec::new();
    let mut denoised_oauth_403_count = 0usize;
    for sample in &local.desktop.recent_samples {
        if matches!(
            sample.category.as_str(),
            "account_banned" | "portal_verify" | "oauth_403" | "cookie_403" | "cf_403"
        ) {
            let dis = obs::note_403(disambiguate_403(
                &Log403Input {
                    raw_line: &sample.raw_sanitized,
                    status_code: Some(403),
                    cf_mitigated: None,
                    error_code: None,
                },
                &facts,
            ));
            if dis.denoised {
                denoised_oauth_403_count += sample.count;
            }
            let chip_tone = match dis.risk_level {
                disambiguate::DisambiguatedRiskLevel::Critical
                | disambiguate::DisambiguatedRiskLevel::High => "danger",
                disambiguate::DisambiguatedRiskLevel::Warn => "warn",
                _ => "neutral",
            };
            log_flow_items.push(AuditLogFlowItem {
                id: sample.id.clone(),
                cat: "403".into(),
                denoised: dis.denoised,
                chip_label: if sample.count > 1 {
                    format!("{} · x{}", dis.chip_label, sample.count)
                } else {
                    dis.chip_label
                },
                chip_tone: chip_tone.into(),
                title: dis.title,
                desc: dis.explanation,
                time_label: format!("{} · {}", sample.time, sample.file_ref),
                raw_sanitized: sample.raw_sanitized.clone(),
                count: sample.count,
            });
        } else if sample.category == "disconnect" {
            log_flow_items.push(AuditLogFlowItem {
                id: sample.id.clone(),
                cat: "net".into(),
                denoised: false,
                chip_label: format!("代理断连 · x{}", sample.count),
                chip_tone: "neutral".into(),
                title: format!(
                    "代理长连接瞬时断开（{} 次回传 Cookie 403）",
                    local.desktop.cookie_403_hits
                ),
                desc: "节点短暂抖动导致连接重置；切换或关闭代理前建议先开启防复活盯防。".into(),
                time_label: format!("{} · {}", sample.time, sample.file_ref),
                raw_sanitized: sample.raw_sanitized.clone(),
                count: sample.count,
            });
        } else if sample.category == "mcp_storm" {
            log_flow_items.push(AuditLogFlowItem {
                id: sample.id.clone(),
                cat: "other".into(),
                denoised: false,
                chip_label: format!("MCP 报错风暴 · x{}", sample.count),
                chip_tone: "warn".into(),
                title: "mcp.log 捕获极端高频循环报错".into(),
                desc: "正常安装 MCP 不会引发封号，但极端死循环报错可能拖慢客户端，建议排查故障插件。"
                    .into(),
                time_label: format!("{} · {}", sample.time, sample.file_ref),
                raw_sanitized: sample.raw_sanitized.clone(),
                count: sample.count,
            });
        }
    }

    // 构造 100 分纯函数评分输入（严禁把 org_level_disabled 算作异常）
    let confidence_mode = if !cloud_verified {
        ScoreConfidenceMode::LocalOnly
    } else if cloud_stale {
        ScoreConfidenceMode::Stale7d
    } else {
        ScoreConfidenceMode::FullCombined
    };

    let latched_local_ban = is_cache_ban_latched(cache)
        && (cache.and_then(|c| c.bound_org_prefix8.as_deref()).is_none()
            || bound_org_matches_primary);
    let local_ban_for_primary = does_local_ban_apply_to_org(
        &local.desktop,
        org_id_prefix8.as_deref(),
        local.all_observed_org_prefixes.len(),
    );
    let account_banned = local_ban_for_primary
        || latched_local_ban
        || cloud_snap.as_ref().map(|s| s.is_banned).unwrap_or(false);
    // 精确按 orgId 融合本地 claude.ai-web.log 的 Portal 实锤：
    // 1) 若日志明确捕获了 portal.anthropic.com/verify?org=<当前主号>，绝不被云端 unknown 盖掉；
    // 2) 若仅单组织且无行内 org 标识但存在 portal_verify_hits，亦融合提醒。
    let local_portal_matches_primary = org_id_prefix8
        .as_deref()
        .map(|cur| {
            local
                .desktop
                .portal_org_prefixes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(cur))
        })
        .unwrap_or(false)
        || (local.desktop.portal_verify_hits > 0
            && local.desktop.portal_org_prefixes.is_empty()
            && local.all_observed_org_prefixes.len() <= 1);
    // ACC-P0-3：严格比对本地 Portal 日志时间戳与云端核验 verified_at_ms 先后顺序：
    // - 仅当云端 `clear` 严格晚于本地 Portal 命中（且本地确实有有效时间戳）时，才判定「已通过 Portal 身份验证」并解锁 +10；
    // - 若本地 Portal 命中晚于/等于旧云端 `clear` 快照，或无时间戳可证明云端更新，强制判 `portal_hold = true`（硬封顶 <=35），绝不反手加分！
    let local_portal_ts_ms: Option<i64> = org_id_prefix8
        .as_deref()
        .and_then(|cur| {
            local
                .desktop
                .portal_org_latest_at_ms
                .get(&cur.to_ascii_lowercase())
                .copied()
        })
        .or(if local_portal_matches_primary {
            local.desktop.portal_latest_at_ms
        } else {
            None
        });
    let local_portal_has_unparsed_ts = org_id_prefix8
        .as_deref()
        .map(|cur| {
            local
                .desktop
                .portal_org_unparsed_ts
                .iter()
                .any(|o| o.eq_ignore_ascii_case(cur))
        })
        .unwrap_or(false)
        || (local_portal_matches_primary && local.desktop.portal_has_unparsed_ts);
    let cloud_clear_strictly_newer_than_portal = !local_portal_has_unparsed_ts
        && cloud_snap
            .as_ref()
            .map(|s| {
                s.portal_state == "clear"
                    && !s.portal_hold
                    && s.chat_available
                    && s.chat_probe_state != "unknown"
                    && !s.is_banned
                    && local_portal_ts_ms
                        .map(|p_ts| p_ts > 0 && s.verified_at_ms > p_ts)
                        .unwrap_or(false)
            })
            .unwrap_or(false);

    let mut cloud_snap = cloud_snap;
    if local_portal_matches_primary && !cloud_clear_strictly_newer_than_portal {
        if let Some(ref mut snap) = cloud_snap {
            snap.portal_hold = true;
            snap.portal_state = "local_hold".into();
        }
    }
    let portal_hold = cloud_snap.as_ref().map(|s| s.portal_hold).unwrap_or(false)
        || (local_portal_matches_primary && !cloud_clear_strictly_newer_than_portal);
    // R2-P1-4 + P0-5：排除 portal_hold 及探针波动未知态 (chat_probe_state == "unknown")，仅实锤受限时触发半封号 ≤15 分
    let chat_restricted = cloud_snap
        .as_ref()
        .map(|s| {
            !s.chat_available
                && s.chat_probe_state != "unknown"
                && !s.is_banned
                && !portal_hold
        })
        .unwrap_or(false);

    let in_new_acct_window = account_age_hours
        .map(|h| h < 7 * 24)
        .or_else(|| account_age_days.map(|d| d < 7))
        .unwrap_or(false);
    // R2-UX-1：24h 支付复审敏感窗仅采信本机升级跃迁观测或官方当期起点（首次订阅日已从源头剔除），
    // 若云端已证实为官方当期 ≥24h 的持续订阅（且非本地覆盖旧 Free 缓存），则抑制旧本地噪声。
    let recent_local_upgrade_24h = !primary_is_free
        && (local_paid_overrides_cloud_free
            || !cloud_verified
            || subscription_age_hours
                .map(|h| h < 24)
                .or_else(|| subscription_age_days.map(|d| d == 0))
                .unwrap_or(true))
        && inferred_local_upgrade_at_ms
            .and_then(|ts| crate::config::elapsed_ms_checked(ts, now_ms))
            .map(|elapsed| elapsed < 86_400_000)
            .unwrap_or(false);
    let in_pay_window = (!primary_is_free
        && subscription_age_hours
            .map(|h| h < 24)
            .or_else(|| subscription_age_days.map(|d| d == 0))
            .unwrap_or(false))
        || recent_local_upgrade_24h;
    // 严格复用全仓唯一 is_kyc_verified_status（统一识别 verified / approved），仅已通过实名才进入 72h 复核观察窗与 +10 护城河
    let persona_kyc_verified_over_72h = cloud_snap
        .as_ref()
        .map(|s| disambiguate::is_kyc_verified_status(s.persona_kyc_status.as_deref()))
        .unwrap_or(false);
    let in_kyc_72h_window = persona_kyc_verified_over_72h
        && cloud_snap
            .as_ref()
            .and_then(|s| s.persona_kyc_age_hours)
            .map(|h| h < 72)
            .unwrap_or(false);
    let in_high_risk_window = in_new_acct_window
        || in_pay_window
        || in_kyc_72h_window
        || local.desktop.plan_changed_hits > 0;
    let high_risk_window_detail = if recent_local_upgrade_24h {
        Some(format!(
            "本地检测到账号在 24 小时内升级为 {plan}，正处于支付复审高敏窗口，建议开启「24h 冷静保护模式」并锁死单一稳定节点低频使用"
        ))
    } else {
        None
    };

    // ACC-P0-3：仅当云端 `clear` 严格晚于本机日志中的 Portal 拦截时间戳且对话可用时，才实证已过 Portal 并解锁 +10
    let portal_verified_passed =
        local_portal_matches_primary && cloud_clear_strictly_newer_than_portal;

    let non_official_endpoint = local.hygiene.settings_non_official_endpoint.is_some()
        || !local.hygiene.system_env_endpoint_conflicts.is_empty();
    // 若当前主号已实证通过 Portal（云端 clear 严格晚于本地 Portal 时间戳且对话可用），且无任何真实封号/跨号竞态/其他受限组织残留，
    // 则不应把当前号已解封的历史 Portal 日志继续当作「封号污染残留」硬封顶 ≤55
    let only_primary_cleared_portal = portal_verified_passed
        && local.desktop.account_banned_hits == 0
        && local.desktop.cross_org_404_hits == 0
        && local.desktop.portal_org_prefixes.iter().all(|p| {
            org_id_prefix8
                .as_deref()
                .map(|cur| p.eq_ignore_ascii_case(cur))
                .unwrap_or(false)
        });
    let ban_residue_or_cross_org_404 =
        topology.hygiene_state == AccountHygieneState::HighRiskBanContamination
            && !only_primary_cleared_portal;
    let cross_client_or_multi_org_mix =
        topology.hygiene_state == AccountHygieneState::CrossSurfaceMix;
    let stale_or_polluted_cli_residue =
        topology.hygiene_state == AccountHygieneState::SingleSurfaceStaleOrPolluted;
    // 定时任务按真实行为分级：
    // - 历史留存 (>72h) 0 扣分不标红；
    // - 活跃定时任务 0~5 个正常绿灯，>= 6 个归为轻微风险（黄灯 -5 分）；
    // - 仅真实跨夜机刷、高频 429 (>=3) 或高并发才进严重红灯 (-10 分)。
    let active_sched = local.hygiene.active_scheduled_tasks_count;
    let severe_automation_or_429 = local.behavior.overnight_bot_rhythm_suspected
        || local.desktop.rate_limit_429_hits >= 3
        || local.desktop.high_side_session_hits > 0;
    let mild_rate_limit_429 =
        !severe_automation_or_429 && local.desktop.rate_limit_429_hits > 0;
    let mild_scheduled_tasks =
        !severe_automation_or_429 && active_sched >= ACTIVE_SCHEDULED_TASKS_WARN_THRESHOLD;
    let disconnect_gaps = evaluate_disconnect_guard_strict(runtime);
    let proxy_or_hold_unready = !disconnect_gaps.is_empty();
    let disconnect_detail = if !disconnect_gaps.is_empty() {
        Some(format!(
            "运行中 5 重防漏链存在缺口：{}，请先前往控制台或「系统设置 → 安全策略」补齐",
            disconnect_gaps.join("；")
        ))
    } else {
        None
    };
    let cli_telemetry_exempt =
        !local.hygiene.cli_installed && local.hygiene.telemetry_total_bytes == 0;

    let multi_acct_detail = if matches!(
        topology.hygiene_state,
        AccountHygieneState::HighRiskBanContamination
            | AccountHygieneState::CrossSurfaceMix
            | AccountHygieneState::SingleSurfaceStaleOrPolluted
    ) {
        Some(topology.headline.clone())
    } else {
        None
    };

    let cloud_severe_flag_active = cloud_snap
        .as_ref()
        .map(|s| has_severe_cloud_flag(&s.active_flag_types))
        .unwrap_or(false);
    let persona_kyc_pending_or_expired = disambiguate::is_kyc_blocked_status(
        cloud_snap
            .as_ref()
            .and_then(|s| s.persona_kyc_status.as_deref()),
    );
    let ip_risk_lower = runtime
        .exit_ip_risk_level
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let severe_ip_risk = matches!(ip_risk_lower.as_deref(), Some("abuser" | "proxy"));

    let geo_blocked_exit_region = exit_country
        .as_deref()
        .is_some_and(crate::mihomo::is_blocked_country);
    let geo_same_continent_diff_country =
        geo_consistency == GeoConsistency::SameContinentDiffCountry && !geo_blocked_exit_region;
    let geo_cross_continent_mismatch =
        geo_consistency == GeoConsistency::CrossContinentMismatch && !geo_blocked_exit_region;
    let geo_mismatch_detail = if geo_blocked_exit_region {
        Some(format!(
            "当前出口落入 Anthropic 官方禁区 {}{}，极易触发即时封号，请立即切换至合规静态节点",
            exit_country.as_deref().unwrap_or("?"),
            exit_colo
                .as_deref()
                .map(|c| format!("({c})"))
                .unwrap_or_default()
        ))
    } else if geo_cross_continent_mismatch {
        Some(format!(
            "账号属地 {} 与当前出口 {}{} 跨洲，建议尽快切回同区稳定节点",
            workspace_geo.as_deref().unwrap_or("?"),
            exit_country.as_deref().unwrap_or("?"),
            exit_colo
                .as_deref()
                .map(|c| format!("({c})"))
                .unwrap_or_default()
        ))
    } else if geo_same_continent_diff_country {
        Some(format!(
            "账号属地 {} 与当前出口 {}{} 同大洲不同国家，建议优先对齐注册国静态节点",
            workspace_geo.as_deref().unwrap_or("?"),
            exit_country.as_deref().unwrap_or("?"),
            exit_colo
                .as_deref()
                .map(|c| format!("({c})"))
                .unwrap_or_default()
        ))
    } else {
        None
    };

    let score_input = RiskScoreInput {
        confidence_mode: Some(confidence_mode),
        stale_days: cloud_age_days,
        account_banned,
        portal_hold,
        chat_restricted,
        geo_blocked_exit_region,
        geo_cross_continent_mismatch,
        geo_same_continent_diff_country,
        geo_mismatch_detail,
        timezone_iana_mismatch: runtime.timezone_iana_mismatch,
        timezone_mismatch_detail: runtime.timezone_mismatch_detail.clone(),
        exit_ip_risk_level: runtime.exit_ip_risk_level.clone(),
        ip_frequent_hop: runtime.drift_count_24h >= 2,
        datacenter_or_frequent_hop: runtime.exit_is_datacenter || runtime.drift_count_24h >= 2,
        datacenter_or_hop_detail: if runtime.drift_count_24h >= 2 {
            Some(format!(
                "近 24h 检测到 {} 次落地 IP 漂移，建议切换静态稳定节点",
                runtime.drift_count_24h
            ))
        } else {
            None
        },
        non_official_endpoint,
        non_official_endpoint_detail: local
            .hygiene
            .settings_non_official_endpoint
            .clone()
            .or_else(|| local.hygiene.system_env_endpoint_conflicts.first().cloned()),
        ban_residue_or_cross_org_404,
        multi_acct_quota_relay: runtime.multi_acct_quota_relay_suspected,
        multi_acct_quota_relay_detail: runtime.multi_acct_quota_relay_detail.clone(),
        cross_client_or_multi_org_mix,
        stale_or_polluted_cli_residue,
        multi_acct_detail,
        cloud_severe_flag_active,
        cloud_warning_active: cloud_snap
            .as_ref()
            .map(|s| {
                s.has_monitoring_notice
                    && s.active_flag_types.iter().any(|f| !f.starts_with("kyc_"))
            })
            .unwrap_or(false),
        cloud_warning_detail: cloud_snap
            .as_ref()
            .and_then(|s| s.warning_summary_zh.clone()),
        persona_kyc_pending_or_expired,
        in_high_risk_window,
        high_risk_window_detail,
        severe_automation_or_429,
        mild_rate_limit_429,
        mild_scheduled_tasks,
        rhythm_detail: if mild_scheduled_tasks && !mild_rate_limit_429 {
            Some(format!(
                "检测到 {} 个近期活跃定时任务（≥{} 个轻微提醒阈值），建议控制频率避免压线限流",
                active_sched, ACTIVE_SCHEDULED_TASKS_WARN_THRESHOLD
            ))
        } else {
            None
        },
        quit_cookie_403_hit: local.desktop.cookie_403_hits > 0,
        proxy_or_hold_unready,
        disconnect_detail,
        telemetry_env_missing_count: if cli_telemetry_exempt {
            0
        } else {
            local.hygiene.privacy_missing_keys.len()
        },
        telemetry_dir_bytes: local.hygiene.telemetry_total_bytes,
        persona_kyc_verified_over_72h,
        portal_verified_passed,
    };

    let score_result = compute_risk_score(&score_input);

    // 计算体检分组中存在 warn/danger 的待处理计数（用于左侧徽章）
    let mut pending_issue_count = 0usize;
    let mut has_danger_issue = false;
    if in_high_risk_window {
        pending_issue_count += 1;
    }
    if severe_automation_or_429
        || mild_rate_limit_429
        || mild_scheduled_tasks
        || runtime.multi_acct_quota_relay_suspected
    {
        pending_issue_count += 1;
        if severe_automation_or_429 || runtime.multi_acct_quota_relay_suspected {
            has_danger_issue = true;
        }
    }
    if geo_blocked_exit_region
        || geo_cross_continent_mismatch
        || geo_same_continent_diff_country
        || runtime.timezone_iana_mismatch
        || severe_ip_risk
    {
        pending_issue_count += 1;
        if geo_blocked_exit_region
            || geo_cross_continent_mismatch
            || ip_risk_lower.as_deref() == Some("abuser")
        {
            has_danger_issue = true;
        }
    }
    if ban_residue_or_cross_org_404 || cross_client_or_multi_org_mix || stale_or_polluted_cli_residue {
        pending_issue_count += 1;
        if ban_residue_or_cross_org_404 {
            has_danger_issue = true;
        }
    }
    if non_official_endpoint {
        pending_issue_count += 1;
        has_danger_issue = true;
    }
    if local.desktop.cookie_403_hits > 0 || proxy_or_hold_unready {
        pending_issue_count += 1;
        if local.desktop.cookie_403_hits > 0
            || !runtime.clash_online
            || !runtime.tun_online
            || runtime.live_flow_anomalies > 0
        {
            has_danger_issue = true;
        }
    }
    if !cli_telemetry_exempt
        && (!local.hygiene.privacy_missing_keys.is_empty()
            || local.hygiene.telemetry_total_bytes > 0)
    {
        pending_issue_count += 1;
    }
    // P0-4：云端致命高危态必须同步计入 pending_issue_count，绝不允许本机洁净时侧边栏显示绿灯 OK 或账户卡写「状态安全」
    if account_banned || chat_restricted {
        pending_issue_count += 1;
        has_danger_issue = true;
    }
    if portal_hold {
        pending_issue_count += 1;
        has_danger_issue = true;
    }
    if cloud_severe_flag_active {
        pending_issue_count += 1;
        has_danger_issue = true;
    }
    if persona_kyc_pending_or_expired {
        pending_issue_count += 1;
        has_danger_issue = true;
    }

    AccountAuditReport {
        profile_id: local.profile_id.clone(),
        audited_at_ms: now_ms,
        email_masked,
        org_id_prefix8,
        plan,
        merchant_channel,
        account_age_days,
        account_age_hours,
        subscription_age_days,
        subscription_age_hours,
        local_device_age_days,
        local_device_age_hours,
        subscription_renew_label,
        subscription_renew_is_estimated,
        workspace_geo,
        exit_country,
        exit_colo,
        exit_ip_purity: runtime.exit_ip_purity.clone(),
        exit_ip_risk_level: runtime.exit_ip_risk_level.clone(),
        geo_consistency,
        cloud_verified,
        cloud_stale,
        cloud_age_days,
        verify_count: if cloud_verified {
            cache.map(|c| c.verify_count).unwrap_or(0)
        } else {
            0
        },
        cloud_snapshot: cloud_snap,
        quota,
        score_result,
        local,
        runtime_clash_port: runtime.clash_port,
        runtime_proxy_ok: runtime.clash_online && runtime.tun_online,
        runtime_bg_procs: runtime.bg_claude_procs,
        runtime_kill_hold_active: runtime.kill_hold_active,
        runtime_kill_hold_secs: runtime.kill_hold_remaining_secs,
        runtime_disconnect_guard_ok: !proxy_or_hold_unready,
        runtime_disconnect_gaps: disconnect_gaps,
        denoised_oauth_403_count,
        log_flow_items,
        pending_issue_count,
        has_danger_issue,
        in_new_acct_window,
        in_pay_window,
        in_kyc_72h_window,
        recent_local_upgrade_24h,
        primary_source,
        detected_accounts,
        topology,
        multi_acct_quota_relay_suspected: runtime.multi_acct_quota_relay_suspected,
        multi_acct_quota_relay_detail: runtime.multi_acct_quota_relay_detail.clone(),
        archived_accounts: Vec::new(),
    }
}

/// 统一候选额度快照（用于 4 路官方真值源按同号与时间戳择优）
struct QuotaCandidate {
    priority_rank: u8,
    fetched_at_ms: i64,
    five_hour_pct: Option<f64>,
    five_hour_resets_at: Option<String>,
    seven_day_pct: Option<f64>,
    seven_day_resets_at: Option<String>,
    source: DataSource,
    source_label: &'static str,
    action_verb: &'static str,
}

/// 第三方源（Orca）强归属校验：必须携带非空 `org_prefix8`，且存在主号 `active_org_prefix` 时必须精确匹配
fn orca_org_strictly_matches(active_org_prefix: Option<&str>, cand_org: Option<&str>) -> bool {
    let Some(got) = cand_org.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    match active_org_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        Some(want) => want.eq_ignore_ascii_case(got),
        None => true,
    }
}

/// 4 路零风控官方真值源按「同账号过滤 + 最新时间戳」择优，叠加跨端活跃联判防误归零
#[allow(clippy::too_many_arguments)]
fn build_quota_summary(
    local: &LocalAccountAudit,
    cloud_snap: Option<&CloudProbeSnapshot>,
    last_verified_ms: Option<i64>,
    cloud_stale: bool,
    now_ms: i64,
    allow_cli_usage_fallback: bool,
    primary_is_free: bool,
    active_org_prefix: Option<&str>,
) -> QuotaDisplaySummary {
    let soft_locked = local.desktop.five_hour_soft_lock_hits > 0
        || (allow_cli_usage_fallback
            && local
                .claude_json
                .cached_usage
                .as_ref()
                .map(|u| u.five_hour_locked_reason.is_some() || u.seven_day_locked_reason.is_some())
                .unwrap_or(false));

    // P1-3：确认当前主号为 Free 套餐时强制清零额度候选（杜绝退订回 Free 后残留同 org statusline/桌面/云端缓存误显旧付费额度）
    if primary_is_free {
        return QuotaDisplaySummary {
            five_hour_pct: None,
            seven_day_pct: None,
            five_hour_resets_at: None,
            seven_day_resets_at: None,
            stamp_short: "无额度窗口".into(),
            source_label: "Free 无订阅".into(),
            stamp_tooltip: "Free 免费账号无 5h/7d 付费订阅额度窗口".into(),
            five_hour_offline_note: Some("Free 账号无 5h 订阅额度窗口".into()),
            seven_day_offline_note: Some("Free 账号无 7d 订阅额度窗口".into()),
            soft_locked: false,
            source: DataSource::LocalConfig,
        };
    }

    let org_matches = |cand_org: Option<&str>| -> bool {
        match (active_org_prefix, cand_org) {
            (Some(want), Some(got)) if !want.is_empty() && !got.is_empty() => {
                want.eq_ignore_ascii_case(got)
            }
            // P1-C7：当存在跨端多号混登且已明确主号 orgPrefix8 时，拒绝无标签旧缓存跨号串账
            (Some(want), None) if !want.is_empty() && local.cross_client_org_mismatch => false,
            _ => true,
        }
    };

    let mut candidates: Vec<QuotaCandidate> = Vec::new();

    // 源 1：Claude Code statusLine 原生被动桥接（零外网请求、每轮对话秒级更新）
    if let Some(ref sl) = local.statusline_usage {
        let explicit_org_match = match (active_org_prefix, sl.org_prefix8.as_deref()) {
            (Some(want), Some(got)) if !want.is_empty() && !got.is_empty() => {
                want.eq_ignore_ascii_case(got)
            }
            _ => false,
        };
        if (allow_cli_usage_fallback || explicit_org_match)
            && (sl.five_hour_pct.is_some() || sl.seven_day_pct.is_some())
            && org_matches(sl.org_prefix8.as_deref())
        {
            candidates.push(QuotaCandidate {
                priority_rank: 4,
                fetched_at_ms: sl.fetched_at_ms.unwrap_or(0),
                five_hour_pct: sl.five_hour_pct,
                five_hour_resets_at: sl.five_hour_resets_at.clone(),
                seven_day_pct: sl.seven_day_pct,
                seven_day_resets_at: sl.seven_day_resets_at.clone(),
                source: DataSource::StatuslineBridge,
                source_label: "状态栏实时",
                action_verb: "同步",
            });
        }
    }

    // 源 1B & 源 2 & 源 3：Orca 会话（强制 org_prefix8 精准绑定）/ Claude Desktop 缓存 / CLI 缓存
    let mut push_cached_src = |opt: Option<&local_scan::CachedUsageSummary>, rank: u8, label: &'static str, verb: &'static str, strict_org: bool| {
        if let Some(u) = opt {
            let org_ok = if strict_org { orca_org_strictly_matches(active_org_prefix, u.org_prefix8.as_deref()) } else { org_matches(u.org_prefix8.as_deref()) };
            if (u.five_hour_pct.is_some() || u.seven_day_pct.is_some()) && org_ok {
                candidates.push(QuotaCandidate {
                    priority_rank: rank, fetched_at_ms: u.fetched_at_ms.unwrap_or(0),
                    five_hour_pct: u.five_hour_pct, five_hour_resets_at: u.five_hour_resets_at.clone(),
                    seven_day_pct: u.seven_day_pct, seven_day_resets_at: u.seven_day_resets_at.clone(),
                    source: DataSource::LocalConfig, source_label: label, action_verb: verb,
                });
            }
        }
    };
    push_cached_src(local.orca_usage.as_ref(), 3, "Orca 会话", "同步", true);
    push_cached_src(local.desktop.cached_usage.as_ref(), 2, "桌面端缓存", "采样", false);
    if allow_cli_usage_fallback { push_cached_src(local.claude_json.cached_usage.as_ref(), 1, "CLI 缓存", "采样", false); }

    // 源 4：历史手动云端核验快照（不再无条件霸占更新的本地缓存，严格按 org_matches 与时间戳竞争）
    if let (Some(snap), Some(v_ms)) = (cloud_snap, last_verified_ms) {
        if (snap.five_hour_pct.is_some() || snap.seven_day_pct.is_some())
            && org_matches(snap.org_id_prefix8.as_deref())
        {
            candidates.push(QuotaCandidate {
                priority_rank: 3,
                fetched_at_ms: v_ms,
                five_hour_pct: snap.five_hour_pct,
                five_hour_resets_at: snap.five_hour_resets_at.clone(),
                seven_day_pct: snap.seven_day_pct,
                seven_day_resets_at: snap.seven_day_resets_at.clone(),
                source: DataSource::OfficialProbe,
                source_label: if cloud_stale { "云端缓存" } else { "手动核验" },
                action_verb: if cloud_stale { "核验" } else { "同步" },
            });
        }
    }

    // 按时间戳降序择优（时间戳相同时按 priority_rank 降序）
    candidates.sort_by(|a, b| {
        b.fetched_at_ms
            .cmp(&a.fetched_at_ms)
            .then_with(|| b.priority_rank.cmp(&a.priority_rank))
    });

    // 若最新候选存在物理上界越界（如历史测试残留脏文件导致 5h 倒计时 > 5h15m），优先回退到下一个完全合法的候选源，避免脏文件压死正常缓存
    let is_candidate_physically_valid = |c: &QuotaCandidate| -> bool {
        let five_oob = statusline_bridge::is_quota_reset_out_of_bounds(
            c.five_hour_resets_at.as_deref(),
            now_ms,
            statusline_bridge::FIVE_HOUR_MAX_FUTURE_MS,
        );
        let seven_oob = statusline_bridge::is_quota_reset_out_of_bounds(
            c.seven_day_resets_at.as_deref(),
            now_ms,
            statusline_bridge::SEVEN_DAY_MAX_FUTURE_MS,
        );
        !five_oob && !seven_oob
    };
    let best_idx = candidates
        .iter()
        .position(is_candidate_physically_valid)
        .unwrap_or(0);

    if !candidates.is_empty() {
        let best = candidates.swap_remove(best_idx);
        let fetched_ms = best.fetched_at_ms;
        let short = if fetched_ms > 0 {
            format_short_age(fetched_ms, now_ms)
        } else {
            "缓存".into()
        };
        let tooltip = match (best.source_label, fetched_ms > 0) {
            ("桌面端缓存", true) => format!(
                "桌面端缓存 · {short}采样（官方约每15分落盘，变更后低频同步）"
            ),
            ("桌面端缓存", false) => {
                "桌面端缓存采样（官方约每15分落盘，变更后低频同步）".to_string()
            }
            ("状态栏实时", true) => format!(
                "状态栏实时 · {short}同步（CLI 零外网被动桥接，安静20秒后同步）"
            ),
            ("状态栏实时", false) => {
                "状态栏实时同步（CLI 零外网被动桥接，安静20秒后同步）".to_string()
            }
            (_, true) => format!("{} · {}{}", best.source_label, short, best.action_verb),
            (_, false) => format!("{}{}", best.source_label, best.action_verb),
        };

        // 跨端活跃联判：不仅看 CLI .jsonl，还叠加 Desktop 主日志最近写入时间（复用 checked 时间原语杜绝未来时间戳误判）
        let desktop_active_5h = local
            .desktop
            .last_active_ms
            .and_then(|m| crate::config::elapsed_ms_checked(m, now_ms))
            .map(|e| e <= FIVE_HOUR_MS as u64)
            .unwrap_or(false);
        let desktop_active_7d = local
            .desktop
            .last_active_ms
            .and_then(|m| crate::config::elapsed_ms_checked(m, now_ms))
            .map(|e| e <= CLOUD_CACHE_TTL_MS as u64)
            .unwrap_or(false);
        let any_activity_5h = local.behavior.last_5h.assistant_turns > 0 || desktop_active_5h;
        let any_activity_7d = local.behavior.last_7d.assistant_turns > 0 || desktop_active_7d;

        // 物理窗口上界校验：若同份快照任一窗口越界，整份快照视为异常缓存全部拦截，杜绝假数据混入
        let resets_5h_out_of_bounds = statusline_bridge::is_quota_reset_out_of_bounds(
            best.five_hour_resets_at.as_deref(),
            now_ms,
            statusline_bridge::FIVE_HOUR_MAX_FUTURE_MS,
        );
        let resets_7d_out_of_bounds = statusline_bridge::is_quota_reset_out_of_bounds(
            best.seven_day_resets_at.as_deref(),
            now_ms,
            statusline_bridge::SEVEN_DAY_MAX_FUTURE_MS,
        );
        if resets_5h_out_of_bounds || resets_7d_out_of_bounds {
            let reason = format!(
                "{} 检测到重置时间超出 Claude 物理窗口上限，已拦截异常缓存，待客户端同步或手动核验",
                best.source_label
            );
            return QuotaDisplaySummary {
                five_hour_pct: None,
                seven_day_pct: None,
                five_hour_resets_at: None,
                seven_day_resets_at: None,
                stamp_short: "待同步".into(),
                source_label: best.source_label.to_string(),
                stamp_tooltip: reason.clone(),
                five_hour_offline_note: Some(reason.clone()),
                seven_day_offline_note: Some(reason),
                soft_locked,
                source: DataSource::Unknown,
            };
        }

        // P1-12：5h 窗口过窗检测——窗口过期或已过重置点时绝不捏造 0%（跨设备或网页端可能已消耗额度），一律返回 None + 诚实待刷新说明
        let cache_expired_5h = fetched_ms > 0 && now_ms.saturating_sub(fetched_ms) > FIVE_HOUR_MS;
        let resets_5h_passed = best
            .five_hour_resets_at
            .as_deref()
            .and_then(|iso| DateTime::parse_from_rfc3339(iso).ok())
            .map(|dt| dt.timestamp_millis() < now_ms)
            .unwrap_or(false);
        let raw_5h = best.five_hour_pct.map(|v| v.round().clamp(0.0, 100.0) as u32);
        // 仅当账号确实存在 5h 窗口（常规 Pro/Team 等）时才判 5h 过窗；无 5h 仅 7D 的 Max 账号绝不误标过窗导致 HUD 丢失 7D 环
        let has_5h_window = raw_5h.is_some() || best.five_hour_resets_at.is_some();
        let (five_pct, five_resets_out, offline_note) = if has_5h_window && (cache_expired_5h || resets_5h_passed) {
            let note = if any_activity_5h {
                format!(
                    "{}（{short}）原 5h 窗口已重置，且检测到近 5h 有活跃对话，暂停展示旧值，待客户端更新或手动核验",
                    best.source_label
                )
            } else {
                format!(
                    "{}（{short}）原 5h 窗口已重置，待客户端同步或手动核验最新用量",
                    best.source_label
                )
            };
            (None, None, Some(note))
        } else {
            (raw_5h, best.five_hour_resets_at.clone(), None)
        };

        // P1-12：7d 窗口过窗检测——同样不捏造 0%，一律返回 None + 诚实待刷新说明
        let cache_expired_7d =
            fetched_ms > 0 && now_ms.saturating_sub(fetched_ms) > CLOUD_CACHE_TTL_MS;
        let resets_7d_passed = best
            .seven_day_resets_at
            .as_deref()
            .and_then(|iso| DateTime::parse_from_rfc3339(iso).ok())
            .map(|dt| dt.timestamp_millis() < now_ms)
            .unwrap_or(false);
        let raw_7d = best.seven_day_pct.map(|v| v.round().clamp(0.0, 100.0) as u32);
        let (seven_pct, seven_resets_out, seven_offline_note) =
            if resets_7d_passed || cache_expired_7d {
                let note = if any_activity_7d {
                    format!(
                        "{}（{short}采样）所属 7d 周期已重置，暂停显示过期旧值，待客户端更新或手动核验",
                        best.source_label
                    )
                } else {
                    format!(
                        "{}（{short}采样）所属 7d 周期已重置，待客户端同步或手动核验最新用量",
                        best.source_label
                    )
                };
                (None, None, Some(note))
            } else {
                (raw_7d, best.seven_day_resets_at.clone(), None)
            };

        let source = if (offline_note.is_some() || seven_offline_note.is_some())
            && best.source != DataSource::OfficialProbe
        {
            DataSource::OfflineJsonl
        } else {
            best.source
        };

        return QuotaDisplaySummary {
            five_hour_pct: five_pct,
            seven_day_pct: seven_pct,
            five_hour_resets_at: five_resets_out,
            seven_day_resets_at: seven_resets_out,
            stamp_short: short,
            source_label: best.source_label.to_string(),
            stamp_tooltip: tooltip,
            five_hour_offline_note: offline_note,
            seven_day_offline_note: seven_offline_note,
            soft_locked,
            source,
        };
    }

    QuotaDisplaySummary {
        five_hour_pct: None,
        seven_day_pct: None,
        five_hour_resets_at: None,
        seven_day_resets_at: None,
        stamp_short: "暂无".into(),
        source_label: "暂无".into(),
        stamp_tooltip: "本机尚无额度缓存，登录 Claude 或开启状态栏桥接后自动同步".into(),
        five_hour_offline_note: None,
        seven_day_offline_note: None,
        soft_locked,
        source: DataSource::Unknown,
    }
}

/// 专供主窗与悬浮窗后台轻量刷新调用的快速本地额度读取（零外网请求）
pub fn collect_quick_hud_quota(ctx: &ProfileContext, cache_path: &Path) -> QuotaDisplaySummary {
    let now_ms = local_scan::now_epoch_ms_i64();
    let local = scan_local_profile(ctx);
    let cache_entry = load_profile_cloud_cache_for_local(cache_path, &ctx.profile_id, &local);
    let last_verified_ms = cache_entry.as_ref().and_then(|c| c.last_verified_at_ms);
    let cloud_stale = last_verified_ms
        .map(|ms| now_ms.saturating_sub(ms) > CLOUD_CACHE_TTL_MS)
        .unwrap_or(false);
    let cloud_snap = cache_entry.as_ref().and_then(|c| c.last_snapshot.as_ref());

    let active_org = local
        .desktop
        .latest_active_org_prefix
        .as_deref()
        .or_else(|| cloud_snap.and_then(|s| s.org_id_prefix8.as_deref()))
        .or(local.claude_json.org_uuid_prefix8.as_deref());

    let primary_matches_cli = match (local.claude_json.org_uuid_prefix8.as_deref(), active_org) {
        (Some(c), Some(a)) => c.eq_ignore_ascii_case(a),
        _ => true,
    };
    // P1-12：HUD 快读与主报告 100% 复用唯一原语 `resolve_local_paid_override_for_cloud_free`，Free 升级 Pro（桌面端或 CLI）后悬浮窗立即解禁
    let cloud_is_free = cloud_snap
        .map(|s| s.plan.eq_ignore_ascii_case("Free"))
        .unwrap_or(false);
    let local_paid_overrides_cloud_free =
        resolve_local_paid_override_for_cloud_free(&local, cloud_snap, primary_matches_cli)
            .is_some();
    let desktop_detected_paid = local
        .desktop
        .detected_plan
        .as_deref()
        .filter(|p| is_paid_plan_label(p));
    let local_desktop_confirms_paid =
        local_paid_overrides_cloud_free || desktop_detected_paid.is_some() || local.desktop.inferred_paid_upgrade_at_ms.is_some();

    // P1-6 + R2-P1-2：仅当 CLI 与当前主号同组织（primary_matches_cli）时才参考 ~/.claude.json 的 Free 标签；
    // 绝不允许残留异号 CLI Free 副号清零桌面端老付费主号的 HUD 额度
    let cli_plan_is_free = (primary_matches_cli
        && local
            .claude_json
            .plan_label
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("Free"))
            .unwrap_or(false)
        && !local_desktop_confirms_paid)
        || (cloud_is_free && !local_paid_overrides_cloud_free);
    let allow_cli = !cli_plan_is_free && primary_matches_cli;

    build_quota_summary(
        &local,
        cloud_snap,
        last_verified_ms,
        cloud_stale,
        now_ms,
        allow_cli,
        cli_plan_is_free,
        active_org,
    )
}

// ==================== First-Write-Wins 无损写入 settings.json 纯函数 ====================

/// 纯函数：无损补齐 4/4 隐私降噪环境变量（保留用户自定义 hooks / permissions / 其余 env 键），
/// 并返回 `(新 JSON 内容, 修改前各键的原值映射)` 供 First-Write-Wins 基线捕获。
pub fn patch_settings_json_privacy_4(
    existing_json: Option<&str>,
) -> Result<(String, HashMap<String, Option<String>>), String> {
    let mut root: Value = match existing_json {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                .map_err(|e| format!("解析现有 settings.json 失败: {e}"))?
        }
        _ => serde_json::json!({}),
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "settings.json 根节点不是 JSON 对象".to_string())?;
    let env_val = obj
        .entry("env")
        .or_insert_with(|| Value::Object(Map::new()));
    if !env_val.is_object() {
        *env_val = Value::Object(Map::new());
    }
    let env_map = env_val.as_object_mut().expect("env map");

    let mut original_values = HashMap::new();
    for k in PRIVACY_ENV_KEYS {
        // BUG-P1-17：保留非字符串原值（如 bool/number）避免撤回时被误删
        let orig = env_map.get(k).map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        original_values.insert(k.to_string(), orig);
        env_map.insert(k.to_string(), Value::String("1".to_string()));
    }

    let pretty =
        serde_json::to_string_pretty(&root).map_err(|e| format!("序列化 settings.json 失败: {e}"))?;
    Ok((pretty, original_values))
}

/// 纯函数：无损移除 `settings.json` 中的非官方 API 端点键，返回 `(新 JSON, 被移除键原值映射)`
pub fn patch_settings_json_restore_official_endpoint(
    existing_json: &str,
) -> Result<(String, HashMap<String, Option<String>>), String> {
    let mut root: Value = serde_json::from_str(existing_json.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("解析 settings.json 失败: {e}"))?;
    let mut removed = HashMap::new();
    if let Some(env_map) = root
        .as_object_mut()
        .and_then(|o| o.get_mut("env"))
        .and_then(|e| e.as_object_mut())
    {
        for k in API_ENDPOINT_ENV_KEYS {
            if let Some(v) = env_map.get(k).and_then(|v| v.as_str()) {
                if local_scan::is_non_official_anthropic_url(v) {
                    removed.insert(k.to_string(), Some(v.to_string()));
                    env_map.remove(k);
                }
            }
        }
    }
    let pretty =
        serde_json::to_string_pretty(&root).map_err(|e| format!("序列化 settings.json 失败: {e}"))?;
    Ok((pretty, removed))
}

/// 纯函数：按首次基线精准撤回 `settings.json` 中被修改的 `env` 键（100% 保留用户后续新增的 hooks / permissions / 其余 env 键）
pub fn rollback_settings_json_env_keys(
    current_json: &str,
    original_env: &std::collections::BTreeMap<String, Option<String>>,
) -> Result<String, String> {
    let mut root: Value = serde_json::from_str(current_json.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("解析 settings.json 失败: {e}"))?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "settings.json 根节点不是 JSON 对象".to_string())?;
    let env_val = obj
        .entry("env")
        .or_insert_with(|| Value::Object(Map::new()));
    if !env_val.is_object() {
        *env_val = Value::Object(Map::new());
    }
    let env_map = env_val.as_object_mut().expect("env map");

    for (k, orig) in original_env {
        // P1-2：统一复用 PRIVACY_ENV_KEYS + ALL_ANTHROPIC_ENDPOINT_ENV_KEYS（含 ANTHROPIC_API_URL），彻底消灭正向清理与撤回白名单分裂
        let trimmed_k = k.trim();
        let allowed = matches!(
            trimmed_k,
            "DISABLE_TELEMETRY"
                | "DISABLE_ERROR_REPORTING"
                | "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
                | "DISABLE_BUG_COMMAND"
        ) || crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS
            .iter()
            .any(|allowed_ep| allowed_ep.eq_ignore_ascii_case(trimmed_k));
        if !allowed {
            return Err(format!(
                "安全拦截：拒绝向 settings.json 回滚非白名单环境变量键 ({k})"
            ));
        }
        match orig {
            Some(v) => {
                let cur_val = env_map
                    .get(k.as_str())
                    .or_else(|| env_map.get(trimmed_k))
                    .and_then(Value::as_str);
                if crate::rollback::should_restore_env_var_value(trimmed_k, v, cur_val) {
                    env_map.insert(k.clone(), Value::String(v.clone()));
                }
            }
            None => {
                env_map.remove(k);
            }
        }
    }
    serde_json::to_string_pretty(&root).map_err(|e| format!("序列化 settings.json 失败: {e}"))
}

/// Windows 共享只读读取文本文件（严格返回错误 + 拦截重解析点 + 16 MiB 流式上限防 OOM，绝不静默吞错导致空覆写）
pub(crate) fn read_text_shared_strict(path: &Path) -> Result<String, String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    crate::config::ensure_no_reparse_point_in_path(path, "读取配置安全校验失败")?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        opts.share_mode(0x7);
    }
    let file = opts.open(path).map_err(|e| format!("打开文件失败: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取文件失败: {e}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("文件体积超出安全上限 (16MB)".into());
    }
    String::from_utf8(bytes).map_err(|e| format!("文件内容非有效 UTF-8: {e}"))
}

/// 共享给桌面端与控制台的一键补齐 4/4 降噪（自动捕获 First-Write-Wins 基线）
pub fn apply_claude_privacy_env_fix(cli_dir: &Path) -> Result<String, String> {
    fs::create_dir_all(cli_dir).map_err(|e| format!("创建 ~/.claude 目录失败: {e}"))?;
    let settings_path = cli_dir.join("settings.json");
    let existed_before = settings_path.exists();
    let existing = if existed_before {
        Some(read_text_shared_strict(&settings_path).map_err(|e| {
            format!("读取现有 ~/.claude/settings.json 失败，已中止写入以保护原配置: {e}")
        })?)
    } else {
        None
    };
    let (merged, orig_map) = patch_settings_json_privacy_4(existing.as_deref())?;

    crate::rollback::capture_claude_settings_env_baseline_if_needed(
        &settings_path,
        existed_before,
        &orig_map,
    );

    atomic_write_text(&settings_path, &merged, "写入 settings.json 失败")?;
    Ok("已无损补齐 4/4 隐私降噪环境变量（已锁定首次基线，可随时精准撤回）".into())
}

/// 共享给桌面端与控制台的一键清空 `~/.claude/telemetry` 目录（全链路重解析点/Junction 校验，禁裸 remove_dir_all）
pub fn clean_claude_telemetry_dir(cli_dir: &Path) -> Result<(usize, u64), String> {
    let tel_dir = cli_dir.join("telemetry");
    if !tel_dir.exists() && fs::symlink_metadata(&tel_dir).is_err() {
        return Ok((0, 0));
    }
    crate::config::remove_dir_contents_safe(&tel_dir)
        .map_err(|e| format!("清理 telemetry 目录失败: {e}"))
}

/// 共享给桌面端与控制台的一键还原官方 API 端点（First-Write-Wins 备份 `settings.json` + HKCU/HKLM 冲突环境变量）
pub fn restore_claude_official_endpoint(
    cli_dir: Option<&Path>,
    clean_system_env: bool,
) -> Result<String, String> {
    let mut actions: Vec<String> = Vec::new();

    if let Some(dir) = cli_dir {
        let settings_path = dir.join("settings.json");
        if settings_path.exists() {
            if let Ok(raw) = obs::tap_read("settings_read_failed", &settings_path, fs::read_to_string(&settings_path)) {
                let (patched, removed) = patch_settings_json_restore_official_endpoint(&raw)?;
                if !removed.is_empty() {
                    crate::rollback::capture_claude_settings_env_baseline_if_needed(
                        &settings_path,
                        true,
                        &removed,
                    );
                    atomic_write_text(&settings_path, &patched, "写回 settings.json 失败")?;
                    actions.push(format!(
                        "已移除 settings.json 中的 {} 项非官方端点",
                        removed.len()
                    ));
                }
            }
        }
    }

    if clean_system_env {
        #[cfg(windows)]
        {
            use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
            use winreg::RegKey;
            let mut hkcu_orig = Vec::new();
            let mut hklm_orig = Vec::new();
            let mut env_changed = false;

            if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
            {
                for k in API_ENDPOINT_ENV_KEYS {
                    if let Ok(v) = key.get_value::<String, _>(k) {
                        if local_scan::is_non_official_anthropic_url(&v) {
                            key.delete_value(k)
                                .map_err(|e| format!("清理用户环境变量 {k} 失败: {e}"))?;
                            hkcu_orig.push((k.to_string(), v));
                            env_changed = true;
                        }
                    }
                }
            }
            match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                KEY_READ | KEY_WRITE,
            ) {
                Ok(key) => {
                    for k in API_ENDPOINT_ENV_KEYS {
                        if let Ok(v) = key.get_value::<String, _>(k) {
                            if local_scan::is_non_official_anthropic_url(&v) {
                                key.delete_value(k)
                                    .map_err(|e| format!("清理系统环境变量 {k} 失败: {e}"))?;
                                hklm_orig.push((k.to_string(), v));
                                env_changed = true;
                            }
                        }
                    }
                }
                Err(_) => {
                    if let Ok(ro) = RegKey::predef(HKEY_LOCAL_MACHINE)
                        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
                    {
                        let mut del_cmds = Vec::new();
                        for k in API_ENDPOINT_ENV_KEYS {
                            if let Ok(v) = ro.get_value::<String, _>(k) {
                                if local_scan::is_non_official_anthropic_url(&v) {
                                    hklm_orig.push((k.to_string(), v));
                                    del_cmds.push(format!(
                                        "Remove-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment' -Name '{}' -ErrorAction Stop",
                                        k.replace('\'', "''")
                                    ));
                                }
                            }
                        }
                        if !del_cmds.is_empty() {
                            crate::rollback::run_ps_elevated_checked(
                                &del_cmds.join("; "),
                                "清理系统级非官方端点环境变量",
                            )?;
                            env_changed = true;
                        }
                    }
                }
            }
            if env_changed {
                crate::rollback::notify_windows_env_and_inet_refresh();
            }
            if !hkcu_orig.is_empty() || !hklm_orig.is_empty() {
                crate::rollback::capture_sys_env_baseline_if_needed(
                    &hkcu_orig,
                    &hklm_orig,
                    None,
                    None,
                    None,
                );
                actions.push(format!(
                    "已清理 {} 项系统环境变量非官方端点并广播生效",
                    hkcu_orig.len() + hklm_orig.len()
                ));
            }
        }
    }

    if actions.is_empty() {
        Ok("当前已直连官方原生端点，无需修改。".into())
    } else {
        Ok(format!(
            "{}（已保存首次基线，可随时撤回）。",
            actions.join("；")
        ))
    }
}

/// B5 核心修复：无论查验的 sk 是否与本机当前桌面端/CLI 账号一致，均完整保存 org_snapshots 与 account_history，绝不丢失云端实证
pub fn persist_cloud_snapshot_and_history_for_org(
    cache_path: &Path,
    profile_id: &str,
    snap: &CloudProbeSnapshot,
    local: &LocalAccountAudit,
    runtime: &RuntimeGuardContext,
    update_default_profile: bool,
) -> (ProfileCloudCache, AccountAuditReport) {
    let org_key_opt = snap
        .org_id_prefix8
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let prev_for_org = org_key_opt
        .as_deref()
        .and_then(|o| load_org_cloud_cache(cache_path, o));
    let org_cache = ProfileCloudCache {
        profile_id: profile_id.to_string(),
        bound_workspace_geo: snap.workspace_geo.clone().or_else(|| {
            prev_for_org
                .as_ref()
                .and_then(|p| p.bound_workspace_geo.clone())
        }),
        // P0-2：若封号 401/403 导致云端未返回 org UUID，仅在显式批准写入主档案（update_default_profile）时才允许绑定本机活跃 org，
        // 严禁未确认的无归属封号 sk 静默污染健康主号缓存
        bound_org_prefix8: snap
            .org_id_prefix8
            .clone()
            .or_else(|| {
                prev_for_org
                    .as_ref()
                    .and_then(|p| p.bound_org_prefix8.clone())
            })
            .or_else(|| {
                if snap.is_banned && update_default_profile {
                    local
                        .desktop
                        .latest_active_org_prefix
                        .clone()
                        .or_else(|| local.desktop.org_id_prefixes.first().cloned())
                        .or_else(|| local.claude_json.org_uuid_prefix8.clone())
                } else {
                    None
                }
            }),
        verify_count: prev_for_org.as_ref().map(|p| p.verify_count + 1).unwrap_or(1),
        last_verified_at_ms: Some(snap.verified_at_ms),
        last_snapshot: Some(snap.clone()),
    };

    if update_default_profile {
        let _ = save_profile_cloud_cache(cache_path, &org_cache); // 失败已在 mutate_audit_cache_store 内留痕
    } else if let Some(ref org_key) = org_key_opt {
        let _ = mutate_audit_cache_store(cache_path, |store| { // 写失败已在 mutate_audit_cache_store 内留痕（cache_write_failed）；缓存落盘失败不阻断审计主流程
            store.org_snapshots.insert(org_key.clone(), org_cache.clone());
            store.known_accounts.insert(
                org_key.clone(),
                KnownAccountMeta {
                    org_prefix8: org_key.clone(),
                    email_masked: snap.email_masked.clone(),
                    plan: Some(snap.plan.clone()).filter(|p| !p.is_empty() && p != "未知"),
                    source: "云端已识".into(),
                    updated_at_ms: snap.verified_at_ms,
                },
            );
            (true, ())
        });
    }

    let known = load_known_accounts_map(cache_path);
    let desktop_active_org = local
        .desktop
        .latest_active_org_prefix
        .as_deref()
        .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str))
        .map(|s| s.trim().to_ascii_lowercase());
    let cli_active_org = local
        .claude_json
        .org_uuid_prefix8
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());

    let local_for_report = match org_key_opt.as_deref() {
        Some(org_key)
            if desktop_active_org.as_deref() == Some(org_key)
                || (desktop_active_org.is_none() && cli_active_org.as_deref() == Some(org_key)) =>
        {
            local.clone()
        }
        Some(org_key) => {
            // 当本机桌面端正登着另一号 A、而用户核验号 B 的 sk 时，构造以号 B 为主视角的独立扫描镜像，确保号 B 云端快照不被 A 覆盖置空
            let mut mirror = LocalAccountAudit {
                profile_id: format!("cloud:{org_key}"),
                scanned_at_ms: snap.verified_at_ms.max(local.scanned_at_ms),
                ..Default::default()
            };
            mirror.desktop.latest_active_org_prefix = Some(org_key.to_string());
            mirror.desktop.org_id_prefixes = vec![org_key.to_string()];
            mirror.hygiene.cli_installed = local.hygiene.cli_installed;
            mirror
        }
        None => local.clone(),
    };

    let report = build_account_audit_report_with_known(
        local_for_report,
        Some(&org_cache),
        runtime,
        &known,
    );
    let _ = upsert_account_history_from_report(cache_path, &report); // 失败已在 mutate_audit_cache_store 内留痕；历史落盘失败不影响本次报告
    (org_cache, report)
}

/// 桌面端按需 `sk` 核验并落盘脱敏缓存
///
/// 不再强行假定本机 CLI (`~/.claude.json`) 一定是唯一主力档案：
/// - 任何成功的 `sk` 云端核验，第一时间持久化至 `org_snapshots` 与 `account_history`，绝不因命中跨号确认或本机登录了其他账号而丢弃云端实证；
/// - 若 `allow_switch_primary == true`、或本机无 CLI、或 `sk` 组织等于 CLI 组织、或 `sk` 组织已出现在桌面端日志/配置中，均直接放行并设为当前主审计档案；
/// - 仅当本机 CLI 存在另一号，且本次 `sk` 既非 CLI 号也不在桌面端记录中、且尚未确认切换时，才返回带 `[ORG_MISMATCH_CONFIRM]` 的双账号脱敏对比提示，由前端一键确认切换。
pub async fn run_desktop_cloud_verify(
    ctx: &ProfileContext,
    cache_path: &Path,
    raw_input: &str,
    runtime: &RuntimeGuardContext,
    allow_switch_primary: bool,
) -> Result<AccountAuditReport, CloudProbeError> {
    let local = tokio::task::spawn_blocking({
        let c = ctx.clone();
        move || scan_local_profile(&c)
    })
    .await
    .map_err(|_| CloudProbeError {
        code: CloudProbeErrorCode::ProxyOrUpstreamFailed,
        http_status: 502,
        message: "本地扫描任务异常".into(),
        retry_after_secs: None,
    })?;

    let proxy_url = if runtime.clash_online && runtime.clash_port > 0 {
        Some(format!("http://127.0.0.1:{}", runtime.clash_port))
    } else { ctx.bound_proxy_port.map(|p| format!("http://127.0.0.1:{p}")) };

    if proxy_url.is_none() {
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "未检测到在线的 Clash Verge 本机代理端口，已拦截本次 sk 云端核验以防暴露本机真实公网 IP。请先启动 Clash Verge 并确保代理在线后再重试。".into(),
            retry_after_secs: None,
        });
    }

    // 安全红队 P0-6 + R4-P0-1 修复：生产态无条件实时核验 Mihomo 路由（绝不因 bound_proxy_port 跳过），
    // 递归展开嵌套策略组并校验 /rules 中 claude.ai 首命中 Claude-Fixed
    #[cfg(not(test))]
    {
        let ep = crate::mihomo::discover_endpoint().await.ok_or_else(|| CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "已拦截本次 sk 云端核验：无法连接 Clash Verge 控制接口校验出口合规性，请确保 Clash Verge 正在运行后再重试。".into(),
            retry_after_secs: None,
        })?;
        let m_cfg = crate::mihomo::fetch_configs(&ep).await.map_err(|_| CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "已拦截本次 sk 云端核验：读取 Clash 实时路由模式失败，为防止直连泄露已终止发送。".into(),
            retry_after_secs: None,
        })?;
        let proxies = crate::mihomo::fetch_proxies_raw(&ep).await.map_err(|_| CloudProbeError {
            code: CloudProbeErrorCode::InvalidSkOrProxy,
            http_status: 400,
            message: "已拦截本次 sk 云端核验：读取 Clash 策略组失败，无法确认出口合规性，已终止发送。".into(),
            retry_after_secs: None,
        })?;
        let global_terminal = crate::mihomo::resolve_terminal_proxy_node(&proxies, "GLOBAL");
        let claude_fixed_terminal =
            crate::mihomo::resolve_terminal_proxy_node(&proxies, "Claude-Fixed");
        let claude_ai_rule_target = if m_cfg.mode.eq_ignore_ascii_case("rule") {
            let rules = crate::mihomo::fetch_rules_raw(&ep).await.map_err(|_| CloudProbeError {
                code: CloudProbeErrorCode::InvalidSkOrProxy,
                http_status: 400,
                message: "已拦截本次 sk 云端核验：读取 Mihomo 规则表失败，无法确认 claude.ai 命中 Claude-Fixed，已终止发送。".into(),
                retry_after_secs: None,
            })?;
            crate::mihomo::resolve_first_matching_rule_proxy(&rules, "claude.ai")
        } else {
            None
        };
        if let Err(msg) = validate_clash_route_for_cloud_sk_probe(
            &m_cfg.mode,
            global_terminal.as_deref(),
            claude_fixed_terminal.as_deref(),
            claude_ai_rule_target.as_deref(),
        ) {
            return Err(CloudProbeError {
                code: CloudProbeErrorCode::InvalidSkOrProxy,
                http_status: 400,
                message: msg,
                retry_after_secs: None,
            });
        }
    }

    // 先完成只读探测，以便获取云端脱敏邮箱与套餐，不再盲目用 CLI orgId 拦死桌面端/网页端用户
    let snap = probe_session_key_readonly(
        raw_input,
        CloudProbeOptions {
            proxy_url,
            expected_org_prefix8: None,
            base_url: None,
            timeout_secs: Some(15),
            bypass_cooldown: allow_switch_primary,
        },
    )
    .await?;

    // P0-2：若本次 sessionKey 实锤封号但云端未返回 org_id_prefix8，且本机已识别到桌面端或 CLI 活跃账号，
    // 在用户未显式二次确认前严禁自动绑定覆写本机健康主号缓存（杜绝误贴小号封号 sk 导致健康主号永久锁死 ≤15 分）
    if !allow_switch_primary && snap.is_banned && snap.org_id_prefix8.is_none() {
        let local_active_org = local
            .desktop
            .latest_active_org_prefix
            .as_deref()
            .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str))
            .or(local.claude_json.org_uuid_prefix8.as_deref());
        if let Some(local_org) = local_active_org {
            let local_email = local
                .claude_json
                .email_masked
                .as_deref()
                .unwrap_or("本机已登录账号");
            return Err(CloudProbeError {
                code: CloudProbeErrorCode::OrgMismatch,
                http_status: 409,
                message: format!(
                    "[ORG_MISMATCH_CONFIRM] 检测到该浏览器 sessionKey 对应账号已触发官方封禁/吊销，但接口未返回组织编号（无法自动核实是否属于本机主号 {local_email} · {local_org}）。为防止误把副号封禁态写入健康主号，本次尚未落盘；若确认该 sessionKey 确实属于本机当前主号，请点击确认继续绑定。"
                ),
                retry_after_secs: None,
            });
        }
    }

    // 无论后续是否触发跨号确认或切换主档案，先立即持久化 org_snapshots 与完整历史档案（绝不丢失已查询的 sk 云端实证）
    let mut needs_org_mismatch_confirm = false;
    if !allow_switch_primary {
        if let (Some(cli_org), Some(actual_org)) = (
            local.claude_json.org_uuid_prefix8.as_deref(),
            snap.org_id_prefix8.as_deref(),
        ) {
            let matches_cli = cli_org.eq_ignore_ascii_case(actual_org);
            let matches_desktop = local
                .desktop
                .org_id_prefixes
                .iter()
                .any(|d| d.eq_ignore_ascii_case(actual_org));
            if !matches_cli && !matches_desktop {
                needs_org_mismatch_confirm = true;
            }
        }
    }

    if needs_org_mismatch_confirm {
        let _ = persist_cloud_snapshot_and_history_for_org(
            cache_path,
            &ctx.profile_id,
            &snap,
            &local,
            runtime,
            false,
        );
        let actual_org = snap.org_id_prefix8.as_deref().unwrap_or("");
        let cli_org = local.claude_json.org_uuid_prefix8.as_deref().unwrap_or("");
        let sk_email = snap.email_masked.as_deref().unwrap_or("未含邮箱");
        let cli_email = local.claude_json.email_masked.as_deref().unwrap_or("CLI账号");
        let cli_plan = local.claude_json.plan_label.as_deref().unwrap_or("未知");
        return Err(CloudProbeError {
            code: CloudProbeErrorCode::OrgMismatch,
            http_status: 409,
            message: format!(
                "[ORG_MISMATCH_CONFIRM] 当前浏览器账号 {sk_email} ({} · {actual_org}) 与本机 CLI 账号 {cli_email} ({cli_plan} · {cli_org}) 不一致（已同步保存至历史归档）。你可以直接以此浏览器/桌面端账号为主档案继续核验，或先去浏览器切回 CLI 账号。",
                snap.plan
            ),
            retry_after_secs: None,
        });
    }

    // 若本机当前桌面端存在另一账号，先确保原账号在历史归档中也留有记录，再落盘本次新查验账号的完整云端快照
    let desktop_first_org = local
        .desktop
        .latest_active_org_prefix
        .as_deref()
        .or_else(|| local.desktop.org_id_prefixes.first().map(String::as_str))
        .map(|s| s.trim().to_ascii_lowercase());
    let sk_org_lower = snap
        .org_id_prefix8
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    if let (Some(ref d_org), Some(ref s_org)) = (&desktop_first_org, &sk_org_lower) {
        if d_org != s_org {
            let prev_cache = load_profile_cloud_cache_for_local(cache_path, &ctx.profile_id, &local);
            let known_before = load_known_accounts_map(cache_path);
            let prev_rep = build_account_audit_report_with_known(
                local.clone(),
                prev_cache.as_ref(),
                runtime,
                &known_before,
            );
            let _ = upsert_account_history_from_report(cache_path, &prev_rep); // 同上：失败已留痕，仅丢一条历史
        }
    }

    let archived_before = load_archived_account_summaries(cache_path, snap.org_id_prefix8.as_deref());
    let (relay_suspected, relay_detail) = detect_multi_account_quota_relay(
        &archived_before,
        snap.org_id_prefix8.as_deref(),
        local.scanned_at_ms,
    );
    let mut runtime_with_relay = runtime.clone();
    runtime_with_relay.multi_acct_quota_relay_suspected = relay_suspected;
    runtime_with_relay.multi_acct_quota_relay_detail = relay_detail;

    let (_, mut report) = persist_cloud_snapshot_and_history_for_org(
        cache_path,
        &ctx.profile_id,
        &snap,
        &local,
        &runtime_with_relay,
        true,
    );
    report.archived_accounts =
        load_archived_account_summaries(cache_path, report.org_id_prefix8.as_deref());
    Ok(report)
}

// ==================== 外部查分 API 预留契约：POST /v1/audit/check-sk ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSkRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub session_key: String,
    #[serde(default)]
    pub proxy_url: Option<String>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSkAccountDto {
    pub email_masked: Option<String>,
    pub org_id_prefix: Option<String>,
    pub plan: String,
    pub merchant_channel: Option<String>,
    pub workspace_geo: Option<String>,
    pub edge_country: Option<String>,
    pub edge_colo: Option<String>,
    pub account_age_days: Option<u64>,
    pub subscription_age_days: Option<u64>,
    pub subscription_ends_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_ends_at_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSkCloudStatusDto {
    pub chat_available: bool,
    pub is_banned: bool,
    pub appeals_redirect_enabled: bool,
    pub has_monitoring_notice: bool,
    pub active_flag_types: Vec<String>,
    pub persona_kyc_status: Option<String>,
    pub persona_kyc_completed_at: Option<String>,
    pub portal_hold: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSkUsageDto {
    pub five_hour_pct: Option<u32>,
    pub seven_day_pct: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSkResponse {
    pub schema_version: String,
    pub checked_at: String,
    pub account: CheckSkAccountDto,
    pub cloud_status: CheckSkCloudStatusDto,
    pub usage: CheckSkUsageDto,
    pub score_result: ScoreResult,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckSkErrorResponse {
    pub schema_version: String,
    pub error_code: CloudProbeErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

/// 纯函数：将云端探针脱敏快照转换为外部 `POST /v1/audit/check-sk` 标准响应
pub fn build_check_sk_response(snap: CloudProbeSnapshot) -> CheckSkResponse {
    let geo_cmp = evaluate_geo_consistency(
        snap.workspace_geo.as_deref(),
        snap.edge_country.as_deref(),
    );
    let is_free_plan = snap.plan.eq_ignore_ascii_case("Free");
    let persona_kyc_verified_over_72h =
        disambiguate::is_kyc_verified_status(snap.persona_kyc_status.as_deref());
    let in_high_risk_window = snap
        .account_age_hours
        .map(|h| h < 7 * 24)
        .or_else(|| snap.account_age_days.map(|d| d < 7))
        .unwrap_or(false)
        || (!is_free_plan
            && snap
                .subscription_age_hours
                .map(|h| h < 24)
                .or_else(|| snap.subscription_age_days.map(|d| d == 0))
                .unwrap_or(false))
        || (persona_kyc_verified_over_72h
            && snap.persona_kyc_age_hours.map(|h| h < 72).unwrap_or(false));

    let cloud_severe_flag_active = has_severe_cloud_flag(&snap.active_flag_types);
    let persona_kyc_pending_or_expired =
        disambiguate::is_kyc_blocked_status(snap.persona_kyc_status.as_deref());
    let geo_blocked_exit_region = snap
        .edge_country
        .as_deref()
        .is_some_and(crate::mihomo::is_blocked_country);
    let geo_cross_continent_mismatch =
        geo_cmp == GeoConsistency::CrossContinentMismatch && !geo_blocked_exit_region;
    let geo_same_continent_diff_country =
        geo_cmp == GeoConsistency::SameContinentDiffCountry && !geo_blocked_exit_region;

    let score_result = compute_risk_score(&RiskScoreInput {
        confidence_mode: Some(ScoreConfidenceMode::CloudOnly),
        account_banned: snap.is_banned,
        portal_hold: snap.portal_hold,
        chat_restricted: !snap.chat_available
            && snap.chat_probe_state != "unknown"
            && !snap.is_banned
            && !snap.portal_hold,
        geo_blocked_exit_region,
        geo_cross_continent_mismatch,
        geo_same_continent_diff_country,
        geo_mismatch_detail: if geo_blocked_exit_region {
            Some(format!(
                "当前出口落入官方禁区 {}{}，极易触发封号，请立即切换至合规静态节点",
                snap.edge_country.as_deref().unwrap_or("?"),
                snap.edge_colo
                    .as_deref()
                    .map(|c| format!("({c})"))
                    .unwrap_or_default()
            ))
        } else if geo_cross_continent_mismatch {
            Some(format!(
                "账号属地 {} 与当前出口 {}{} 跨洲，建议切回同区稳定节点",
                snap.workspace_geo.as_deref().unwrap_or("?"),
                snap.edge_country.as_deref().unwrap_or("?"),
                snap.edge_colo
                    .as_deref()
                    .map(|c| format!("({c})"))
                    .unwrap_or_default()
            ))
        } else if geo_same_continent_diff_country {
            Some(format!(
                "账号属地 {} 与当前出口 {}{} 同大洲不同国家，建议优先对齐注册国静态节点",
                snap.workspace_geo.as_deref().unwrap_or("?"),
                snap.edge_country.as_deref().unwrap_or("?"),
                snap.edge_colo
                    .as_deref()
                    .map(|c| format!("({c})"))
                    .unwrap_or_default()
            ))
        } else {
            None
        },
        cloud_severe_flag_active,
        cloud_warning_active: snap.has_monitoring_notice
            && snap.active_flag_types.iter().any(|f| !f.starts_with("kyc_")),
        cloud_warning_detail: snap.warning_summary_zh.clone(),
        persona_kyc_pending_or_expired,
        in_high_risk_window,
        persona_kyc_verified_over_72h,
        ..Default::default()
    });

    CheckSkResponse {
        schema_version: "1.0".into(),
        checked_at: snap.checked_at_iso,
        account: CheckSkAccountDto {
            email_masked: snap.email_masked,
            org_id_prefix: snap.org_id_prefix8,
            plan: snap.plan,
            merchant_channel: snap.merchant_channel,
            workspace_geo: snap.workspace_geo,
            edge_country: snap.edge_country,
            edge_colo: snap.edge_colo,
            account_age_days: snap.account_age_days,
            subscription_age_days: snap.subscription_age_days,
            subscription_ends_at: snap.subscription_ends_at,
            subscription_ends_at_kind: snap.subscription_ends_at_kind,
        },
        cloud_status: CheckSkCloudStatusDto {
            chat_available: snap.chat_available,
            is_banned: snap.is_banned,
            appeals_redirect_enabled: snap.appeals_redirect_enabled,
            has_monitoring_notice: snap.has_monitoring_notice,
            active_flag_types: snap.active_flag_types,
            persona_kyc_status: snap.persona_kyc_status,
            persona_kyc_completed_at: snap.persona_kyc_completed_at,
            portal_hold: snap.portal_hold,
        },
        usage: CheckSkUsageDto {
            five_hour_pct: snap.five_hour_pct.map(|v| v.round().clamp(0.0, 100.0) as u32),
            seven_day_pct: snap.seven_day_pct.map(|v| v.round().clamp(0.0, 100.0) as u32),
        },
        score_result,
        warnings: snap.warnings,
    }
}

/// 外部 `POST /v1/audit/check-sk` 零耦合核心处理入口（未来直接套轻量 HTTP 路由即可上线）
pub async fn handle_external_check_sk(
    req: CheckSkRequest,
) -> Result<CheckSkResponse, CheckSkErrorResponse> {
    #[allow(unused_mut)]
    let mut effective_proxy = req
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    // AUDIT-01 + Zone-B P1-4：外部 check-sk 入口与桌面端共用严格 Fail-Closed 路由合规校验；
    // 凡未指定代理或指向本机回环地址（127.* / localhost / [::1] / 0.0.0.0），强制要求本机 Mihomo 控制口可达并通过路由校验
    #[cfg(not(test))]
    {
        let points_to_local_host = |raw_url: &str| -> bool {
            let Ok(u) = reqwest::Url::parse(raw_url) else {
                // URL 解析失败保持 Fail-Closed，强制进入本机 Mihomo 路由门禁或拦截
                return true;
            };
            let Some(host_raw) = u.host_str() else {
                return true;
            };
            let trimmed_host = host_raw
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if trimmed_host.eq_ignore_ascii_case("localhost") {
                return true;
            }
            match trimmed_host.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
                Ok(std::net::IpAddr::V6(v6)) => {
                    v6.is_loopback()
                        || v6.is_unspecified()
                        || v6
                            .to_ipv4_mapped()
                            .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
                }
                Err(_) => false,
            }
        };
        let needs_local_mihomo_guard = effective_proxy
            .as_deref()
            .map(points_to_local_host)
            .unwrap_or(true);
        if needs_local_mihomo_guard {
            let ep = crate::mihomo::discover_endpoint().await.ok_or_else(|| CheckSkErrorResponse {
                schema_version: "1.0".into(),
                error_code: CloudProbeErrorCode::InvalidSkOrProxy,
                message: "无法连接本机 Clash Verge 控制接口核验出口路由，为防止 sessionKey 裸连泄露已拦截".into(),
                retry_after_secs: None,
            })?;
            let m_cfg = crate::mihomo::fetch_configs(&ep).await.map_err(|_| CheckSkErrorResponse {
                schema_version: "1.0".into(),
                error_code: CloudProbeErrorCode::InvalidSkOrProxy,
                message: "读取本机 Clash 路由模式失败，为防止 sessionKey 裸连泄露已拦截".into(),
                retry_after_secs: None,
            })?;
            if effective_proxy.is_none() && m_cfg.mixed_port > 0 {
                effective_proxy = Some(format!("http://127.0.0.1:{}", m_cfg.mixed_port));
            }
            let proxies =
                crate::mihomo::fetch_proxies_raw(&ep).await.map_err(|_| CheckSkErrorResponse {
                    schema_version: "1.0".into(),
                    error_code: CloudProbeErrorCode::InvalidSkOrProxy,
                    message: "读取本机 Clash 策略组失败，为防 sessionKey 裸连泄露已拦截".into(),
                    retry_after_secs: None,
                })?;
            let global_terminal =
                crate::mihomo::resolve_terminal_proxy_node(&proxies, "GLOBAL");
            let claude_fixed_terminal =
                crate::mihomo::resolve_terminal_proxy_node(&proxies, "Claude-Fixed");
            let claude_ai_rule_target = if m_cfg.mode.eq_ignore_ascii_case("rule") {
                let rules = crate::mihomo::fetch_rules_raw(&ep).await.map_err(|_| {
                    CheckSkErrorResponse {
                        schema_version: "1.0".into(),
                        error_code: CloudProbeErrorCode::InvalidSkOrProxy,
                        message: "读取本机 Mihomo 规则表失败，已拦截 sessionKey 发送".into(),
                        retry_after_secs: None,
                    }
                })?;
                crate::mihomo::resolve_first_matching_rule_proxy(&rules, "claude.ai")
            } else {
                None
            };
            if let Err(msg) = validate_clash_route_for_cloud_sk_probe(
                &m_cfg.mode,
                global_terminal.as_deref(),
                claude_fixed_terminal.as_deref(),
                claude_ai_rule_target.as_deref(),
            ) {
                return Err(CheckSkErrorResponse {
                    schema_version: "1.0".into(),
                    error_code: CloudProbeErrorCode::InvalidSkOrProxy,
                    message: msg,
                    retry_after_secs: None,
                });
            }
        }
    }

    let snap = probe_session_key_readonly(
        &req.session_key,
        CloudProbeOptions {
            proxy_url: effective_proxy,
            expected_org_prefix8: None,
            base_url: None,
            timeout_secs: Some(15),
            bypass_cooldown: false,
        },
    )
    .await
    .map_err(|e| CheckSkErrorResponse {
        schema_version: "1.0".into(),
        error_code: e.code,
        message: e.message,
        retry_after_secs: e.retry_after_secs,
    })?;

    Ok(build_check_sk_response(snap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    #[test]
    fn adaptive_mask_email_readable_rules() {
        assert_eq!(
            mask_email_readable("steven.chen88@gmail.com"),
            "stev***88@gmail.com"
        );
        assert_eq!(mask_email_readable("alice99@a.com"), "ali***99@a.com");
        assert_eq!(mask_email_readable("abcd@a.com"), "ab***d@a.com");
        assert_eq!(mask_email_readable("ab@a.com"), "a***@a.com");
        assert_eq!(mask_email_readable("no-at-sign"), "***");
    }

    #[test]
    fn geo_consistency_distinguishes_match_same_continent_and_cross_continent() {
        assert_eq!(
            evaluate_geo_consistency(Some("US"), Some("US")),
            GeoConsistency::Match
        );
        assert_eq!(
            evaluate_geo_consistency(Some("US"), Some("CA")),
            GeoConsistency::SameContinentDiffCountry
        );
        assert_eq!(
            evaluate_geo_consistency(Some("US"), Some("AU")),
            GeoConsistency::CrossContinentMismatch
        );
        assert_eq!(
            evaluate_geo_consistency(None, Some("US")),
            GeoConsistency::Pending
        );
    }

    #[test]
    fn settings_json_patch_and_precise_rollback_preserves_user_hooks() {
        let initial = r#"{
          "env": {
            "DISABLE_ERROR_REPORTING": "1",
            "USER_CUSTOM_VAR": "keep_me"
          },
          "permissions": { "allow": ["Bash(git status)"] },
          "hooks": { "PreToolUse": [] }
        }"#;

        let (patched, orig) = patch_settings_json_privacy_4(Some(initial)).unwrap();
        let v_patched: Value = serde_json::from_str(&patched).unwrap();
        for k in PRIVACY_ENV_KEYS {
            assert_eq!(
                v_patched["env"][k].as_str(),
                Some("1"),
                "expected {k} to be patched to 1"
            );
        }
        assert_eq!(v_patched["env"]["USER_CUSTOM_VAR"].as_str(), Some("keep_me"));
        assert!(v_patched["hooks"]["PreToolUse"].is_array());

        let orig_bt: BTreeMap<String, Option<String>> = orig.into_iter().collect();
        let reverted = rollback_settings_json_env_keys(&patched, &orig_bt).unwrap();
        let v_rev: Value = serde_json::from_str(&reverted).unwrap();
        assert_eq!(v_rev["env"]["DISABLE_ERROR_REPORTING"].as_str(), Some("1"));
        assert!(v_rev["env"].get("DISABLE_TELEMETRY").is_none());
        assert!(v_rev["env"].get("DISABLE_BUG_COMMAND").is_none());
        assert!(v_rev["env"]
            .get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
            .is_none());
        assert_eq!(v_rev["env"]["USER_CUSTOM_VAR"].as_str(), Some("keep_me"));
        assert!(v_rev["hooks"]["PreToolUse"].is_array());
    }

    #[test]
    fn external_check_sk_response_matches_contract_and_sanitizes() {
        let snap = CloudProbeSnapshot {
            verified_at_ms: 1_795_500_000_000,
            checked_at_iso: "2026-11-26T09:05:00+11:00".into(),
            email_masked: Some("stev***88@gmail.com".into()),
            org_id_prefix8: Some("7aacf131".into()),
            plan: "Pro".into(),
            merchant_channel: Some("Stripe 直付".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("AU".into()),
            edge_colo: Some("SYD".into()),
            account_age_days: Some(33),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: Some(33), subscription_age_hours: None,
            subscription_created_at: None, subscription_created_at_source: Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into()),
            subscription_ends_at: Some("2026-12-22".into()),
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: true,
            active_flag_types: vec!["monitoring_notice".into()],
            warning_summary_zh: Some("后台观察标".into()),
            persona_kyc_status: Some("verified".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: Some("2026-10-24T00:00:00Z".into()),
            persona_kyc_age_hours: Some(720),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: Some(34.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(64.0),
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };

        let resp = build_check_sk_response(snap);
        assert_eq!(resp.schema_version, "1.0");
        assert_eq!(resp.account.email_masked.as_deref(), Some("stev***88@gmail.com"));
        assert_eq!(resp.account.org_id_prefix.as_deref(), Some("7aacf131"));
        assert_eq!(resp.usage.five_hour_pct, Some(34));
        assert_eq!(resp.usage.seven_day_pct, Some(64));
        assert_eq!(resp.score_result.score, 80);
        assert_eq!(resp.score_result.max_score, 110);
        assert_eq!(resp.score_result.level, "watch");
        assert_eq!(resp.score_result.confidence, "cloud_only");
    }

    #[test]
    fn cloud_cache_persists_per_profile_and_decays_after_7_days() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("account-audit-cache.json");
        let now_ms = 1_795_500_000_000i64;
        let old_ms = now_ms - 12 * 86_400_000;

        let cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("7aacf131".into()),
            verify_count: 1,
            last_verified_at_ms: Some(old_ms),
            last_snapshot: None,
        };
        save_profile_cloud_cache(&path, &cache).unwrap();

        let loaded = load_profile_cloud_cache(&path, "default").unwrap();
        assert_eq!(loaded.bound_workspace_geo.as_deref(), Some("US"));
        assert!(is_cloud_cache_stale(old_ms, now_ms));
        assert_eq!(cloud_cache_age_days(old_ms, now_ms), 12);
        assert!(load_profile_cloud_cache(&path, "other-profile").is_none());
    }

    #[test]
    fn cli_credentials_cleanup_backs_up_strips_oauth_and_restores_cleanly() {
        let dir = tempdir().unwrap();
        let bdir = dir.path().join("backups-out");
        let home = dir.path().join("home");
        let cli_dir = home.join(".claude");
        let cli_backups = cli_dir.join("backups");
        fs::create_dir_all(&cli_backups).unwrap();

        let claude_json = home.join(".claude.json");
        fs::write(
            &claude_json,
            r#"{"oauthAccount":{"emailAddress":"a@b.com","organizationUuid":"11111111-2222"},"theme":"dark"}"#,
        )
        .unwrap();
        let cred_file = cli_dir.join(".credentials.json");
        fs::write(&cred_file, r#"{"claudeAiOauth":{"subscriptionType":"pro"}}"#).unwrap();
        let old_bak = cli_backups.join(".claude.json.backup.1");
        fs::write(&old_bak, r#"{"oauthAccount":{"organizationUuid":"22222222-3333"}}"#).unwrap();

        let info = crate::maintenance::clean_claude_cli_credentials_with_backup_in(
            &bdir,
            Some(&home),
        )
        .unwrap();
        assert!(Path::new(&info.full_path).exists());

        // 清理后：.credentials.json 与旧备份已删除，.claude.json 剥离了 oauthAccount 但保留了 theme
        assert!(!cred_file.exists());
        assert!(!old_bak.exists());
        let after_json: Value =
            serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
        assert!(after_json.get("oauthAccount").is_none());
        assert_eq!(after_json["theme"], "dark");

        // 反向原子还原：100% 恢复原 .claude.json / .credentials.json / 旧备份
        let roots = crate::maintenance::ClaudeDataRoots {
            cli_claude_json: Some(claude_json.clone()),
            cli_credentials: Some(cred_file.clone()),
            cli_backups_dir: Some(cli_backups.clone()),
            ..Default::default()
        };
        let restored = crate::maintenance::atomic_extract_and_swap_with_roots(
            Path::new(&info.full_path),
            &roots,
            None,
        )
        .unwrap();
        assert!(restored >= 3);
        assert!(cred_file.exists());
        assert!(old_bak.exists());
        let restored_json: Value =
            serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
        assert_eq!(restored_json["oauthAccount"]["emailAddress"], "a@b.com");
    }

    #[test]
    fn free_account_oauth_len164_not_misclassified_as_restricted_org() {
        // 回归：Free 号桌面端背景 OAuth 403 (len=164/len=156) 属于正常权限边界，绝不打进 restricted_org_ids
        let log_free = r#"
2026-11-25 07:53:34 [info] Org changed from null to a4722ea6-5260-4b99-b90e-184c66adb1d7
2026-11-25 07:53:37 [info] oauth failed: authorize returned 403 <json error=permission_error len=164>
2026-11-25 07:53:39 [info] oauth failed: authorize returned 403 <json error=permission_error len=156>
"#;
        let mut audit = crate::watchdog::AccountLogAudit::default();
        crate::watchdog::audit_log_text_for_accounts(log_free, &mut audit);
        assert!(
            audit.restricted_org_ids.is_empty(),
            "Free 号 len=164/156 OAuth 403 不应被误标为受限号: {:?}",
            audit.restricted_org_ids
        );

        // 真正封号/门户核验（len=130 / portal.anthropic.com/verify）仍必须准确捕获
        let log_real_ban = r#"
2026-11-25 08:00:00 [warn] orgId=deadbeef-1111-2222-3333-444455556666
2026-11-25 08:00:01 [error] authorize returned 403 <json error=permission_error len=130>
"#;
        let mut audit_ban = crate::watchdog::AccountLogAudit::default();
        crate::watchdog::audit_log_text_for_accounts(log_real_ban, &mut audit_ban);
        assert_eq!(audit_ban.restricted_org_ids, vec!["deadbeef".to_string()]);
    }

    #[test]
    fn scheduled_tasks_threshold_and_historical_scripts_scoring() {
        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            ..Default::default()
        };
        let mut local = LocalAccountAudit {
            scanned_at_ms: 1_795_600_000_000,
            ..Default::default()
        };

        // 场景 A：0 个活跃 + 10 个历史旧脚本(>72h) => 0 扣分、不进 severe 也不进 mild
        local.hygiene.active_scheduled_tasks_count = 0;
        local.hygiene.scheduled_tasks_count = 0;
        local.hygiene.historical_scheduled_tasks_count = 10;
        let rep_hist = build_account_audit_report_with_known(local.clone(), None, &rt, &HashMap::new());
        assert!(
            !rep_hist
                .score_result
                .deductions
                .iter()
                .any(|d| d.id.contains("automation") || d.id.contains("scheduled")),
            "历史留存脚本不应扣分: {:?}",
            rep_hist.score_result.deductions
        );

        // 场景 B：5 个活跃定时任务 => 仍在正常范围(0~5)，0 扣分
        local.hygiene.active_scheduled_tasks_count = 5;
        local.hygiene.scheduled_tasks_count = 5;
        let rep_5 = build_account_audit_report_with_known(local.clone(), None, &rt, &HashMap::new());
        assert!(
            !rep_5
                .score_result
                .deductions
                .iter()
                .any(|d| d.id.contains("automation") || d.id.contains("scheduled")),
            "5 个活跃定时任务应为绿灯正常"
        );

        // 场景 C：6 个活跃定时任务 => 轻微风险黄灯 (-3，按 6 维权重比例)，绝不判红灯机刷
        local.hygiene.active_scheduled_tasks_count = 6;
        local.hygiene.scheduled_tasks_count = 6;
        let rep_6 = build_account_audit_report_with_known(local, None, &rt, &HashMap::new());
        let item = rep_6
            .score_result
            .deductions
            .iter()
            .find(|d| d.id == "mild_scheduled_tasks")
            .expect("6 个活跃定时任务应触发 mild_scheduled_tasks 黄灯");
        assert_eq!(item.delta, -3);
        assert_eq!(item.tone, "warn");
    }

    #[test]
    fn cloud_verified_desktop_account_takes_primary_over_stale_cli() {
        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };
        let mut local = LocalAccountAudit {
            scanned_at_ms: 1_795_600_000_000,
            ..Default::default()
        };
        local.claude_json.exists = true;
        local.claude_json.email_masked = Some("star***t4@gmail.com".into());
        local.claude_json.org_uuid_prefix8 = Some("7aacf131".into());
        local.claude_json.plan_label = Some("Pro".into());
        local.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        local.cross_client_org_mismatch = true;

        let snap = CloudProbeSnapshot {
            verified_at_ms: 1_795_599_000_000,
            checked_at_iso: "2026-11-26T00:00:00Z".into(),
            email_masked: Some("desk***99@gmail.com".into()),
            org_id_prefix8: Some("a4722ea6".into()),
            plan: "Free".into(),
            merchant_channel: Some("Free".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(20),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: None,
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: None,
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: None,
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: Some(5.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(12.0),
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };
        let cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 1,
            last_verified_at_ms: Some(1_795_599_000_000),
            last_snapshot: Some(snap),
        };
        let mut known = HashMap::new();
        known.insert(
            "a4722ea6".into(),
            KnownAccountMeta {
                org_prefix8: "a4722ea6".into(),
                email_masked: Some("desk***99@gmail.com".into()),
                plan: Some("Free".into()),
                source: "云端已识".into(),
                updated_at_ms: 1_795_599_000_000,
            },
        );

        let report = build_account_audit_report_with_known(local, Some(&cache), &rt, &known);
        assert_eq!(report.email_masked, "desk***99@gmail.com");
        assert_eq!(report.org_id_prefix8.as_deref(), Some("a4722ea6"));
        assert_eq!(report.plan, "Free");
        assert_eq!(report.primary_source, "desktop_web");
        assert!(report.detected_accounts.len() >= 2);
    }

    #[test]
    fn cleanup_preview_defaults_cli_checked_and_shows_masked_accounts() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let cli_dir = home.join(".claude");
        let roaming = dir.path().join("Roaming");
        let local_base = dir.path().join("Local");
        fs::create_dir_all(cli_dir.join("backups")).unwrap();
        fs::create_dir_all(roaming.join("Claude").join("logs")).unwrap();
        fs::write(
            home.join(".claude.json"),
            r#"{"oauthAccount":{"emailAddress":"starktest4@gmail.com","organizationUuid":"7aacf131-0000-0000-0000-000000000000","billingType":"stripe_subscription","organizationType":"claude_pro"}}"#,
        )
        .unwrap();
        fs::write(
            roaming.join("Claude").join("logs").join("main.log"),
            "orgId=a4722ea6-5260-4b99-b90e-184c66adb1d7",
        )
        .unwrap();

        let roots = crate::maintenance::discover_claude_data_roots_from(
            Some(&roaming),
            Some(&local_base),
            Some(&home),
        );
        let preview = crate::maintenance::preview_claude_cleanup_plan_with_roots(&roots, 0);
        let cli_cat = preview
            .categories
            .iter()
            .find(|c| c.id == crate::maintenance::CLEAN_CAT_CLI_AUTH)
            .expect("cli_auth_and_backups category must exist");
        assert!(cli_cat.default_selected, "CLI 登录态清理必须默认勾选");
        let cli_acct = cli_cat.account_summary.as_deref().unwrap_or("");
        assert!(
            cli_acct.contains("star***t4@gmail.com") && cli_acct.contains("7aacf131"),
            "CLI 清理项必须展示脱敏账号与组织: {cli_acct}"
        );

        let auth_cat = preview
            .categories
            .iter()
            .find(|c| c.id == crate::maintenance::CLEAN_CAT_AUTH)
            .expect("auth category must exist");
        let desk_acct = auth_cat.account_summary.as_deref().unwrap_or("");
        assert!(
            desk_acct.contains("a4722ea6") && desk_acct.contains("桌面端"),
            "桌面端清理项必须展示桌面端识别信息: {desk_acct}"
        );
    }

    #[test]
    fn topology_detects_stale_cli_and_internal_cross_account_mismatch_never_fakes_synced() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let cli_dir = home.join(".claude");
        fs::create_dir_all(&cli_dir).unwrap();

        // 构造真实真机场景：桌面端已清空，但 CLI ~/.claude.json 内部双账号交叉(b3a8b422 != 078cfdb1) 且 .credentials.json expiresAt=0
        let claude_json = home.join(".claude.json");
        fs::write(
            &claude_json,
            r#"{
                "oauthAccount": {
                    "accountUuid": "b3a8b422-1111-2222-3333-444455556666",
                    "emailAddress": "starktest4@gmail.com",
                    "organizationUuid": "7aacf131-1111-2222-3333-444455556666",
                    "organizationType": "claude_pro",
                    "billingType": "stripe_subscription"
                },
                "cachedUsageUtilization": {
                    "fetchedAtMs": 1794848917463,
                    "accountUuid": "078cfdb1-0f3b-4e3c-b2bb-44f0c3b8d5a3",
                    "utilization": {
                        "seven_day": { "utilization": 72, "resets_at": "2026-11-20T18:00:00Z" }
                    }
                },
                "theme": "dark"
            }"#,
        )
        .unwrap();
        fs::write(
            cli_dir.join(".credentials.json"),
            r#"{"claudeAiOauth":{"subscriptionType":"pro","expiresAt":0,"scopes":["user:inference"]}}"#,
        )
        .unwrap();

        let ctx = ProfileContext {
            profile_id: "default".into(),
            cli_config_dir: Some(cli_dir.clone()),
            claude_json_path: Some(claude_json.clone()),
            desktop_data_dirs: Vec::new(),
            expected_geo: None,
            bound_proxy_port: None,
            scan_system_env: false,
        };
        let local = local_scan::scan_local_profile_at(&ctx, 1_795_600_000_000);
        assert!(local.claude_json.internal_account_mismatch);
        assert_eq!(local.credentials.is_expired, Some(true));

        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            ..Default::default()
        };
        let report = build_account_audit_report_with_known(local, None, &rt, &HashMap::new());
        assert_eq!(
            report.topology.hygiene_state,
            AccountHygieneState::SingleSurfaceStaleOrPolluted
        );
        assert_eq!(report.primary_source, "cli_stale");
        assert!(report.topology.has_cli_cleanup_target);
        assert!(
            !report.topology.headline.contains("组织一致"),
            "桌面端为空时绝不可谎称 CLI 与桌面端组织一致: {}",
            report.topology.headline
        );
        assert!(report
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "cli_stale_or_cross_residue"));

        // 一键清理 CLI 后：同步剥离 oauthAccount 与 cachedUsageUtilization（保留 theme）
        let bdir = dir.path().join("backups");
        let _ = crate::maintenance::clean_claude_cli_credentials_with_backup_in(&bdir, Some(&home))
            .unwrap();
        let after_val: Value =
            serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
        assert!(after_val.get("oauthAccount").is_none());
        assert!(after_val.get("cachedUsageUtilization").is_none());
        assert_eq!(after_val["theme"], "dark");

        // 清理后再扫：彻底进入 CleanEmpty 纯净待登态
        let local_after = local_scan::scan_local_profile_at(&ctx, 1_795_600_000_000);
        let report_after =
            build_account_audit_report_with_known(local_after, None, &rt, &HashMap::new());
        assert_eq!(
            report_after.topology.hygiene_state,
            AccountHygieneState::CleanEmpty
        );
        assert!(!report_after.topology.has_cli_cleanup_target);
    }

    #[tokio::test]
    #[ignore = "Gate 2 真机双向闭环实测：初始态扫描(检出真实 2/4 降噪缺失与跨端混登) -> 正向补齐 settings.json 验证 4/4 生效 -> 反向精准撤回并验证 100% 还原原文件"]
    async fn live_m2_real_machine_settings_and_audit_bidirectional() {
        let home = dirs::home_dir().expect("home dir");
        let cli_dir = home.join(".claude");
        let settings_path = cli_dir.join("settings.json");
        let baseline_path = crate::rollback::baseline_file_path();

        let orig_settings_raw = fs::read_to_string(&settings_path).ok();
        let orig_baseline_raw = fs::read_to_string(&baseline_path).ok();

        // 注册 RAII Drop 守卫：即使中途断言失败也 100% 无条件还原宿主机 ~/.claude/settings.json 与基线文件
        struct HostSettingsRestoreGuard {
            settings_path: PathBuf,
            baseline_path: PathBuf,
            orig_settings_raw: Option<String>,
            orig_baseline_raw: Option<String>,
        }
        impl Drop for HostSettingsRestoreGuard {
            fn drop(&mut self) {
                match &self.orig_settings_raw {
                    Some(s) => {
                        let _ = fs::write(&self.settings_path, s);
                    }
                    None => {
                        let _ = fs::remove_file(&self.settings_path);
                    }
                }
                match &self.orig_baseline_raw {
                    Some(b) => {
                        let _ = fs::write(&self.baseline_path, b);
                    }
                    None => {
                        let _ = fs::remove_file(&self.baseline_path);
                    }
                }
            }
        }
        let _host_restore_guard = HostSettingsRestoreGuard {
            settings_path: settings_path.clone(),
            baseline_path: baseline_path.clone(),
            orig_settings_raw: orig_settings_raw.clone(),
            orig_baseline_raw: orig_baseline_raw.clone(),
        };

        // 1. 初始态真机只读扫描（同步验证控制台与账户审计 100% 同源）
        let ctx = ProfileContext::default_local(None, None, None);
        let before_local = scan_local_profile(&ctx);
        let cfg = crate::config::AppConfig::default();
        let before_preflight = crate::preflight::run_all_preflight_checks(&cfg, 0).await;
        let before_tel = before_preflight
            .report
            .items
            .iter()
            .find(|i| i.id == "claude_tel")
            .expect("claude_tel must exist");
        let before_acct = before_preflight
            .report
            .items
            .iter()
            .find(|i| i.id == "claude_acct")
            .expect("claude_acct must exist");
        let before_ep = before_preflight
            .report
            .items
            .iter()
            .find(|i| i.id == "claude_endpoint")
            .expect("claude_endpoint must exist");

        println!(
            "[M2-Gate2] BEFORE email={:?} cli_org={:?} desktop_orgs={:?} cross_mismatch={} privacy={}/4 missing={:?}",
            before_local.claude_json.email_masked,
            before_local.claude_json.org_uuid_prefix8,
            before_local.desktop.org_id_prefixes,
            before_local.cross_client_org_mismatch,
            before_local.hygiene.privacy_enabled_count,
            before_local.hygiene.privacy_missing_keys
        );
        println!(
            "[M2-Gate2] BEFORE preflight claude_acct={:?} ({}) | claude_tel={:?} ({}) | claude_endpoint={:?} ({})",
            before_acct.status, before_acct.summary, before_tel.status, before_tel.summary, before_ep.status, before_ep.summary
        );

        // 口径 100% 同源断言
        if before_local.cross_client_org_mismatch {
            assert_eq!(
                before_acct.status,
                crate::state::CheckStatus::Fail,
                "跨端混登时控制台 claude_acct 必须与账户审计一致报 Fail"
            );
        }
        if !before_local.hygiene.privacy_missing_keys.is_empty() {
            assert_eq!(
                before_tel.status,
                crate::state::CheckStatus::Fail,
                "settings.json 缺降噪项时控制台 claude_tel 必须报 Fail"
            );
        }

        // 2. 正向修复：一键补齐 4/4 隐私降噪
        let fix_msg = apply_claude_privacy_env_fix(&cli_dir).expect("apply 4/4 privacy fix");
        println!("[M2-Gate2] FORWARD FIX msg={fix_msg}");
        let mid_local = scan_local_profile(&ctx);
        assert_eq!(mid_local.hygiene.privacy_enabled_count, 4);
        assert!(mid_local.hygiene.privacy_missing_keys.is_empty());
        let mid_preflight = crate::preflight::run_all_preflight_checks(&cfg, 0).await;
        let mid_tel = mid_preflight
            .report
            .items
            .iter()
            .find(|i| i.id == "claude_tel")
            .unwrap();
        println!(
            "[M2-Gate2] AFTER FIX preflight claude_tel={:?} ({})",
            mid_tel.status, mid_tel.summary
        );
        if mid_local.hygiene.telemetry_total_bytes == 0 {
            assert_eq!(mid_tel.status, crate::state::CheckStatus::Ok);
        }

        // 3. 反向撤回：通过 rollback_single_item("claude_settings") 精准还原
        let rb = crate::rollback::rollback_single_item("claude_settings").await;
        println!("[M2-Gate2] ROLLBACK ok={} msg={}", rb.ok, rb.message);
        assert!(rb.ok, "反向撤回 claude_settings 必须成功: {}", rb.message);

        let after_local = scan_local_profile(&ctx);
        assert_eq!(
            after_local.hygiene.privacy_enabled_count,
            before_local.hygiene.privacy_enabled_count,
            "撤回后降噪开关数必须 100% 恢复原状"
        );
        assert_eq!(
            after_local.hygiene.privacy_missing_keys,
            before_local.hygiene.privacy_missing_keys,
            "撤回后缺失键列表必须 100% 恢复原状"
        );

        // 校验 JSON 语义等价（含自定义 hooks / permissions 丝毫无损；若宿主机原本已安装 statusLine 桥接则撤回后移除 statusLine 属于预期行为）
        if let Some(orig) = orig_settings_raw {
            let mut v_orig: Value = serde_json::from_str(&orig).unwrap();
            let mut v_after: Value =
                serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
            if let Some(obj) = v_orig.as_object_mut() {
                obj.remove("statusLine");
            }
            if let Some(obj) = v_after.as_object_mut() {
                obj.remove("statusLine");
            }
            assert_eq!(v_orig, v_after, "撤回后 settings.json 非 statusLine 语义必须与修改前 100% 一致");
        }
        drop(_host_restore_guard);
        println!("[M2-Gate2] BIDIRECTIONAL CLOSED-LOOP PASSED 100%!");
    }

    #[test]
    fn strict_disconnect_guard_passes_when_running_with_5_protections_and_catches_any_gap() {
        let base_running = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            live_flow_anomalies: 0,
            bg_claude_procs: 8,
            kill_hold_active: false,
            ..Default::default()
        };
        assert!(
            evaluate_disconnect_guard_strict(&base_running).is_empty(),
            "5 重防护全绿时运行 8 个 Claude 进程绝不应判为存在漏链"
        );

        let local = LocalAccountAudit {
            scanned_at_ms: 1_795_650_000_000,
            ..Default::default()
        };
        let rep_ok = build_account_audit_report_with_known(local.clone(), None, &base_running, &HashMap::new());
        assert!(rep_ok.runtime_disconnect_guard_ok);
        assert!(rep_ok.runtime_disconnect_gaps.is_empty());
        assert!(!rep_ok
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "disconnect_guard_unready"));

        // 逐项验证 5 重缺口均会被严格拦截
        let mut no_rules = base_running.clone();
        no_rules.group_rules_ok = false;
        assert!(evaluate_disconnect_guard_strict(&no_rules)
            .iter()
            .any(|g| g.contains("策略组")));

        let mut no_dns = base_running.clone();
        no_dns.fake_ip_dns_ok = false;
        assert!(evaluate_disconnect_guard_strict(&no_dns)
            .iter()
            .any(|g| g.contains("Fake-IP")));

        let mut live_leak = base_running.clone();
        live_leak.live_flow_anomalies = 2;
        assert!(evaluate_disconnect_guard_strict(&live_leak)
            .iter()
            .any(|g| g.contains("2 条")));

        let mut no_auto_ks = base_running.clone();
        no_auto_ks.auto_kill_switch_enabled = false;
        let rep_gap = build_account_audit_report_with_known(local, None, &no_auto_ks, &HashMap::new());
        assert!(!rep_gap.runtime_disconnect_guard_ok);
        assert!(rep_gap
            .runtime_disconnect_gaps
            .iter()
            .any(|g| g.contains("热熔断")));
        assert!(rep_gap
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "disconnect_guard_unready"));
    }

    #[test]
    fn desktop_plan_usage_fallback_and_no_cli_telemetry_exemption() {
        let dir = tempdir().unwrap();
        let desktop_root = dir.path().join("Claude-Data").join("claude_pkg");
        let sessions_dir = desktop_root.join("claude-code-sessions").join("org-1");
        fs::create_dir_all(&sessions_dir).unwrap();

        let now_ms = 1_795_650_000_000i64;
        fs::write(
            desktop_root.join("plan-usage-history.json"),
            format!(
                r#"{{"version":2,"samples":[{{"t":{},"org":"a4722ea6","u":{{"five_hour":{{"utilization":28}},"seven_day":{{"utilization":41}}}}}}]}}"#,
                now_ms - 60_000
            ),
        )
        .unwrap();
        fs::write(
            sessions_dir.join("session.jsonl"),
            r#"{"type":"assistant","timestamp":"2026-11-26T00:00:00Z","message":{"usage":{"input_tokens":100,"output_tokens":50}}}"#,
        )
        .unwrap();

        let ctx = ProfileContext {
            profile_id: "default".into(),
            cli_config_dir: Some(dir.path().join("nonexistent-cli")),
            claude_json_path: Some(dir.path().join("nonexistent.claude.json")),
            desktop_data_dirs: vec![local_scan::DesktopDataRoot {
                kind: "Claude-Data(claude_pkg)".into(),
                dir: desktop_root,
            }],
            expected_geo: None,
            bound_proxy_port: None,
            scan_system_env: false,
        };
        let local = local_scan::scan_local_profile_at(&ctx, now_ms);
        assert!(!local.hygiene.cli_installed, "未安装 CLI 时 cli_installed 必须为 false");
        assert_eq!(local.behavior.desktop_sessions_files_7d, 1);
        assert!(local.desktop.cached_usage.is_some());

        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            ..Default::default()
        };
        let report = build_account_audit_report_with_known(local, None, &rt, &HashMap::new());
        assert_eq!(report.quota.five_hour_pct, Some(28));
        assert_eq!(report.quota.seven_day_pct, Some(41));
        assert!(report.quota.stamp_tooltip.contains("桌面端缓存"));
        assert!(
            !report
                .score_result
                .deductions
                .iter()
                .any(|d| d.id == "telemetry_env_missing"),
            "未安装 CLI 且 0 B 遥测时应自动豁免，不扣遥测分: {:?}",
            report.score_result.deductions
        );
        assert_eq!(report.pending_issue_count, 0);
    }

    #[test]
    fn local_portal_hold_merges_by_exact_org_and_does_not_misattribute_other_org() {
        let now_ms = 1_795_650_000_000i64;
        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            ..Default::default()
        };

        // 场景 A：本地日志明确捕获 portal.anthropic.com/verify?org=bce33885，且当前云端核验也是 bce33885（portal_state = unknown）
        let mut local_same = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_same.desktop.org_id_prefixes = vec!["bce33885".into()];
        local_same.desktop.portal_verify_hits = 6;
        local_same.desktop.portal_org_prefixes = vec!["bce33885".into()];
        local_same.all_observed_org_prefixes = vec!["bce33885".into(), "ce65bc28".into()];

        let snap_same = CloudProbeSnapshot {
            verified_at_ms: now_ms - 60_000,
            checked_at_iso: "2026-11-26T00:00:00Z".into(),
            email_masked: Some("demo***01@example.com".into()),
            org_id_prefix8: Some("bce33885".into()),
            plan: "Pro".into(),
            merchant_channel: Some("Stripe".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(30),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: Some(20),
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: None,
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: None,
            portal_hold: false,
            portal_state: "unknown".into(),
            five_hour_pct: Some(10.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(20.0),
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };
        let cache_same = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("bce33885".into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(snap_same.clone()),
        };

        let rep_same = build_account_audit_report_with_known(
            local_same.clone(),
            Some(&cache_same),
            &rt,
            &HashMap::new(),
        );
        let merged_snap = rep_same.cloud_snapshot.as_ref().unwrap();
        assert!(merged_snap.portal_hold, "同 org 本地 Portal 实锤必须穿透云端 unknown");
        assert_eq!(merged_snap.portal_state, "local_hold");
        assert!(
            rep_same.score_result.score <= 35,
            "命中 local_hold 必须触发 Portal 挂起硬封顶 <=35，实得 {}",
            rep_same.score_result.score
        );
        assert_eq!(rep_same.score_result.max_score, 100);
        assert!(rep_same.has_danger_issue);

        // 场景 B：当前主号切换为 ce65bc28，本地只有 bce33885 的 Portal 记录 -> 绝不张冠李戴误判为 ce65bc28 的 local_hold
        let mut local_other = local_same;
        local_other.desktop.org_id_prefixes = vec!["ce65bc28".into()];
        let mut snap_other = snap_same;
        snap_other.org_id_prefix8 = Some("ce65bc28".into());
        let cache_other = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("ce65bc28".into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(snap_other),
        };

        let rep_other = build_account_audit_report_with_known(
            local_other,
            Some(&cache_other),
            &rt,
            &HashMap::new(),
        );
        let other_snap = rep_other.cloud_snapshot.as_ref().unwrap();
        assert!(!other_snap.portal_hold, "不同 org 的历史 Portal 不得误判到当前主号");
        assert_eq!(other_snap.portal_state, "unknown");
    }

    #[test]
    fn new_login_org_not_overwritten_by_old_cloud_cache_and_dynamic_ages_advance() {
        let dir = tempdir().unwrap();
        let cache_path = dir.path().join("account-audit-cache.json");
        let verified_ms = 1_795_500_000_000i64;
        // 3 天后（+72h）：原 KYC 61h 必须动态推进为 133h（脱离 <=72h 高敏观察窗），注册 85 天推进为 88 天，且 Free 账号 subscription_age_days 必须为 None
        let later_ms = verified_ms + 3 * 86_400_000;

        let old_snap = CloudProbeSnapshot {
            verified_at_ms: verified_ms,
            checked_at_iso: "2026-11-26T00:00:00Z".into(),
            email_masked: Some("old***11@example.com".into()),
            org_id_prefix8: Some("a4722ea6".into()),
            plan: "Free".into(),
            merchant_channel: Some("Free 无订阅".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("TW".into()),
            edge_colo: Some("TPE".into()),
            account_age_days: Some(85),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: Some(40), // 模拟旧缓存里遗留的错误 40 天
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: Some("verified".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: Some(61),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: None,
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };
        let old_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 1,
            last_verified_at_ms: Some(verified_ms),
            last_snapshot: Some(old_snap),
        };
        save_profile_cloud_cache(&cache_path, &old_cache).unwrap();

        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            exit_colo: Some("SJC".into()),
            ..Default::default()
        };

        // 1. 同一老号在 3 天后刷新：天数/KYC 必须动态推进，且 Free 不再显示订阅 40 天
        let mut local_old = LocalAccountAudit {
            scanned_at_ms: later_ms,
            ..Default::default()
        };
        local_old.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        local_old.desktop.latest_active_org_prefix = Some("a4722ea6".into());
        let loaded_old = load_profile_cloud_cache_for_local(&cache_path, "default", &local_old);
        assert!(loaded_old.is_some());
        let known = load_known_accounts_map(&cache_path);
        let rep_old = build_account_audit_report_with_known(
            local_old,
            loaded_old.as_ref(),
            &rt,
            &known,
        );
        assert_eq!(rep_old.account_age_days, Some(88), "注册天数必须随时间自动递增 85 -> 88");
        assert_eq!(rep_old.subscription_age_days, None, "Free 账号绝不可误显订阅 40 天");
        assert_eq!(
            rep_old.cloud_snapshot.as_ref().and_then(|s| s.persona_kyc_age_hours),
            Some(133),
            "KYC 小时数必须从 61h 动态推进到 133h"
        );
        assert_eq!(rep_old.exit_country.as_deref(), Some("US"), "出口必须跟随实时运行态同步刷新为 US");

        // 2. 客户端新登录账号 ce65bc28（且旧号 a4722ea6 仍在日志中）：绝不被老号缓存锁死！
        let mut local_new = LocalAccountAudit {
            scanned_at_ms: later_ms,
            ..Default::default()
        };
        local_new.desktop.org_id_prefixes = vec!["a4722ea6".into(), "ce65bc28".into()];
        local_new.desktop.latest_active_org_prefix = Some("ce65bc28".into());
        local_new.all_observed_org_prefixes = vec!["a4722ea6".into(), "ce65bc28".into()];

        let loaded_new = load_profile_cloud_cache_for_local(&cache_path, "default", &local_new);
        assert!(
            loaded_new.is_none(),
            "新号 ce65bc28 未做过 sk 核验时绝不可错误命中老号 a4722ea6 的云端缓存"
        );
        let rep_new = build_account_audit_report_with_known(
            local_new,
            loaded_new.as_ref(),
            &rt,
            &known,
        );
        assert_eq!(rep_new.org_id_prefix8.as_deref(), Some("ce65bc28"));
        assert!(!rep_new.cloud_verified, "新登录号应诚实显示待 sk 核验");
        assert_eq!(rep_new.detected_accounts.len(), 2, "必须明确识别出 2 份登录/历史账号状态");
        assert!(rep_new.detected_accounts.iter().any(|a| a.org_prefix8 == "ce65bc28" && a.is_primary));
        assert!(rep_new
            .detected_accounts
            .iter()
            .any(|a| a.org_prefix8 == "a4722ea6" && a.email_masked.as_deref() == Some("old***11@example.com")));
    }

    #[test]
    fn account_audit_topology_matches_console_when_portal_org_detected() {
        let mut local = LocalAccountAudit::default();
        local.desktop.org_id_prefixes = vec!["1111aaaa".into(), "2222bbbb".into()];
        local.desktop.latest_active_org_prefix = Some("2222bbbb".into());
        local.desktop.portal_verify_hits = 2;
        local.desktop.portal_org_prefixes = vec!["1111aaaa".into()];
        local.all_observed_org_prefixes = vec!["1111aaaa".into(), "2222bbbb".into()];

        let rt = RuntimeGuardContext::default();
        let rep = build_account_audit_report_with_known(local, None, &rt, &HashMap::new());
        assert_eq!(
            rep.topology.hygiene_state,
            AccountHygieneState::HighRiskBanContamination,
            "账户审计传入 portal_org_prefixes 后必须与控制台 100% 同源识别为高危连坐"
        );
    }

    #[test]
    fn v035_disconnect_guard_surfaces_rule_audit_and_cross_group_gaps() {
        let rt = RuntimeGuardContext {
            clash_online: true,
            tun_online: true,
            group_rules_ok: false,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            rule_audit_gaps: vec![
                "第三方遥测逃逸（browser-intake-datadoghq.com → 天悦云）".into(),
            ],
            advisory_cross_group_conflicts: vec![
                "challenges.cloudflare.com 走「天悦云 → 美国2」与 Claude-Fixed「美国1」跨节点双 IP".into(),
            ],
            ..Default::default()
        };
        let gaps = evaluate_disconnect_guard_strict(&rt);
        assert!(gaps.iter().any(|g| g.contains("browser-intake-datadoghq.com")));
        assert!(gaps.iter().any(|g| g.contains("challenges.cloudflare.com")));
    }

    #[test]
    fn v036_multi_account_history_persists_across_switch_clean_and_supports_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("account-audit-cache.json");

        // 1. 先保存老号 a4722ea6（模拟旧版 v1 只写进 profiles.default、未写 orgSnapshots 的现场）
        let old_snap = CloudProbeSnapshot {
            verified_at_ms: 1_795_720_097_668,
            checked_at_iso: "2026-11-26T19:08:17Z".into(),
            email_masked: Some("jaso***11@gmail.com".into()),
            org_id_prefix8: Some("a4722ea6".into()),
            plan: "Free".into(),
            merchant_channel: Some("Free 无订阅".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(85),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: None,
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: vec![],
            warning_summary_zh: None,
            kyc_probe_ok: true,
            persona_kyc_status: Some("verified".into()),
            persona_kyc_completed_at: Some("2026-11-24T06:02:33Z".into()),
            persona_kyc_age_hours: Some(61),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: Some(12.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(34.0),
            seven_day_resets_at: None,
            warnings: vec![],
        };
        let old_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 2,
            last_verified_at_ms: Some(old_snap.verified_at_ms),
            last_snapshot: Some(old_snap.clone()),
        };
        save_profile_cloud_cache(&cache_path, &old_cache).expect("save old");

        let mut old_local = LocalAccountAudit {
            scanned_at_ms: 1_795_720_097_668,
            ..Default::default()
        };
        old_local.desktop.latest_active_org_prefix = Some("a4722ea6".into());
        old_local.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        let rt = RuntimeGuardContext {
            clash_online: true,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };
        let old_report = build_account_audit_report_with_known(
            old_local,
            Some(&old_cache),
            &rt,
            &HashMap::new(),
        );
        upsert_account_history_from_report(&cache_path, &old_report).expect("upsert old history");

        // 2. 模拟用户清理登录态（清内存与默认槽位），验证历史记录 100% 完好留存
        invalidate_profile_cloud_cache(&cache_path, "default");
        let after_clean = load_archived_account_summaries(&cache_path, None);
        assert_eq!(after_clean.len(), 1);
        assert_eq!(after_clean[0].org_prefix8, "a4722ea6");
        assert_eq!(after_clean[0].email_masked, "jaso***11@gmail.com");

        // 3. 登录并核验新号 0ffb0302：验证 verifyCount 不继承老号的 2，且老号仍在历史档案列表中
        let new_prev = load_org_cloud_cache(&cache_path, "0ffb0302");
        assert!(new_prev.is_none(), "新号不应继承老号的 verifyCount");
        let new_snap = CloudProbeSnapshot {
            verified_at_ms: 1_795_750_050_163,
            checked_at_iso: "2026-11-27T03:27:30Z".into(),
            email_masked: Some("star***at@outlook.com".into()),
            org_id_prefix8: Some("0ffb0302".into()),
            plan: "Free".into(),
            merchant_channel: Some("Free 无订阅".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(86),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: None,
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: true,
            active_flag_types: vec!["access_block".into(), "api_disabled:kyc_pending".into()],
            warning_summary_zh: Some("访问封锁 · API 受限(kyc_pending)".into()),
            persona_kyc_status: Some("expired".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: None,
            portal_hold: false,
            portal_state: "unknown".into(),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: None,
            seven_day_resets_at: None,
            warnings: vec![],
        };
        let new_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("0ffb0302".into()),
            verify_count: 1,
            last_verified_at_ms: Some(new_snap.verified_at_ms),
            last_snapshot: Some(new_snap),
        };
        save_profile_cloud_cache(&cache_path, &new_cache).expect("save new");
        let mut new_local = LocalAccountAudit {
            scanned_at_ms: 1_795_750_050_163,
            ..Default::default()
        };
        new_local.desktop.latest_active_org_prefix = Some("0ffb0302".into());
        new_local.desktop.org_id_prefixes = vec!["0ffb0302".into()];
        let new_report = build_account_audit_report_with_known(
            new_local,
            Some(&new_cache),
            &rt,
            &HashMap::new(),
        );
        upsert_account_history_from_report(&cache_path, &new_report).expect("upsert new history");

        // 排除当前新号后，历史归档列表必须稳定保留老号 a4722ea6，且可完整读出当时评分与云端快照
        let archived = load_archived_account_summaries(&cache_path, Some("0ffb0302"));
        assert_eq!(archived.len(), 1);
        assert_eq!(archived[0].org_prefix8, "a4722ea6");
        assert_eq!(archived[0].verify_count, 2);
        let hist_rep = load_account_history_report(&cache_path, "a4722ea6").expect("load old report");
        assert_eq!(hist_rep.email_masked, "jaso***11@gmail.com");
        assert_eq!(
            hist_rep
                .cloud_snapshot
                .as_ref()
                .and_then(|s| s.persona_kyc_status.as_deref()),
            Some("verified")
        );

        // 4. 用户手动删除老号记录，仅删老号、不影响新号
        let removed = delete_account_history_entry(&cache_path, "a4722ea6").expect("delete old");
        assert!(removed);
        assert!(load_account_history_report(&cache_path, "a4722ea6").is_none());
        assert!(load_account_history_report(&cache_path, "0ffb0302").is_some());
    }

    #[test]
    #[ignore = "Gate 2 真机双向闭环实测：基于本机真实 account-audit-cache.json 副本验证老号 a4722ea6 无损找回、切号保留、读取历史与删除闭环（绝不篡改原文件）"]
    fn live_v036_real_cache_multi_account_history_bidirectional() {
        let real_path = default_audit_cache_path();
        assert!(real_path.exists(), "本机应存在真实 account-audit-cache.json");
        let orig_bytes = fs::read(&real_path).expect("read real cache");

        let dir = tempfile::tempdir().expect("tempdir");
        let work_cache = dir.path().join("account-audit-cache.json");
        fs::write(&work_cache, &orig_bytes).expect("copy real cache");

        // 1. 直接基于本机真实缓存（当前主号 0ffb0302），验证旧号 a4722ea6 (jaso***11@gmail.com) 自动回到历史归档列表
        let archived = load_archived_account_summaries(&work_cache, Some("0ffb0302"));
        assert!(
            archived.iter().any(|a| a.org_prefix8 == "a4722ea6" && a.email_masked.contains("jaso***11")),
            "本机真实缓存中的老号 a4722ea6 必须自动恢复到历史归档列表，实际={archived:?}"
        );

        // 2. 点击加载老号 a4722ea6 的历史只读报告
        let old_rep = load_account_history_report(&work_cache, "a4722ea6")
            .expect("应可加载老号 a4722ea6 历史报告");
        assert_eq!(old_rep.email_masked, "jaso***11@gmail.com");

        // 3. 模拟本机重新审计当前新号 0ffb0302 并落盘 history，验证老号仍不被顶掉
        let ctx = ProfileContext::default_local(None, None, None);
        let local = scan_local_profile(&ctx);
        let cloud = load_profile_cloud_cache_for_local(&work_cache, &ctx.profile_id, &local);
        let rt = RuntimeGuardContext {
            clash_online: true,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };
        let cur_rep = build_account_audit_report(local, cloud.as_ref(), &rt);
        upsert_account_history_from_report(&work_cache, &cur_rep).expect("upsert cur");
        let archived_after =
            load_archived_account_summaries(&work_cache, cur_rep.org_id_prefix8.as_deref());
        assert!(
            archived_after.iter().any(|a| a.org_prefix8 == "a4722ea6"),
            "重新审计新号后老号 a4722ea6 仍须保留在历史归档"
        );

        // 4. 模拟用户删除老号 a4722ea6，验证删除彻底且新号 0ffb0302 完好
        assert!(delete_account_history_entry(&work_cache, "a4722ea6").expect("delete"));
        assert!(load_account_history_report(&work_cache, "a4722ea6").is_none());
        assert!(load_account_history_report(&work_cache, "0ffb0302").is_some());

        // 5. 反向校验宿主机原文件 100% 字节一致
        let after_bytes = fs::read(&real_path).expect("re-read real cache");
        assert_eq!(orig_bytes, after_bytes, "真实缓存文件必须零篡改");
        println!(
            "LIVE_V036_OK cur_org={:?} recovered_old_archived={} remaining_cur_ok=true",
            cur_rep.org_id_prefix8,
            archived.len()
        );
    }

    #[test]
    fn v037_gate3_corrupted_json_graceful_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("account-audit-cache.json");
        // 故障注入：截断损坏 JSON
        fs::write(&cache_path, "{ \"version\": 2, \"accountHistory\": { \"bad\": ").expect("write bad json");

        assert!(load_archived_account_summaries(&cache_path, None).is_empty());
        assert!(load_account_history_report(&cache_path, "bad").is_none());
        assert!(!delete_account_history_entry(&cache_path, "bad").expect("delete on corrupt"));

        // 写入有效新报告后应自动覆盖恢复合法 JSON
        let mut local = LocalAccountAudit {
            scanned_at_ms: 1_795_800_000_000,
            ..Default::default()
        };
        local.desktop.latest_active_org_prefix = Some("cafe1234".into());
        local.desktop.org_id_prefixes = vec!["cafe1234".into()];
        let rep = build_account_audit_report_with_known(
            local,
            None,
            &RuntimeGuardContext::default(),
            &HashMap::new(),
        );
        upsert_account_history_from_report(&cache_path, &rep).expect("recover write");
        let summaries = load_archived_account_summaries(&cache_path, None);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].org_prefix8, "cafe1234");
    }

    #[test]
    fn v037_gate3_history_evicts_oldest_beyond_max_30() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("account-audit-cache.json");

        for i in 0..35u32 {
            let org = format!("org{:05}", i);
            let mut local = LocalAccountAudit {
                scanned_at_ms: 1_795_800_000_000 + (i as i64) * 1000,
                ..Default::default()
            };
            local.desktop.latest_active_org_prefix = Some(org.clone());
            local.desktop.org_id_prefixes = vec![org];
            let rep = build_account_audit_report_with_known(
                local,
                None,
                &RuntimeGuardContext::default(),
                &HashMap::new(),
            );
            upsert_account_history_from_report(&cache_path, &rep).expect("upsert");
        }

        let summaries = load_archived_account_summaries(&cache_path, None);
        let history_count = summaries.iter().filter(|s| s.has_full_report).count();
        assert_eq!(history_count, MAX_ACCOUNT_HISTORY_ENTRIES, "完整历史快照必须严格上限 30 条");
        // 最早 5 条 (org00000..org00004) 应已被淘汰出完整历史，最新一条 org00034 排在最前
        assert_eq!(summaries[0].org_prefix8, "org00034");
        let oldest_full_exists = summaries
            .iter()
            .any(|s| s.org_prefix8 == "org00000" && s.has_full_report);
        assert!(!oldest_full_exists, "最久未更新的 org00000 应被淘汰出完整历史");
    }

    #[test]
    fn v037_gate3_empty_and_missing_org_queries_and_deletes_are_safe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("account-audit-cache.json");

        let mut local = LocalAccountAudit {
            scanned_at_ms: 1_795_800_000_000,
            ..Default::default()
        };
        local.desktop.latest_active_org_prefix = Some("keep9999".into());
        local.desktop.org_id_prefixes = vec!["keep9999".into()];
        let rep = build_account_audit_report_with_known(
            local,
            None,
            &RuntimeGuardContext::default(),
            &HashMap::new(),
        );
        upsert_account_history_from_report(&cache_path, &rep).expect("upsert keep");

        assert!(load_account_history_report(&cache_path, "").is_none());
        assert!(load_account_history_report(&cache_path, "   ").is_none());
        assert!(load_account_history_report(&cache_path, "missing0").is_none());
        assert!(!delete_account_history_entry(&cache_path, "").expect("del empty"));
        assert!(!delete_account_history_entry(&cache_path, "missing0").expect("del missing"));
        assert!(load_account_history_report(&cache_path, "keep9999").is_some(), "既有档案不得受损");
    }

    #[test]
    fn v041_b5_preserves_full_cloud_snapshot_even_when_sk_differs_from_desktop_and_merges_legacy_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("account-audit-cache.json");

        // 1. 本机桌面端正登着号 A (0ffb0302)
        let mut local_a = LocalAccountAudit {
            scanned_at_ms: 1_795_800_000_000,
            ..Default::default()
        };
        local_a.desktop.latest_active_org_prefix = Some("0ffb0302".into());
        local_a.desktop.org_id_prefixes = vec!["0ffb0302".into()];

        // 2. 用户来查了另一个号 B (a4722ea6) 的 sk（哪怕尚未确认切换默认主档案 update_default_profile=false）
        let snap_b = CloudProbeSnapshot {
            verified_at_ms: 1_795_800_010_000,
            checked_at_iso: "2026-11-27T10:00:00Z".into(),
            email_masked: Some("jaso***11@gmail.com".into()),
            org_id_prefix8: Some("a4722ea6".into()),
            plan: "Pro".into(),
            merchant_channel: Some("Stripe 直付".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(45),
            account_age_hours: None,
            account_created_at: Some("2026-10-13T00:00:00Z".into()),
            subscription_age_days: Some(12),
            subscription_age_hours: None,
            subscription_created_at: Some("2026-11-15T00:00:00Z".into()), subscription_created_at_source: Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into()),
            subscription_ends_at: Some("2026-12-15".into()),
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: Some("verified".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: Some("2026-10-20T00:00:00Z".into()),
            persona_kyc_age_hours: Some(900),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: Some(18.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(42.0),
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };

        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };

        let (_cache_b, rep_b) = persist_cloud_snapshot_and_history_for_org(
            &cache_path,
            "default",
            &snap_b,
            &local_a,
            &rt,
            false,
        );
        assert!(rep_b.cloud_verified, "非本机当前桌面号查询 sk 也必须产出完整云端实证报告");
        assert_eq!(rep_b.org_id_prefix8.as_deref(), Some("a4722ea6"));
        assert_eq!(rep_b.plan, "Pro");

        // 3. 历史归档查询必须完整保留号 B 的属地、KYC、套餐与云端额度（绝不再降级成待 sk 实证）
        let loaded_b = load_account_history_report(&cache_path, "a4722ea6")
            .expect("历史归档应完整保留号 B 快照");
        assert!(loaded_b.cloud_verified);
        assert_eq!(loaded_b.workspace_geo.as_deref(), Some("US"));
        assert_eq!(loaded_b.quota.five_hour_pct, Some(18));
        assert_eq!(loaded_b.quota.seven_day_pct, Some(42));
        assert_eq!(
            loaded_b.cloud_snapshot.as_ref().and_then(|s| s.persona_kyc_status.as_deref()),
            Some("verified")
        );

        let summaries = load_archived_account_summaries(&cache_path, Some("0ffb0302"));
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].cloud_verified);
        assert_eq!(summaries[0].workspace_geo.as_deref(), Some("US"));
        assert_eq!(summaries[0].plan, "Pro");
    }

    #[test]
    fn v041_p1_exit_colo_never_mixes_stale_cloud_colo_into_live_node() {
        let mut local = LocalAccountAudit::default();
        local.desktop.org_id_prefixes = vec!["0ffb0302".into()];
        local.desktop.latest_active_org_prefix = Some("0ffb0302".into());
        let stale_snap = CloudProbeSnapshot {
            verified_at_ms: 1_700_000_000_000,
            checked_at_iso: "2026-11-26T00:00:00Z".into(),
            email_masked: Some("user@example.com".into()),
            org_id_prefix8: Some("0ffb0302".into()),
            plan: "Pro".into(),
            merchant_channel: Some("Stripe 直付".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("TPE".into()),
            account_age_days: Some(30),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: Some(10),
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: Some("verified".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: Some(500),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: None,
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };
        let stale_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("0ffb0302".into()),
            verify_count: 1,
            last_verified_at_ms: Some(1_700_000_000_000),
            last_snapshot: Some(stale_snap),
        };
        let rt_live = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            exit_colo: None,
            ..Default::default()
        };
        let rep = build_account_audit_report(local, Some(&stale_cache), &rt_live);
        assert_eq!(rep.exit_country.as_deref(), Some("US"));
        assert_eq!(
            rep.exit_colo, None,
            "实时探针已有明确出口国家但无边缘码时，绝不能回退拼接旧 sk 快照里的 TPE 边缘码"
        );
    }

    #[test]
    fn f12_quota_fusion_prefers_fresher_statusline_and_prevents_desktop_false_zero() {
        let now_ms = local_scan::now_epoch_ms_i64();
        let org = "0ffb0302";

        // 1. 更新时间戳的 statusline_bridge 应覆盖过旧的 cloud_probe，并支持 Max 仅 7d（five_hour=None）
        let mut local_max = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_max.desktop.org_id_prefixes = vec![org.into()];
        local_max.desktop.latest_active_org_prefix = Some(org.into());
        local_max.statusline_usage = Some(local_scan::CachedUsageSummary {
            fetched_at_ms: Some(now_ms - 60_000),
            org_prefix8: Some(org.into()),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: Some(34.0),
            seven_day_resets_at: Some(
                chrono::DateTime::from_timestamp_millis(now_ms + 3 * 86_400_000)
                    .unwrap()
                    .to_rfc3339(),
            ),
            ..Default::default()
        });

        let old_cloud = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some(org.into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms - 3_600_000),
            last_snapshot: Some(CloudProbeSnapshot {
                verified_at_ms: now_ms - 3_600_000,
                checked_at_iso: "2026-11-28T00:00:00Z".into(),
                email_masked: Some("max***@example.com".into()),
                org_id_prefix8: Some(org.into()),
                plan: "Max".into(),
                merchant_channel: Some("Stripe 直付".into()),
                workspace_geo: Some("US".into()),
                edge_country: Some("US".into()),
                edge_colo: None,
                account_age_days: Some(60),
                account_age_hours: None,
                account_created_at: None,
                subscription_age_days: Some(30), subscription_age_hours: None,
                subscription_created_at: None, subscription_created_at_source: Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into()),
                subscription_ends_at: None,
                subscription_ends_at_kind: None,
                chat_available: true,
                chat_probe_state: "ok".into(),
                is_banned: false,
                appeals_redirect_enabled: false,
                has_monitoring_notice: false,
                active_flag_types: Vec::new(),
                warning_summary_zh: None,
                persona_kyc_status: Some("verified".into()),
                kyc_probe_ok: true,
            persona_kyc_completed_at: None,
                persona_kyc_age_hours: Some(200),
                portal_hold: false,
                portal_state: "clear".into(),
                five_hour_pct: Some(88.0),
                five_hour_resets_at: None,
                seven_day_pct: Some(12.0),
                seven_day_resets_at: None,
                warnings: Vec::new(),
            }),
        };

        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };
        let rep_max =
            build_account_audit_report_with_known(local_max, Some(&old_cloud), &rt, &HashMap::new());
        assert_eq!(rep_max.quota.five_hour_pct, None, "更新的 Max 仅 7d 状态栏应覆盖旧云端 5h 残留");
        assert_eq!(rep_max.quota.seven_day_pct, Some(34));
        assert_eq!(rep_max.quota.source, DataSource::StatuslineBridge);

        // 2. 纯 Desktop 用户：缓存超过 5h，但 Desktop 日志在 30 分钟前刚活跃，绝不能误归零为 0%
        let mut local_desktop = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_desktop.desktop.org_id_prefixes = vec![org.into()];
        local_desktop.desktop.latest_active_org_prefix = Some(org.into());
        local_desktop.desktop.last_active_ms = Some(now_ms - 30 * 60_000);
        local_desktop.desktop.cached_usage = Some(local_scan::CachedUsageSummary {
            fetched_at_ms: Some(now_ms - 6 * 3_600_000),
            org_prefix8: Some(org.into()),
            five_hour_pct: Some(46.0),
            five_hour_resets_at: None,
            seven_day_pct: Some(22.0),
            seven_day_resets_at: None,
            ..Default::default()
        });
        let rep_desktop =
            build_account_audit_report_with_known(local_desktop, None, &rt, &HashMap::new());
        assert_ne!(
            rep_desktop.quota.five_hour_pct,
            Some(0),
            "Desktop 最近 5h 内有活跃记录时绝不能仅凭 CLI 0 轮将 5h 额度误归零"
        );
        assert_eq!(
            rep_desktop.quota.five_hour_pct, None,
            "超过 5h 且近 5h 有活跃对话时应诚实暂停展示过期旧值（等待刷新），而非误报 0%"
        );
        assert!(
            rep_desktop
                .quota
                .five_hour_offline_note
                .as_deref()
                .unwrap_or("")
                .contains("活跃对话"),
            "应附带近 5h 有活跃对话的透明说明"
        );
    }

    #[test]
    fn t_free_org_cache_safety_filter_only_allows_clean_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("account-audit-cache.json");
        let now_ms = chrono::Utc::now().timestamp_millis();
        let make_snap = |org: &str, plan: &str, kyc: Option<&str>, banned: bool| CloudProbeSnapshot {
            verified_at_ms: now_ms - 3_600_000,
            checked_at_iso: chrono::Utc::now().to_rfc3339(),
            email_masked: Some("test***@gmail.com".into()),
            org_id_prefix8: Some(org.into()),
            plan: plan.into(),
            merchant_channel: Some("Free 无订阅".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(88),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: None,
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: !banned,
            chat_probe_state: if banned { "restricted" } else { "ok" }.into(),
            is_banned: banned,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: kyc.map(ToString::to_string),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: Some(120),
            portal_hold: false,
            portal_state: "unknown".into(),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: None,
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };
        let mut org_snapshots = HashMap::new();
        org_snapshots.insert(
            "a4722ea6".to_string(),
            ProfileCloudCache {
                profile_id: "default".into(),
                bound_org_prefix8: Some("a4722ea6".into()),
                last_snapshot: Some(make_snap("a4722ea6", "Free", Some("verified"), false)),
                ..Default::default()
            },
        );
        org_snapshots.insert(
            "0ffb0302".to_string(),
            ProfileCloudCache {
                profile_id: "default".into(),
                bound_org_prefix8: Some("0ffb0302".into()),
                last_snapshot: Some(make_snap("0ffb0302", "Free", Some("expired"), false)),
                ..Default::default()
            },
        );
        org_snapshots.insert(
            "pro12345".to_string(),
            ProfileCloudCache {
                profile_id: "default".into(),
                bound_org_prefix8: Some("pro12345".into()),
                last_snapshot: Some(make_snap("pro12345", "Pro", Some("verified"), false)),
                ..Default::default()
            },
        );
        let store = AuditCacheStore {
            version: 2,
            profiles: HashMap::new(),
            org_snapshots,
            known_accounts: HashMap::new(),
            account_history: HashMap::new(),
            ..Default::default()
        };
        fs::write(&path, serde_json::to_string(&store).unwrap()).unwrap();

        assert!(is_known_safe_free_org_in_cache_path(&path, Some("a4722ea6")));
        assert!(!is_known_safe_free_org_in_cache_path(&path, Some("0ffb0302")));
        assert!(!is_known_safe_free_org_in_cache_path(&path, Some("pro12345")));
        assert!(!is_known_safe_free_org_in_cache_path(&path, Some("unknown9")));
    }

    #[test]
    fn desktop_v2_fh_sd_and_local_upgrade_override_stale_free_cloud_cache_and_trigger_24h_window() {
        let dir = tempdir().unwrap();
        let desktop_root = dir.path().join("desktop");
        let logs_dir = desktop_root.join("logs");
        fs::create_dir_all(&logs_dir).unwrap();

        let now_ms = chrono::Utc::now().timestamp_millis();
        let old_cloud_ms = now_ms - 6 * 86_400_000;
        let free_sample_ms = now_ms - 3 * 3_600_000;
        let upgrade_ms = now_ms - 600_000; // 10 分钟前升级为 Pro
        let latest_sample_ms = now_ms - 60_000;

        // 1. 真实 Claude Desktop v2 格式 plan-usage-history.json：从 u:{} 跃迁为 u:{"fh":...,"sd":...}
        fs::write(
            desktop_root.join("plan-usage-history.json"),
            format!(
                r#"{{"version":2,"samples":[
                    {{"t":{free_sample_ms},"org":"a4722ea6-5260-4b99-b90e-184c66adb1d7","u":{{}}}},
                    {{"t":{upgrade_ms},"org":"a4722ea6-5260-4b99-b90e-184c66adb1d7","u":{{"fh":0,"sd":0}}}},
                    {{"t":{latest_sample_ms},"org":"a4722ea6-5260-4b99-b90e-184c66adb1d7","u":{{"fh":12,"sd":5}}}}
                ]}}"#
            ),
        )
        .unwrap();

        // 2. 桌面端 main.log 记录当前登录套餐 (pro)
        let log_ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        fs::write(
            logs_dir.join("main.log"),
            format!(
                "{log_ts} [info] [oauth-v2] lookup orgId=a4722ea6-5260-4b99-b90e-184c66adb1d7\n\
                 {log_ts} [info] [remoteManagedSettings] the signed-in plan (pro) has no server-managed settings; not asking\n"
            ),
        )
        .unwrap();

        let ctx = ProfileContext {
            profile_id: "default".into(),
            cli_config_dir: Some(dir.path().join("no-cli")),
            claude_json_path: Some(dir.path().join("no-claude.json")),
            desktop_data_dirs: vec![local_scan::DesktopDataRoot {
                kind: "Claude-Data".into(),
                dir: desktop_root.clone(),
            }],
            expected_geo: Some("US".into()),
            bound_proxy_port: Some(7890),
            scan_system_env: false,
        };
        let local = local_scan::scan_local_profile_at(&ctx, now_ms);
        assert_eq!(local.desktop.detected_plan.as_deref(), Some("Pro"));
        assert_eq!(local.desktop.inferred_paid_upgrade_at_ms, Some(upgrade_ms));
        let usage = local
            .desktop
            .cached_usage
            .as_ref()
            .expect("v2 fh/sd 压缩键名必须成功解析");
        assert_eq!(usage.five_hour_pct, Some(12.0));
        assert_eq!(usage.seven_day_pct, Some(5.0));

        // 3. 构造 6 天前的旧 Free 云端缓存，验证本地升级后不会被旧 Free 缓存锁死
        let old_free_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 1,
            last_verified_at_ms: Some(old_cloud_ms),
            last_snapshot: Some(CloudProbeSnapshot {
                verified_at_ms: old_cloud_ms,
                checked_at_iso: "2026-11-29T11:52:17Z".into(),
                email_masked: Some("jaso***11@gmail.com".into()),
                org_id_prefix8: Some("a4722ea6".into()),
                plan: "Free".into(),
                merchant_channel: Some("Free 无订阅".into()),
                workspace_geo: Some("US".into()),
                edge_country: Some("US".into()),
                edge_colo: Some("SJC".into()),
                account_age_days: Some(88),
                account_age_hours: None,
                account_created_at: None,
                subscription_age_days: None,
                subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
                subscription_ends_at: None,
                subscription_ends_at_kind: None,
                chat_available: true,
                chat_probe_state: "ok".into(),
                is_banned: false,
                appeals_redirect_enabled: false,
                has_monitoring_notice: false,
                active_flag_types: Vec::new(),
                warning_summary_zh: None,
                persona_kyc_status: Some("verified".into()),
                kyc_probe_ok: true,
            persona_kyc_completed_at: None,
                persona_kyc_age_hours: Some(200),
                portal_hold: false,
                portal_state: "unknown".into(),
                five_hour_pct: None,
                five_hour_resets_at: None,
                seven_day_pct: None,
                seven_day_resets_at: None,
                warnings: Vec::new(),
            }),
        };

        let runtime = RuntimeGuardContext {
            clash_port: 7890,
            clash_online: true,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };
        let report = build_account_audit_report_with_known(
            local,
            Some(&old_free_cache),
            &runtime,
            &HashMap::new(),
        );
        assert_eq!(report.plan, "Pro", "本地桌面端已升级 Pro 时不应被 6 天前的旧 Free 缓存锁死");
        assert_eq!(report.merchant_channel, "已升级（待核渠道）");
        assert_eq!(report.subscription_age_days, Some(0));
        assert_eq!(report.quota.five_hour_pct, Some(12));
        assert_eq!(report.quota.seven_day_pct, Some(5));
        assert_eq!(report.quota.source_label, "桌面端缓存");
        assert!(
            report
                .score_result
                .deductions
                .iter()
                .any(|d| d.id == "high_risk_window"),
            "24h 内 Free→Pro 升级必须自动点亮高敏观察窗"
        );
        assert_eq!(report.score_result.score, 106, "已过实名 + 24h 敏感期(-4) 应为 106 / 110");
        assert_eq!(report.score_result.max_score, 110);

        // 4. 反向防误报验证：老 Pro 号从未出现过 u:{} 空样本，绝不误报 inferred_paid_upgrade_at_ms
        let old_pro_dir = dir.path().join("old-pro");
        fs::create_dir_all(&old_pro_dir).unwrap();
        fs::write(
            old_pro_dir.join("plan-usage-history.json"),
            format!(
                r#"{{"version":2,"samples":[
                    {{"t":{free_sample_ms},"org":"b1b2b3b4-0000-0000-0000-000000000000","u":{{"fh":10,"sd":20}}}},
                    {{"t":{latest_sample_ms},"org":"b1b2b3b4-0000-0000-0000-000000000000","u":{{"fh":15,"sd":22}}}}
                ]}}"#
            ),
        )
        .unwrap();
        let old_pro_scan = local_scan::scan_desktop_plan_usage_detail_for_org(
            &[local_scan::DesktopDataRoot {
                kind: "Claude-Data".into(),
                dir: old_pro_dir,
            }],
            Some("b1b2b3b4"),
        );
        assert_eq!(old_pro_scan.inferred_paid_upgrade_at_ms, None);
        assert_eq!(
            old_pro_scan.latest_usage.as_ref().and_then(|u| u.five_hour_pct),
            Some(15.0)
        );
    }

    #[test]
    fn v0418_redteam_stale_clear_cache_never_overrides_newer_local_portal_or_grants_110() {
        let day1_ms = 1_796_000_000_000i64;
        let day3_portal_ms = day1_ms + 2 * 86_400_000;
        let day4_clear_ms = day1_ms + 3 * 86_400_000;

        let dir = tempfile::tempdir().unwrap();
        let ctx = local_scan::ProfileContext {
            profile_id: "default".into(),
            cli_config_dir: None,
            claude_json_path: None,
            desktop_data_dirs: vec![local_scan::DesktopDataRoot {
                kind: "Claude-Data".into(),
                dir: dir.path().to_path_buf(),
            }],
            expected_geo: Some("US".into()),
            bound_proxy_port: Some(7897),
            scan_system_env: false,
        };
        let mut local = local_scan::scan_local_profile_at(&ctx, day3_portal_ms + 10_000);
        local.desktop.org_id_prefixes = vec!["cafe1234".into()];
        local.desktop.latest_active_org_prefix = Some("cafe1234".into());
        local.desktop.portal_verify_hits = 1;
        local.desktop.portal_org_prefixes = vec!["cafe1234".into()];
        local.desktop.portal_latest_at_ms = Some(day3_portal_ms);
        local
            .desktop
            .portal_org_latest_at_ms
            .insert("cafe1234".into(), day3_portal_ms);
        local.all_observed_org_prefixes = vec!["cafe1234".into()];

        let runtime = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7897,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            current_node: Some("🇺🇸美国1".into()),
            exit_country: Some("US".into()),
            ..Default::default()
        };

        let make_clear_cache = |verified_ms: i64| ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("cafe1234".into()),
            verify_count: 1,
            last_verified_at_ms: Some(verified_ms),
            last_snapshot: Some(CloudProbeSnapshot {
                verified_at_ms: verified_ms,
                checked_at_iso: "2026-12-01T00:00:00Z".into(),
                email_masked: Some("demo***01@gmail.com".into()),
                org_id_prefix8: Some("cafe1234".into()),
                plan: "Pro".into(),
                merchant_channel: Some("Stripe".into()),
                workspace_geo: Some("US".into()),
                edge_country: Some("US".into()),
                edge_colo: Some("SJC".into()),
                account_age_days: Some(90),
                account_age_hours: None,
                account_created_at: None,
                subscription_age_days: Some(30), subscription_age_hours: None,
                subscription_created_at: None, subscription_created_at_source: Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into()),
                subscription_ends_at: None,
                subscription_ends_at_kind: None,
                chat_available: true,
                chat_probe_state: "ok".into(),
                is_banned: false,
                appeals_redirect_enabled: false,
                has_monitoring_notice: false,
                active_flag_types: Vec::new(),
                warning_summary_zh: None,
                persona_kyc_status: None,
                kyc_probe_ok: true,
            persona_kyc_completed_at: None,
                persona_kyc_age_hours: None,
                portal_hold: false,
                portal_state: "clear".into(),
                five_hour_pct: Some(10.0),
                five_hour_resets_at: None,
                seven_day_pct: Some(20.0),
                seven_day_resets_at: None,
                warnings: Vec::new(),
            }),
        };

        // 1) 第 1 天的旧 clear 快照，遇到第 3 天本地新发生的 Portal 拦截：必须判 portal_hold=true、硬封顶 <=35、max_score=100
        let stale_clear_cache = make_clear_cache(day1_ms);
        let rep_blocked = build_account_audit_report_with_known(
            local.clone(),
            Some(&stale_clear_cache),
            &runtime,
            &HashMap::new(),
        );
        assert!(
            rep_blocked.score_result.score <= 35,
            "旧 clear 快照绝不可压死新本地 Portal 拦截: score={}",
            rep_blocked.score_result.score
        );
        assert_eq!(
            rep_blocked.score_result.max_score, 100,
            "正在被 Portal 锁定的账号绝不可反手解锁 110 上限"
        );

        // 2) 第 4 天重新用 sk 云端核验确认恢复 clear（严格晚于第 3 天 Portal）→ 实证过 Portal 解锁 +10（上限 110）
        let fresh_clear_cache = make_clear_cache(day4_clear_ms);
        local.scanned_at_ms = day4_clear_ms + 1_000;
        let rep_passed = build_account_audit_report_with_known(
            local,
            Some(&fresh_clear_cache),
            &runtime,
            &HashMap::new(),
        );
        assert_eq!(rep_passed.score_result.max_score, 110);
        assert!(rep_passed.score_result.score > 100);
    }

    #[test]
    fn quota_summary_blocks_poisoned_out_of_bounds_cache_and_falls_back_to_valid_source() {
        let now_ms = 1_796_614_745_000i64; // 2026-12-07T03:39:05Z
        let mut local = LocalAccountAudit {
            profile_id: "default".into(),
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local.claude_json.org_uuid_prefix8 = Some("a4722ea6".into());
        // 1) 仅有被污染的 statusline 缓存（5h 重置在 20h+ 之后）→ 整份拦截（连同份 7d 15% 一并清零）
        local.statusline_usage = Some(local_scan::CachedUsageSummary {
            fetched_at_ms: Some(now_ms - 60_000),
            org_prefix8: Some("a4722ea6".into()),
            five_hour_pct: Some(27.4),
            five_hour_resets_at: Some("2026-12-08T00:00:00Z".into()),
            five_hour_locked_reason: None,
            seven_day_pct: Some(15.0),
            seven_day_resets_at: Some("2026-12-12T00:00:00Z".into()),
            seven_day_locked_reason: None,
            cached_extra_usage_disabled_reason: None,
        });

        let blocked = build_quota_summary(&local, None, None, false, now_ms, true, false, Some("a4722ea6"));
        assert_eq!(blocked.five_hour_pct, None, "超 5h 上限的脏缓存不得透传 5h 百分比");
        assert_eq!(blocked.seven_day_pct, None, "同份脏缓存的 7d 假百分比也不得放行");
        assert_eq!(blocked.five_hour_resets_at, None);
        assert_eq!(blocked.seven_day_resets_at, None);
        assert_eq!(blocked.stamp_short, "待同步");
        assert!(
            blocked
                .five_hour_offline_note
                .as_deref()
                .unwrap_or("")
                .contains("物理窗口上限"),
            "必须附带明确的异常缓存拦截说明"
        );

        // 2) 当同时存在更早但物理合法的桌面端缓存（3% / 0%）时，必须自动跳过脏 statusline 缓存并回退展示合法来源
        local.desktop.cached_usage = Some(local_scan::CachedUsageSummary {
            fetched_at_ms: Some(now_ms - 300_000),
            org_prefix8: Some("a4722ea6".into()),
            five_hour_pct: Some(3.0),
            five_hour_resets_at: Some("2026-12-07T06:20:00Z".into()),
            five_hour_locked_reason: None,
            seven_day_pct: Some(0.0),
            seven_day_resets_at: Some("2026-12-11T18:00:00Z".into()),
            seven_day_locked_reason: None,
            cached_extra_usage_disabled_reason: None,
        });
        let fallback = build_quota_summary(&local, None, None, false, now_ms, true, false, Some("a4722ea6"));
        assert_eq!(fallback.five_hour_pct, Some(3));
        assert_eq!(fallback.seven_day_pct, Some(0));
        assert_eq!(fallback.source_label, "桌面端缓存");
    }

    #[test]
    fn redteam_safe_free_cache_lookup_uses_org_snapshots_and_detects_desktop_paid_upgrade() {
        let dir = tempdir().unwrap();
        let cache_path = dir.path().join("audit-cache.json");
        let now_ms = Utc::now().timestamp_millis();
        let old_free_verified_ms = now_ms - 36 * 3_600_000;

        // 仅保留 org_snapshots["deadbeef"]（模拟清理 profiles["default"] 后的缓存态）
        let mut store = AuditCacheStore::default();
        let snap = CloudProbeSnapshot {
            verified_at_ms: old_free_verified_ms,
            checked_at_iso: "2026-12-05T00:00:00Z".into(),
            email_masked: Some("te***@example.com".into()),
            org_id_prefix8: Some("deadbeef".into()),
            plan: "Free".into(),
            merchant_channel: Some("Free 无订阅".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(30),
            account_age_hours: None,
            account_created_at: None,
            subscription_age_days: None,
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: None,
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: Some("verified".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: Some(200),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: None,
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };
        store.org_snapshots.insert(
            "deadbeef".into(),
            ProfileCloudCache {
                profile_id: "default".into(),
                bound_workspace_geo: Some("US".into()),
                bound_org_prefix8: Some("deadbeef".into()),
                verify_count: 1,
                last_verified_at_ms: Some(old_free_verified_ms),
                last_snapshot: Some(snap),
            },
        );
        fs::write(&cache_path, serde_json::to_string(&store).unwrap()).unwrap();

        // 1. 无桌面端付费跃迁时，必须命中 org_snapshots 返回 true（不再因 profiles 为空而误退化）
        assert!(
            is_known_safe_free_org_with_local_signals(
                &cache_path,
                Some("deadbeef"),
                None,
                None,
                &[],
            ),
            "仅存在于 org_snapshots 的安全 Free 快照必须被识别"
        );

        // 2. 纯桌面端用户随后升级 Pro（plan-usage-history 出现 Free u:{} -> 付费 fh/sd 跃迁，时间戳晚于旧 Free 快照），必须立即返回 false 取消降噪
        let desktop_dir = dir.path().join("Claude");
        fs::create_dir_all(&desktop_dir).unwrap();
        let upgrade_ts = now_ms - 60_000;
        fs::write(
            desktop_dir.join("plan-usage-history.json"),
            format!(
                r#"{{"version":2,"samples":[
                    {{"t":{},"org":"deadbeef-1111-2222-3333-444444444444","u":{{}}}},
                    {{"t":{},"org":"deadbeef-1111-2222-3333-444444444444","u":{{"fh":12,"sd":5}}}}
                ]}}"#,
                old_free_verified_ms - 10_000,
                upgrade_ts
            ),
        )
        .unwrap();
        let roots = vec![local_scan::DesktopDataRoot {
            kind: "LocalAppData".into(),
            dir: desktop_dir,
        }];
        assert!(
            !is_known_safe_free_org_with_local_signals(
                &cache_path,
                Some("deadbeef"),
                None,
                None,
                &roots,
            ),
            "纯桌面端 Free->Pro 升级后必须立即解除 Free 降噪，绝不误吞真实 OAuth 403"
        );
    }

    #[test]
    fn v0430_redteam_age_pair_isolation_and_legacy_cache_no_cross_source_split() {
        let now_ms = 1_796_600_000_000i64;
        let runtime = RuntimeGuardContext {
            exit_country: Some("US".into()),
            exit_colo: Some("SJC".into()),
            ..Default::default()
        };

        // 1. P1-1：未云端核验的桌面端异号账号 A，绝不串用本机 CLI 残留老号 B 的注册/订阅时长
        let mut local_unverified_desktop = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_unverified_desktop.desktop.latest_active_org_prefix = Some("aaaa1111".into());
        local_unverified_desktop.desktop.org_id_prefixes = vec!["aaaa1111".into()];
        local_unverified_desktop.claude_json.org_uuid_prefix8 = Some("bbbb2222".into());
        local_unverified_desktop.claude_json.account_age_days = Some(90);
        local_unverified_desktop.claude_json.account_age_hours = Some(90 * 24);
        local_unverified_desktop.claude_json.subscription_age_days = Some(30);
        local_unverified_desktop.claude_json.subscription_age_hours = Some(30 * 24);
        let mut known_map = HashMap::new();
        known_map.insert(
            "aaaa1111".into(),
            KnownAccountMeta {
                org_prefix8: "aaaa1111".into(),
                email_masked: Some("new***@example.com".into()),
                plan: Some("Pro".into()),
                source: "桌面端".into(),
                updated_at_ms: now_ms,
            },
        );
        let rep_a = build_account_audit_report_with_known(
            local_unverified_desktop,
            None,
            &runtime,
            &known_map,
        );
        assert_eq!(rep_a.primary_source, "desktop_web");
        assert_eq!(rep_a.account_age_days, None, "未核验桌面异号绝不可串用 CLI 注册天数");
        assert_eq!(rep_a.account_age_hours, None, "未核验桌面异号绝不可串用 CLI 注册小时数");
        assert_eq!(rep_a.subscription_age_days, None, "未核验桌面异号绝不可串用 CLI 订阅天数");
        assert_eq!(rep_a.subscription_age_hours, None, "未核验桌面异号绝不可串用 CLI 订阅小时数");

        // 2. P1-2a：旧版缓存（days=Some(30), hours=None）面对本地推算 2h 时，绝不跨源拼出 days=30 & hours=2 误触发 24h 高敏窗
        let mut local_legacy = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_legacy.desktop.latest_active_org_prefix = Some("cccc3333".into());
        local_legacy.desktop.org_id_prefixes = vec!["cccc3333".into()];
        local_legacy.desktop.inferred_paid_upgrade_at_ms = Some(now_ms - 2 * 3_600_000);
        let legacy_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("cccc3333".into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(CloudProbeSnapshot {
                verified_at_ms: now_ms - 60_000,
                checked_at_iso: "2026-12-06T00:00:00Z".into(),
                email_masked: Some("old***@example.com".into()),
                org_id_prefix8: Some("cccc3333".into()),
                plan: "Pro".into(),
                merchant_channel: Some("Stripe".into()),
                workspace_geo: Some("US".into()),
                edge_country: Some("US".into()),
                edge_colo: Some("SJC".into()),
                account_age_days: Some(60),
                account_age_hours: None,
                account_created_at: None,
                subscription_age_days: Some(30), subscription_age_hours: None,
                subscription_created_at: None, subscription_created_at_source: Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into()),
                subscription_ends_at: None,
                subscription_ends_at_kind: None,
                chat_available: true,
                chat_probe_state: "ok".into(),
                is_banned: false,
                appeals_redirect_enabled: false,
                has_monitoring_notice: false,
                active_flag_types: Vec::new(),
                warning_summary_zh: None,
                persona_kyc_status: Some("verified".into()),
                kyc_probe_ok: true,
                persona_kyc_completed_at: None,
                persona_kyc_age_hours: Some(200),
                portal_hold: false,
                portal_state: "clear".into(),
                five_hour_pct: None,
                five_hour_resets_at: None,
                seven_day_pct: None,
                seven_day_resets_at: None,
                warnings: Vec::new(),
            }),
        };
        let rep_legacy = build_account_audit_report_with_known(
            local_legacy,
            Some(&legacy_cache),
            &runtime,
            &HashMap::new(),
        );
        assert_eq!(rep_legacy.subscription_age_days, Some(30));
        assert_eq!(
            rep_legacy.subscription_age_hours, None,
            "旧缓存已提供 subscription_age_days=30 时，hours 绝不可穿透到低优先级 inferred 2h"
        );
        assert!(
            !rep_legacy
                .score_result
                .deductions
                .iter()
                .any(|d| d.id == "high_risk_window"),
            "30 天老订阅绝不得因跨源穿透被误扣 24h 高敏窗分数"
        );

        // 3. P1-2b：未云端核验的 Free CLI 账号即便 ~/.claude.json 残留订阅时间，顶层也必须清零
        let mut local_free_cli = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_free_cli.claude_json.exists = true;
        local_free_cli.claude_json.org_uuid_prefix8 = Some("dddd4444".into());
        local_free_cli.claude_json.subscription_age_days = Some(15);
        local_free_cli.claude_json.subscription_age_hours = Some(15 * 24);
        local_free_cli.claude_json.billing_type = Some("free".into());
        local_free_cli.credentials.exists = true;
        local_free_cli.credentials.subscription_type = Some("free".into());
        let rep_free = build_account_audit_report_with_known(
            local_free_cli,
            None,
            &runtime,
            &HashMap::new(),
        );
        assert!(rep_free.plan.eq_ignore_ascii_case("Free"));
        assert_eq!(rep_free.subscription_age_days, None, "Free 账号顶层必须清零 subscription_age_days");
        assert_eq!(rep_free.subscription_age_hours, None, "Free 账号顶层必须清零 subscription_age_hours");
    }

    #[test]
    fn redteam_v0432_window_boundaries_kyc_parity_free_quota_clear_and_cloud_danger_count() {
        let now_ms = 1_796_614_215_106i64;
        let runtime = RuntimeGuardContext {
            clash_online: true,
            tun_online: true,
            clash_port: 7897,
            exit_country: Some("US".into()),
            ..Default::default()
        };

        let make_cloud_snap = |plan: &str,
                               sub_h: Option<u64>,
                               sub_d: Option<u64>,
                               kyc_status: Option<&str>,
                               kyc_h: Option<u64>| {
            CloudProbeSnapshot {
                verified_at_ms: now_ms,
                checked_at_iso: "2026-12-07T03:30:15Z".into(),
                email_masked: Some("u***@example.com".into()),
                org_id_prefix8: Some("abcd1234".into()),
                plan: plan.into(),
                merchant_channel: Some("Stripe".into()),
                workspace_geo: Some("US".into()),
                edge_country: Some("US".into()),
                edge_colo: Some("LAX".into()),
                account_age_days: Some(30),
                account_age_hours: Some(30 * 24),
                account_created_at: None,
                subscription_age_days: sub_d, subscription_age_hours: sub_h,
                subscription_created_at: None, subscription_created_at_source: (sub_h.is_some() || sub_d.is_some()).then(|| subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into()),
                subscription_ends_at: None,
                subscription_ends_at_kind: None,
                chat_available: true,
                chat_probe_state: "ok".into(),
                is_banned: false,
                appeals_redirect_enabled: false,
                has_monitoring_notice: false,
                active_flag_types: Vec::new(),
                warning_summary_zh: None,
                persona_kyc_status: kyc_status.map(ToString::to_string),
                kyc_probe_ok: true,
                persona_kyc_completed_at: None,
                persona_kyc_age_hours: kyc_h,
                portal_hold: false,
                portal_state: "clear".into(),
                five_hour_pct: None,
                five_hour_resets_at: None,
                seven_day_pct: None,
                seven_day_resets_at: None,
                warnings: Vec::new(),
            }
        };

        let mut base_local = LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        base_local.desktop.latest_active_org_prefix = Some("abcd1234".into());
        base_local.desktop.org_id_prefixes = vec!["abcd1234".into()];

        // 1. 支付复审精确 <24h 边界：23h 进窗、24h 出窗；无 hours 旧缓存 sub_days=0 进窗、1 出窗
        for (sub_h, sub_d, expect_pay) in [
            (Some(23), Some(0), true),
            (Some(24), Some(1), false),
            (None, Some(0), true),
            (None, Some(1), false),
        ] {
            let cache = ProfileCloudCache {
                profile_id: "default".into(),
                bound_workspace_geo: Some("US".into()),
                bound_org_prefix8: Some("abcd1234".into()),
                verify_count: 1,
                last_verified_at_ms: Some(now_ms),
                last_snapshot: Some(make_cloud_snap("Pro", sub_h, sub_d, Some("not_required"), None)),
            };
            let rep = build_account_audit_report_with_known(
                base_local.clone(),
                Some(&cache),
                &runtime,
                &HashMap::new(),
            );
            assert_eq!(
                rep.in_pay_window, expect_pay,
                "sub_h={sub_h:?}, sub_d={sub_d:?} 的支付复审 <24h 边界判定错误"
            );
        }

        // 2. KYC 72h 精确边界 + verified/approved 均享 +10 护城河 + failed 不误入 72h 复核窗
        let cache_kyc_71 = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("abcd1234".into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms),
            last_snapshot: Some(make_cloud_snap("Pro", Some(48), Some(2), Some("approved"), Some(71))),
        };
        let rep_71 = build_account_audit_report_with_known(
            base_local.clone(),
            Some(&cache_kyc_71),
            &runtime,
            &HashMap::new(),
        );
        assert!(rep_71.in_kyc_72h_window, "approved + 71h 应进入 KYC 72h 复核窗");
        assert_eq!(rep_71.score_result.max_score, 110, "approved 必须与 verified 同等解锁 +10 护城河上限 110");

        let cache_kyc_72 = ProfileCloudCache {
            last_snapshot: Some(make_cloud_snap("Pro", Some(48), Some(2), Some("approved"), Some(72))),
            ..cache_kyc_71.clone()
        };
        let rep_72 = build_account_audit_report_with_known(
            base_local.clone(),
            Some(&cache_kyc_72),
            &runtime,
            &HashMap::new(),
        );
        assert!(!rep_72.in_kyc_72h_window, "72h 整点必须退出 <72h KYC 复核窗");

        let cache_kyc_failed = ProfileCloudCache {
            last_snapshot: Some(make_cloud_snap("Pro", Some(48), Some(2), Some("failed"), Some(10))),
            ..cache_kyc_71.clone()
        };
        let rep_failed = build_account_audit_report_with_known(
            base_local.clone(),
            Some(&cache_kyc_failed),
            &runtime,
            &HashMap::new(),
        );
        assert!(!rep_failed.in_kyc_72h_window, "KYC failed 状态绝不得误判进入已过 KYC 的 72h 复核窗");
        assert!(rep_failed.has_danger_issue && rep_failed.pending_issue_count >= 1, "KYC 阻塞致命态必须递增 pending_issue_count 杜绝假绿灯");

        // 3. 未来时间戳（now_ms + 2h）不得被 saturating_sub 负值误判为 <24h 本地升级
        let mut future_local = base_local.clone();
        future_local.desktop.inferred_paid_upgrade_at_ms = Some(now_ms + 2 * 3_600_000);
        future_local.desktop.inferred_upgrade_org_prefix8 = Some("abcd1234".into());
        let rep_future = build_account_audit_report_with_known(
            future_local,
            None,
            &runtime,
            &HashMap::new(),
        );
        assert!(!rep_future.recent_local_upgrade_24h, "未来超前时间戳绝不得误触发 24h 本地升级窗口");

        // 4. Free 套餐即使同 org 残留 statusline 缓存也必须强制清零额度
        let mut free_local = base_local.clone();
        free_local.statusline_usage = Some(local_scan::CachedUsageSummary {
            fetched_at_ms: Some(now_ms - 60_000),
            org_prefix8: Some("abcd1234".into()),
            five_hour_pct: Some(55.0),
            five_hour_resets_at: Some("2026-12-07T06:20:00Z".into()),
            ..Default::default()
        });
        let free_q = build_quota_summary(&free_local, None, None, false, now_ms, false, true, Some("abcd1234"));
        assert_eq!(free_q.five_hour_pct, None, "Free 套餐必须强制清零残留同 org 额度");

        // 5. build_check_sk_response 在 chat_probe_state=unknown 不误判 chat_restricted，且 Free 不进支付窗
        let mut unknown_chat_snap = make_cloud_snap("Free", Some(2), Some(0), Some("not_required"), None);
        unknown_chat_snap.chat_available = false;
        unknown_chat_snap.chat_probe_state = "unknown".into();
        let sk_resp = build_check_sk_response(unknown_chat_snap);
        assert!(
            !sk_resp.score_result.deductions.iter().any(|d| d.id == "chat_restricted"),
            "chat_probe_state=unknown 时 check_sk 绝不得误判半封号"
        );
        assert!(
            !sk_resp.score_result.deductions.iter().any(|d| d.id == "high_risk_window"),
            "Free 账号在 check_sk 中绝不得触发支付复审高敏窗"
        );

        // 6. R2-P1-1：无 UUID 封号二次确认落盘（bound_org_prefix8）后重载不得被旧健康 org_snapshots 覆写回弹
        let tmp_dir = tempdir().unwrap();
        let cache_file = tmp_dir.path().join("audit-cache.json");
        let healthy_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("abcd1234".into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(make_cloud_snap("Pro", Some(48), Some(2), Some("not_required"), None)),
        };
        save_profile_cloud_cache(&cache_file, &healthy_cache).unwrap();
        let mut banned_no_uuid = make_cloud_snap("未知", None, None, None, None);
        banned_no_uuid.is_banned = true;
        banned_no_uuid.org_id_prefix8 = None;
        let confirmed_banned_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("abcd1234".into()),
            verify_count: 2,
            last_verified_at_ms: Some(now_ms),
            last_snapshot: Some(banned_no_uuid),
        };
        save_profile_cloud_cache(&cache_file, &confirmed_banned_cache).unwrap();
        let reloaded = load_profile_cloud_cache_for_local(&cache_file, "default", &base_local)
            .expect("重载应命中已绑定的封号缓存");
        assert!(
            reloaded.last_snapshot.as_ref().map(|s| s.is_banned).unwrap_or(false),
            "二次确认落盘的无 UUID 封号态重载后必须保持 is_banned=true，绝不得回弹为旧健康快照"
        );

        // 7. R2-P1-2：桌面端老付费主号 + CLI 异号 Free 副号，HUD 额度绝不得被异号 CLI Free 清零
        let mut cross_free_cli_local = base_local.clone();
        cross_free_cli_local.claude_json.exists = true;
        cross_free_cli_local.claude_json.org_uuid_prefix8 = Some("bbbb2222".into());
        cross_free_cli_local.claude_json.plan_label = Some("Free".into());
        cross_free_cli_local.desktop.cached_usage = Some(local_scan::CachedUsageSummary {
            fetched_at_ms: Some(now_ms - 60_000),
            org_prefix8: Some("abcd1234".into()),
            five_hour_pct: Some(28.0),
            five_hour_resets_at: Some("2026-12-07T06:20:00Z".into()),
            ..Default::default()
        });
        let primary_matches_cli = false;
        let cli_plan_is_free = primary_matches_cli
            && cross_free_cli_local
                .claude_json
                .plan_label
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("Free"))
                .unwrap_or(false);
        let hud_q = build_quota_summary(
            &cross_free_cli_local,
            None,
            None,
            false,
            now_ms,
            false,
            cli_plan_is_free,
            Some("abcd1234"),
        );
        assert_eq!(hud_q.five_hour_pct, Some(28), "异号 CLI Free 绝不得清零桌面付费主号 HUD 额度");
    }

    #[test]
    fn v0435_renew_estimate_prefers_recent_reupgrade_over_stale_first_sub_date() {
        // 复现真实断订复购场景：
        // - .claude.json 残留历史首次订阅时间 2026-10-18T00:34:53Z
        // - 8 天前（2026-11-29）云端快照为 Free
        // - 本机桌面端检测到 2026-12-06T06:21:06Z 复购 Pro，当前为 2026-12-07T14:07:00Z
        let now_ms = DateTime::parse_from_rfc3339("2026-12-07T14:07:00Z")
            .unwrap()
            .timestamp_millis();
        let reupgrade_ms = DateTime::parse_from_rfc3339("2026-12-06T06:21:06Z")
            .unwrap()
            .timestamp_millis();
        let old_cloud_verified_ms = DateTime::parse_from_rfc3339("2026-11-29T11:52:17Z")
            .unwrap()
            .timestamp_millis();

        let mut local = local_scan::LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local.claude_json.exists = true;
        local.claude_json.org_uuid_prefix8 = Some("a4722ea6".into());
        local.claude_json.billing_type = Some("apple_subscription".into());
        local.claude_json.subscription_created_at = Some("2026-10-18T00:34:53.135874Z".into());
        local.claude_json.subscription_age_days = Some(50);
        local.claude_json.subscription_age_hours = Some(1213);
        local.desktop.latest_active_org_prefix = Some("a4722ea6".into());
        local.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        local.desktop.detected_plan = Some("Pro".into());
        local.desktop.detected_plan_at_ms = Some(now_ms - 5 * 3_600_000);
        local.desktop.inferred_paid_upgrade_at_ms = Some(reupgrade_ms);
        local.desktop.inferred_upgrade_org_prefix8 = Some("a4722ea6".into());

        let make_snap = |verified_at_ms: i64,
                         checked_at_iso: &str,
                         plan: &str,
                         subscription_ends_at: Option<&str>| CloudProbeSnapshot {
            verified_at_ms,
            checked_at_iso: checked_at_iso.into(),
            email_masked: Some("jaso***11@gmail.com".into()),
            org_id_prefix8: Some("a4722ea6".into()),
            plan: plan.into(),
            merchant_channel: Some("Apple 内购".into()),
            workspace_geo: Some("US".into()),
            edge_country: Some("US".into()),
            edge_colo: Some("SJC".into()),
            account_age_days: Some(96),
            account_age_hours: None,
            account_created_at: Some("2026-09-01T21:32:11.141256Z".into()),
            subscription_age_days: None,
            subscription_age_hours: None, subscription_created_at: None, subscription_created_at_source: None,
            subscription_ends_at: subscription_ends_at.map(str::to_string),
            subscription_ends_at_kind: None,
            chat_available: true,
            chat_probe_state: "ok".into(),
            is_banned: false,
            appeals_redirect_enabled: false,
            has_monitoring_notice: false,
            active_flag_types: Vec::new(),
            warning_summary_zh: None,
            persona_kyc_status: Some("verified".into()),
            kyc_probe_ok: true,
            persona_kyc_completed_at: None,
            persona_kyc_age_hours: Some(200),
            portal_hold: false,
            portal_state: "clear".into(),
            five_hour_pct: None,
            five_hour_resets_at: None,
            seven_day_pct: None,
            seven_day_resets_at: None,
            warnings: Vec::new(),
        };

        let old_free_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 1,
            last_verified_at_ms: Some(old_cloud_verified_ms),
            last_snapshot: Some(make_snap(
                old_cloud_verified_ms,
                "2026-11-29T11:52:17Z",
                "Free",
                None,
            )),
        };
        let runtime = RuntimeGuardContext {
            exit_country: Some("US".into()),
            exit_colo: Some("SJC".into()),
            ..Default::default()
        };
        let known_map = HashMap::new();

        let report = build_account_audit_report_with_known(
            local.clone(),
            Some(&old_free_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(report.plan, "Pro");
        assert_eq!(report.subscription_age_days, Some(1));
        assert_eq!(
            report.subscription_renew_label, "续费日未知",
            "R2-UX-1：无官方当期到期/扣款日时严禁用首次订阅日或本地跃迁估算续费日，应诚实显示「续费日未知」"
        );
        assert!(report.subscription_renew_is_estimated);

        // 校验当月真实月末天数夹逼：30 日订阅在 12 月保留 30 日，在平年 2 月夹逼为 28 日，闰年 2 月夹逼为 29 日
        let dec_now = DateTime::parse_from_rfc3339("2026-12-05T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            estimate_next_renew_mmdd(Some("2026-10-30T10:00:00Z"), dec_now).as_deref(),
            Some("预计续费 ~12-30")
        );
        let feb_common_now = DateTime::parse_from_rfc3339("2027-02-05T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            estimate_next_renew_mmdd(Some("2026-10-30T10:00:00Z"), feb_common_now).as_deref(),
            Some("预计续费 ~02-28")
        );
        let feb_leap_now = DateTime::parse_from_rfc3339("2028-02-05T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            estimate_next_renew_mmdd(Some("2027-10-30T10:00:00Z"), feb_leap_now).as_deref(),
            Some("预计续费 ~02-29")
        );

        // 若云端核验已给出明确 subscription_ends_at，必须优先精确展示而非估算
        let verified_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 2,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(make_snap(
                now_ms - 60_000,
                "2026-12-07T14:06:00Z",
                "Pro",
                Some("2027-01-05"),
            )),
        };
        let verified_report = build_account_audit_report_with_known(
            local,
            Some(&verified_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(verified_report.subscription_renew_label, "到期 2027-01-05");
        assert!(!verified_report.subscription_renew_is_estimated);

        // 红队负例 P1-5：31 日订阅在 2 月 28 日及小月 4 月 30 日当天必须翻到下月，绝不卡死在今天
        let feb_28_now = DateTime::parse_from_rfc3339("2026-02-28T18:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            estimate_next_renew_mmdd(Some("2026-01-31T10:00:00Z"), feb_28_now).as_deref(),
            Some("预计续费 ~03-31")
        );
        let apr_30_now = DateTime::parse_from_rfc3339("2026-04-30T18:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(
            estimate_next_renew_mmdd(Some("2026-01-31T10:00:00Z"), apr_30_now).as_deref(),
            Some("预计续费 ~05-31")
        );

        // 红队负例 P2-3：未来/时钟倒拨时间戳必须返回 None
        assert_eq!(
            estimate_next_renew_mmdd(Some("2026-12-20T00:00:00Z"), now_ms),
            None
        );

        // 红队负例 P1-4：
        // (A) 断订复购超 24h 且无云端快照时，subscription_age_days 与预计续费日必须同步采用新复购起点（绝不出现 50天 + ~01-06 分裂）
        let mut local_reup_48h = local_scan::LocalAccountAudit {
            scanned_at_ms: now_ms + 86_400_000, // 复购后 2 天（>24h）
            ..Default::default()
        };
        local_reup_48h.claude_json.exists = true;
        local_reup_48h.claude_json.org_uuid_prefix8 = Some("a4722ea6".into());
        local_reup_48h.claude_json.subscription_created_at =
            Some("2026-10-18T00:34:53.135874Z".into());
        local_reup_48h.claude_json.subscription_age_days = Some(51);
        local_reup_48h.claude_json.subscription_age_hours = Some(1237);
        local_reup_48h.desktop.latest_active_org_prefix = Some("a4722ea6".into());
        local_reup_48h.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        local_reup_48h.desktop.detected_plan = Some("Pro".into());
        local_reup_48h.desktop.inferred_paid_upgrade_at_ms = Some(reupgrade_ms);
        local_reup_48h.desktop.inferred_upgrade_org_prefix8 = Some("a4722ea6".into());
        let rep_48h = build_account_audit_report_with_known(
            local_reup_48h,
            None,
            &runtime,
            &known_map,
        );
        assert_eq!(rep_48h.subscription_age_days, Some(2));
        assert_eq!(rep_48h.subscription_renew_label, "续费日未知");

        // (B) 纯桌面端云端已核验且带 subscription_created_at 但无 subscription_ends_at 时，应回退云端订阅起点而非「未知」
        let mut local_desktop_only = local_scan::LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_desktop_only.desktop.latest_active_org_prefix = Some("dddd4444".into());
        local_desktop_only.desktop.org_id_prefixes = vec!["dddd4444".into()];
        let mut cloud_only_snap = make_snap(
            now_ms - 60_000,
            "2026-12-07T14:06:00Z",
            "Pro",
            None,
        );
        cloud_only_snap.org_id_prefix8 = Some("dddd4444".into());
        cloud_only_snap.subscription_age_days = Some(15);
        cloud_only_snap.subscription_created_at = Some("2026-11-22T08:00:00Z".into()); cloud_only_snap.subscription_created_at_source = Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into());
        let cloud_only_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("dddd4444".into()),
            verify_count: 1,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(cloud_only_snap),
        };
        let rep_cloud_only = build_account_audit_report_with_known(
            local_desktop_only,
            Some(&cloud_only_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(rep_cloud_only.subscription_renew_label, "周期见 App Store");

        // 红队负例 R2-P1：7 天缓存期内「旧 Pro(12-01 核验, 到期 12-02) -> 到期 Free -> 12-06 本地复购 Pro」，
        // 绝不得把过时的旧周期「到期 2026-12-02」盖在新复购估算上，必须统一按 12-06 推算 ~01-06
        let mut local_stale_pro_reup = local_scan::LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_stale_pro_reup.desktop.latest_active_org_prefix = Some("eeee5555".into());
        local_stale_pro_reup.desktop.org_id_prefixes = vec!["eeee5555".into()];
        local_stale_pro_reup.desktop.detected_plan = Some("Pro".into());
        local_stale_pro_reup.desktop.inferred_paid_upgrade_at_ms = Some(reupgrade_ms);
        local_stale_pro_reup.desktop.inferred_upgrade_org_prefix8 = Some("eeee5555".into());
        let dec01_ms = DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .unwrap()
            .timestamp_millis();
        let mut stale_pro_snap = make_snap(
            dec01_ms,
            "2026-12-01T10:00:00Z",
            "Pro",
            Some("2026-12-02"),
        );
        stale_pro_snap.org_id_prefix8 = Some("eeee5555".into());
        stale_pro_snap.subscription_created_at = Some("2026-11-02T00:00:00Z".into()); stale_pro_snap.subscription_created_at_source = Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into());
        stale_pro_snap.subscription_age_days = Some(29);
        let stale_pro_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("eeee5555".into()),
            verify_count: 1,
            last_verified_at_ms: Some(dec01_ms),
            last_snapshot: Some(stale_pro_snap),
        };
        let rep_stale_pro_reup = build_account_audit_report_with_known(
            local_stale_pro_reup,
            Some(&stale_pro_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(rep_stale_pro_reup.subscription_age_days, Some(1));
        assert_eq!(
            rep_stale_pro_reup.subscription_renew_label, "周期见 App Store",
            "早于复购时间的旧周期 subscription_ends_at 绝不可覆盖新周期，Apple 渠道无当期扣款日时展示「周期见 App Store」"
        );
        assert!(rep_stale_pro_reup.subscription_renew_is_estimated);

        // 红队负例 R2-P2-3 + R3-P1-1：当云端返回更新的新周期 subscription_created_at(2027-01-06)，
        // 旧 .claude.json(2026-10-18) 与旧本地复购(2026-12-06)绝不得反向覆盖云端新周期，
        // 且完整报告中的 subscription_age_days 与 subscription_renew_label 必须同步采用云端新周期（绝不出现 84 天 + ~02-06 分裂）
        let jan10_now = DateTime::parse_from_rfc3339("2027-01-10T10:00:00Z")
            .unwrap()
            .timestamp_millis();
        let (anchor_new, anchor_src) = resolve_effective_subscription_anchor_iso(
            Some("2026-10-18T00:34:53Z"),
            Some("2027-01-06T08:00:00Z"),
            Some(jan10_now - 60_000),
            Some(reupgrade_ms),
            true,
            false,
            jan10_now,
        );
        assert_eq!(anchor_new.as_deref(), Some("2027-01-06T08:00:00Z"));
        assert_eq!(anchor_src, Some(SubscriptionAnchorSource::Cloud));

        let mut local_cloud_wins = local_scan::LocalAccountAudit {
            scanned_at_ms: jan10_now,
            ..Default::default()
        };
        local_cloud_wins.claude_json.exists = true;
        local_cloud_wins.claude_json.org_uuid_prefix8 = Some("a4722ea6".into());
        local_cloud_wins.claude_json.subscription_created_at =
            Some("2026-10-18T00:34:53Z".into());
        local_cloud_wins.claude_json.subscription_age_days = Some(84);
        local_cloud_wins.claude_json.subscription_age_hours = Some(2016);
        local_cloud_wins.desktop.latest_active_org_prefix = Some("a4722ea6".into());
        local_cloud_wins.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        local_cloud_wins.desktop.detected_plan = Some("Pro".into());
        local_cloud_wins.desktop.inferred_paid_upgrade_at_ms = Some(reupgrade_ms);
        local_cloud_wins.desktop.inferred_upgrade_org_prefix8 = Some("a4722ea6".into());
        let mut cloud_new_cycle = make_snap(
            jan10_now - 60_000,
            "2027-01-10T09:59:00Z",
            "Pro",
            None,
        );
        cloud_new_cycle.subscription_created_at = Some("2027-01-06T08:00:00Z".into()); cloud_new_cycle.subscription_created_at_source = Some(subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into());
        cloud_new_cycle.subscription_age_days = Some(4);
        cloud_new_cycle.subscription_age_hours = Some(98);
        let cloud_new_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 2,
            last_verified_at_ms: Some(jan10_now - 60_000),
            last_snapshot: Some(cloud_new_cycle),
        };
        let rep_cloud_wins = build_account_audit_report_with_known(
            local_cloud_wins,
            Some(&cloud_new_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(rep_cloud_wins.subscription_age_days, Some(4));
        assert_eq!(rep_cloud_wins.subscription_renew_label, "周期见 App Store");

        // 红队负例 R3-P1-2：旧云端 Pro 快照缺失 subscription_created_at 但带过期 ends_at(12-02) 时，
        // 本地 12-06 复购仍必须压过旧缓存 ends_at 与旧 age_days
        let mut local_no_created = local_scan::LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_no_created.desktop.latest_active_org_prefix = Some("ffff6666".into());
        local_no_created.desktop.org_id_prefixes = vec!["ffff6666".into()];
        local_no_created.desktop.detected_plan = Some("Pro".into());
        local_no_created.desktop.inferred_paid_upgrade_at_ms = Some(reupgrade_ms);
        local_no_created.desktop.inferred_upgrade_org_prefix8 = Some("ffff6666".into());
        let mut legacy_no_created_snap = make_snap(
            dec01_ms,
            "2026-12-01T10:00:00Z",
            "Pro",
            Some("2026-12-02"),
        );
        legacy_no_created_snap.org_id_prefix8 = Some("ffff6666".into());
        legacy_no_created_snap.subscription_created_at = None;
        legacy_no_created_snap.subscription_age_days = Some(29);
        let legacy_no_created_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("ffff6666".into()),
            verify_count: 1,
            last_verified_at_ms: Some(dec01_ms),
            last_snapshot: Some(legacy_no_created_snap),
        };
        let rep_no_created = build_account_audit_report_with_known(
            local_no_created,
            Some(&legacy_no_created_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(rep_no_created.subscription_age_days, Some(1));
        assert_eq!(rep_no_created.subscription_renew_label, "周期见 App Store");
        assert!(rep_no_created.subscription_renew_is_estimated);

        // 红队负例 R3-P1-2 附带：损坏/未来 CLI 时间戳绝不可覆盖合法的 inferred_iso
        let (clean_anchor, clean_src) = resolve_effective_subscription_anchor_iso(
            Some("2099-01-01T00:00:00Z"),
            None,
            None,
            Some(reupgrade_ms),
            true,
            false,
            now_ms,
        );
        assert_eq!(clean_src, Some(SubscriptionAnchorSource::InferredFallback));
        assert!(clean_anchor.is_some());

        // 红队负例 R4-P1-1：复购(12-06)后做了云端核验(12-07)，但云端响应缺失新周期 subscription_created_at，
        // 报告中的 subscription_age_days 与 subscription_renew_label 仍必须同步采用 12-06（绝不出现 50天 + ~01-06 分裂）
        let mut local_post_reup_verified = local_scan::LocalAccountAudit {
            scanned_at_ms: now_ms,
            ..Default::default()
        };
        local_post_reup_verified.claude_json.exists = true;
        local_post_reup_verified.claude_json.org_uuid_prefix8 = Some("a4722ea6".into());
        local_post_reup_verified.claude_json.subscription_created_at =
            Some("2026-10-18T00:34:53Z".into());
        local_post_reup_verified.claude_json.subscription_age_days = Some(50);
        local_post_reup_verified.claude_json.subscription_age_hours = Some(1213);
        local_post_reup_verified.desktop.latest_active_org_prefix = Some("a4722ea6".into());
        local_post_reup_verified.desktop.org_id_prefixes = vec!["a4722ea6".into()];
        local_post_reup_verified.desktop.detected_plan = Some("Pro".into());
        local_post_reup_verified.desktop.inferred_paid_upgrade_at_ms = Some(reupgrade_ms);
        local_post_reup_verified.desktop.inferred_upgrade_org_prefix8 = Some("a4722ea6".into());
        let post_reup_cloud_cache = ProfileCloudCache {
            profile_id: "default".into(),
            bound_workspace_geo: Some("US".into()),
            bound_org_prefix8: Some("a4722ea6".into()),
            verify_count: 2,
            last_verified_at_ms: Some(now_ms - 60_000),
            last_snapshot: Some(make_snap(
                now_ms - 60_000,
                "2026-12-07T14:06:00Z",
                "Pro",
                None,
            )),
        };
        let rep_post_reup = build_account_audit_report_with_known(
            local_post_reup_verified,
            Some(&post_reup_cloud_cache),
            &runtime,
            &known_map,
        );
        assert_eq!(rep_post_reup.subscription_age_days, Some(1));
        assert_eq!(rep_post_reup.subscription_renew_label, "周期见 App Store");

        // 安全红队 P0-6 + R4-P0-1 + R5-P0-1：sk 云端核验路由前置门禁 + 严格 Fail-Closed 嵌套策略组递归展开
        let mut nested_proxies = HashMap::new();
        nested_proxies.insert("GLOBAL".into(), serde_json::json!({ "now": "🚀 节点选择" }));
        nested_proxies.insert("🚀 节点选择".into(), serde_json::json!({ "now": "深港IEPL 01" }));
        nested_proxies.insert("Claude-Fixed".into(), serde_json::json!({ "now": "子组A" }));
        nested_proxies.insert("子组A".into(), serde_json::json!({ "now": "🇺🇸美国1" }));
        let g_term = crate::mihomo::resolve_terminal_proxy_node(&nested_proxies, "GLOBAL");
        let cf_term = crate::mihomo::resolve_terminal_proxy_node(&nested_proxies, "Claude-Fixed");
        assert_eq!(g_term.as_deref(), Some("深港IEPL 01"));
        assert_eq!(cf_term.as_deref(), Some("🇺🇸美国1"));

        assert!(validate_clash_route_for_cloud_sk_probe("direct", None, Some("🇺🇸美国1"), Some("Claude-Fixed")).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("global", g_term.as_deref(), cf_term.as_deref(), None).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("global", Some("DIRECT"), cf_term.as_deref(), None).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("global", Some("COMPATIBLE"), cf_term.as_deref(), None).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, cf_term.as_deref(), None).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, cf_term.as_deref(), Some("PROXY")).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, Some("COMPATIBLE"), Some("Claude-Fixed")).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, Some("PASS"), Some("Claude-Fixed")).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, Some("REJECT-DROP"), Some("Claude-Fixed")).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, Some("深港IEPL 01"), Some("Claude-Fixed")).is_err());
        assert!(validate_clash_route_for_cloud_sk_probe("rule", None, cf_term.as_deref(), Some("Claude-Fixed")).is_ok());
    }

    #[test]
    fn local_ban_latch_persists_across_log_deletion_until_auth_cleanup_and_orphan_sessions_warn() {
        let dir = tempdir().unwrap();
        let cache_path = dir.path().join("account-audit-cache.json");

        // 1. 本地首次扫到实锤 account_banned_hits > 0
        let mut local_banned = LocalAccountAudit {
            scanned_at_ms: 1_795_700_000_000,
            ..Default::default()
        };
        local_banned.desktop.latest_active_org_prefix = Some("deadbeef".into());
        local_banned.desktop.org_id_prefixes = vec!["deadbeef".into()];
        local_banned.desktop.account_banned_hits = 2;

        let loaded1 = load_profile_cloud_cache_for_local(&cache_path, "default", &local_banned);
        assert!(is_cache_ban_latched(loaded1.as_ref()));

        // 2. 用户仅删了 .log（account_banned_hits 变 0），但未清登录凭证（org deadbeef 仍在）：评分必须继续锁死 <= 15！
        let mut local_logs_deleted = LocalAccountAudit {
            scanned_at_ms: 1_795_700_060_000,
            ..Default::default()
        };
        local_logs_deleted.desktop.latest_active_org_prefix = Some("deadbeef".into());
        local_logs_deleted.desktop.org_id_prefixes = vec!["deadbeef".into()];
        local_logs_deleted.desktop.account_banned_hits = 0;

        let loaded2 =
            load_profile_cloud_cache_for_local(&cache_path, "default", &local_logs_deleted);
        let rt = RuntimeGuardContext {
            clash_online: true,
            clash_port: 7890,
            tun_online: true,
            group_rules_ok: true,
            fake_ip_dns_ok: true,
            auto_kill_switch_enabled: true,
            exit_country: Some("US".into()),
            ..Default::default()
        };
        let rep_latched = build_account_audit_report_with_known(
            local_logs_deleted.clone(),
            loaded2.as_ref(),
            &rt,
            &HashMap::new(),
        );
        assert!(
            rep_latched.score_result.score <= 15,
            "仅删 .log 未洗登录态绝不可洗白回 76 分: got {}",
            rep_latched.score_result.score
        );
        assert_eq!(
            rep_latched.topology.hygiene_state,
            AccountHygieneState::HighRiskBanContamination
        );

        // 3. 执行登录态清理 invalidate_profile_cloud_cache 后，锁存解除
        invalidate_profile_cloud_cache(&cache_path, "default");
        let loaded3 =
            load_profile_cloud_cache_for_local(&cache_path, "default", &local_logs_deleted);
        assert!(loaded3.is_none());

        // 4. 登录态已空但残留孤儿会话目录时，严禁误报 CleanEmpty
        let mut local_orphan = LocalAccountAudit {
            scanned_at_ms: 1_795_700_120_000,
            ..Default::default()
        };
        local_orphan.desktop.session_dir_org_prefixes = vec!["deadbeef".into()];
        let topo_orphan = evaluate_account_topology(&local_orphan, &[], 0, &HashMap::new());
        assert_eq!(
            topo_orphan.hygiene_state,
            AccountHygieneState::SingleSurfaceStaleOrPolluted
        );
    }

    #[test]
    fn orca_usage_without_or_mismatched_org_prefix8_never_pollutes_primary_quota() {
        let now_ms = 1_797_290_000_000i64;
        let make_local = |org: Option<&str>| {
            let mut local = LocalAccountAudit { scanned_at_ms: now_ms, ..Default::default() };
            local.orca_usage = Some(local_scan::CachedUsageSummary {
                fetched_at_ms: Some(now_ms - 60_000),
                org_prefix8: org.map(str::to_string),
                five_hour_pct: Some(28.0),
                seven_day_pct: Some(45.0),
                ..Default::default()
            });
            local
        };

        // 1. 缺失 org_prefix8：即使无跨端冲突且有/无主号 org，绝不混入
        let q_untagged = build_quota_summary(&make_local(None), None, None, false, now_ms, true, false, Some("a4722ea6"));
        assert_eq!(q_untagged.five_hour_pct, None);
        assert_eq!(q_untagged.source_label, "暂无");
        let q_untagged_no_active = build_quota_summary(&make_local(Some("   ")), None, None, false, now_ms, true, false, None);
        assert_eq!(q_untagged_no_active.five_hour_pct, None);

        // 2. org_prefix8 不匹配主号：严格拒绝
        let q_mismatch = build_quota_summary(&make_local(Some("bbbb2222")), None, None, false, now_ms, true, false, Some("a4722ea6"));
        assert_eq!(q_mismatch.five_hour_pct, None);
        assert_eq!(q_mismatch.source_label, "暂无");

        // 3. org_prefix8 精确匹配（忽略大小写）：正常采纳
        let q_match = build_quota_summary(&make_local(Some("A4722EA6")), None, None, false, now_ms, true, false, Some("a4722ea6"));
        assert_eq!(q_match.five_hour_pct, Some(28));
        assert_eq!(q_match.seven_day_pct, Some(45));
        assert_eq!(q_match.source_label, "Orca 会话");
    }
}

#[cfg(test)]
#[path = "fix03_tests.rs"]
mod fix03_tests;
