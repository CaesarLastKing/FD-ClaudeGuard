//! 故障挂起账本（`pending-incidents.json`）与用户修复/发版升级配对恢复回执模块（DIAG-02）
//!
//! 零 D1 迁移闭环设计：
//! 1. 全程受 `AppConfig::telemetry_tool_diag_enabled` 开关控制（关闭时零记账、零读盘、零外发）；
//! 2. 仅当监控白名单内的 L2 故障事件经 HTTP 2xx 成功落库后，才登记至 `~/.fd-claude-guard/pending-incidents.json`
//!    （上限 20 条，超 7 天自动过期，走 `atomic_write_text_safe` 原子替换）；
//! 3. 当对应项在后续单项修复（`auto_fix`）、一键修复（`one_click_fix`）、手动预检（`manual_preflight`）、
//!    后台自动预检（`background_preflight`）或**严格跨版本升级后的预检**（`current_version > last_failed_version` → `version_upgrade`）中恢复为 `Ok` 时，
//!    冻结恢复快照并产出幂等事件 `event_type = "fix_incident_resolved"`（`client_event_id = "resolved:<incident_id>"`）；
//! 4. 恢复回执走独立的每日配额（10 条 / 5 批），HTTP 2xx 成功后立即从账本移除，断网则保留待发态下次补传。

use crate::config::AppConfig;
use crate::state::{CheckStatus, PreflightReport};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// 本地挂起事故账本最多保留条数
pub const MAX_PENDING_INCIDENTS: usize = 20;
/// 未恢复或未送达事故账单过期秒数（7 天）
pub const INCIDENT_EXPIRY_SECS: i64 = 7 * 86_400;

/// 受监控并支持配对恢复回执的检测/子系统 `tag` 白名单
pub const MONITORED_INCIDENT_TAGS: &[&str] = &[
    "node_proxy",
    "node_dns",
    "node_tun",
    "node_group",
    "node_geo",
    "sys_ipv6",
    "sys_env",
    "claude_endpoint",
    "claude_tel",
    "node_lock",
];

/// 触发恢复核验的入口来源（严格区分用户主动触发与后台定时/冷启动/唤醒自动巡检）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionTriggerSource {
    AutoFix,
    OneClickFix,
    ManualPreflight,
    BackgroundPreflight,
}

impl ResolutionTriggerSource {
    pub fn is_preflight(self) -> bool {
        matches!(self, Self::ManualPreflight | Self::BackgroundPreflight)
    }
}

/// 首次观测到恢复 `Ok` 时冻结的恢复快照（断网重试期间保持幂等不变）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedIncidentSnapshot {
    pub resolved_by: String,
    pub resolved_version: String,
    pub resolved_at_unix: i64,
    pub elapsed_secs: i64,
}

/// 单条未结（或待补传恢复回执）的故障账单
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingIncidentEntry {
    pub incident_id: String,
    pub tag: String,
    pub failed_client_event_id: String,
    #[serde(default)]
    pub failed_client_event_ids: Vec<String>,
    pub failed_event_type: String,
    pub first_failed_at_unix: i64,
    pub last_failed_at_unix: i64,
    pub first_failed_version: String,
    pub last_failed_version: String,
    pub attempts: u32,
    #[serde(default)]
    pub resolved_pending: Option<ResolvedIncidentSnapshot>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingIncidentLedger {
    pub entries: Vec<PendingIncidentEntry>,
}

static LEDGER_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn ledger_lock() -> &'static Mutex<()> {
    LEDGER_IO_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn default_incidents_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".fd-claude-guard").join("pending-incidents.json"))
}

pub fn is_monitored_incident_tag(tag: &str) -> bool {
    MONITORED_INCIDENT_TAGS.contains(&tag.trim())
}

pub fn is_resolution_telemetry_event(ev: &Value) -> bool {
    ev.get("event_type").and_then(Value::as_str) == Some("fix_incident_resolved")
}

pub fn load_ledger_from(path: &Path) -> PendingIncidentLedger {
    let Ok(raw) = fs::read_to_string(path) else {
        return PendingIncidentLedger::default();
    };
    serde_json::from_str::<PendingIncidentLedger>(raw.trim_start_matches('\u{feff}'))
        .unwrap_or_else(|e| {
            crate::cmd_obs::note(
                "telemetry",
                "load_pending_incidents",
                "parse_error",
                &format!("事故账本解析失败，已重置: line {} col {}", e.line(), e.column()),
            );
            PendingIncidentLedger::default()
        })
}

pub fn save_ledger_to(path: &Path, ledger: &PendingIncidentLedger) {
    if let Ok(text) = serde_json::to_string_pretty(ledger) {
        crate::cmd_obs::swallow(
            "telemetry",
            "save_pending_incidents",
            "atomic_write",
            crate::config::atomic_write_text_safe(path, &text, "保存故障恢复账本失败"),
        );
    }
}

fn prune_expired_and_cap(ledger: &mut PendingIncidentLedger, now_unix: i64) -> bool {
    let before = ledger.entries.len();
    ledger.entries.retain(|e| {
        let ref_ts = e
            .resolved_pending
            .as_ref()
            .map(|r| r.resolved_at_unix.max(e.last_failed_at_unix))
            .unwrap_or(e.last_failed_at_unix);
        now_unix.saturating_sub(ref_ts) <= INCIDENT_EXPIRY_SECS
            && !e.tag.trim().is_empty()
            && !e.incident_id.trim().is_empty()
    });
    if ledger.entries.len() > MAX_PENDING_INCIDENTS {
        // 优先保留未结活跃故障（resolved_pending == None），同类内按最新活跃时间降序保留
        ledger.entries.sort_by_key(|e| {
            let ref_ts = e
                .resolved_pending
                .as_ref()
                .map(|r| r.resolved_at_unix.max(e.last_failed_at_unix))
                .unwrap_or(e.last_failed_at_unix);
            (e.resolved_pending.is_some(), std::cmp::Reverse(ref_ts))
        });
        ledger.entries.truncate(MAX_PENDING_INCIDENTS);
    }
    ledger.entries.len() != before
}

fn stable_cid_hash8(cid: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in cid.as_bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

fn allocate_unique_incident_id(
    entries: &[PendingIncidentEntry],
    tag: &str,
    now_unix: i64,
    cid: &str,
) -> String {
    let h8 = stable_cid_hash8(cid);
    let base = format!("inc:{tag}:{now_unix}:{h8}");
    if !entries.iter().any(|e| e.incident_id == base) {
        return base;
    }
    let mut seq = 2u32;
    loop {
        let cand = format!("inc:{tag}:{now_unix}:{h8}:{seq}");
        if !entries.iter().any(|e| e.incident_id == cand) {
            return cand;
        }
        seq = seq.saturating_add(1);
    }
}

/// 纯函数：将本批已通过 HTTP 2xx 上报成功的 L2 故障事件登记入账本。
/// 允许同 `tag` 的历史已冻结待发恢复回执（`resolved_pending.is_some()`）与最多 1 条新未结故障（`resolved_pending.is_none()`）共存。
pub fn register_reported_failures_in_ledger(
    ledger: &mut PendingIncidentLedger,
    sent_events: &[Value],
    current_version: &str,
    now_unix: i64,
) -> bool {
    let mut dirty = prune_expired_and_cap(ledger, now_unix);
    for ev in sent_events {
        if ev.get("category").and_then(Value::as_str) != Some("tool_diag") {
            continue;
        }
        let event_type = ev.get("event_type").and_then(Value::as_str).unwrap_or("");
        if event_type.is_empty() || event_type == "fix_incident_resolved" {
            continue;
        }
        let tag = ev.get("tag").and_then(Value::as_str).unwrap_or("").trim();
        if !is_monitored_incident_tag(tag) {
            continue;
        }
        let cid = ev
            .get("client_event_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if cid.is_empty() {
            continue;
        }
        if let Some(existing) = ledger
            .entries
            .iter_mut()
            .find(|e| e.tag == tag && e.resolved_pending.is_none())
        {
            existing.attempts = existing.attempts.saturating_add(1);
            existing.last_failed_at_unix = now_unix;
            existing.last_failed_version = current_version.to_string();
            if existing.failed_client_event_ids.is_empty()
                && !existing.failed_client_event_id.is_empty()
            {
                existing
                    .failed_client_event_ids
                    .push(existing.failed_client_event_id.clone());
            }
            if !existing.failed_client_event_ids.iter().any(|x| x == cid) {
                existing.failed_client_event_ids.push(cid.to_string());
                if existing.failed_client_event_ids.len() > 10 {
                    let drop_n = existing.failed_client_event_ids.len() - 10;
                    existing.failed_client_event_ids.drain(0..drop_n);
                }
            }
            existing.failed_client_event_id = cid.to_string();
            existing.failed_event_type = event_type.to_string();
            dirty = true;
        } else {
            let incident_id = allocate_unique_incident_id(&ledger.entries, tag, now_unix, cid);
            ledger.entries.push(PendingIncidentEntry {
                incident_id,
                tag: tag.to_string(),
                failed_client_event_id: cid.to_string(),
                failed_client_event_ids: vec![cid.to_string()],
                failed_event_type: event_type.to_string(),
                first_failed_at_unix: now_unix,
                last_failed_at_unix: now_unix,
                first_failed_version: current_version.to_string(),
                last_failed_version: current_version.to_string(),
                attempts: 1,
                resolved_pending: None,
            });
            dirty = true;
        }
    }
    if dirty {
        prune_expired_and_cap(ledger, now_unix);
    }
    dirty
}

struct ParsedSemver<'a> {
    core: (u64, u64, u64),
    pre: Option<&'a str>,
}

fn parse_semver_for_cmp(raw: &str) -> Option<ParsedSemver<'_>> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('+')
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedSemver {
        core: (major, minor, patch),
        pre: pre.filter(|s| !s.is_empty()),
    })
}

fn cmp_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// 严格按 SemVer 顺序判定 `current_version > last_failed_version`（版本回退/降级绝不误标为升级）
pub fn is_strict_semver_upgrade(last_failed_version: &str, current_version: &str) -> bool {
    let (Some(prev), Some(curr)) = (
        parse_semver_for_cmp(last_failed_version),
        parse_semver_for_cmp(current_version),
    ) else {
        return false;
    };
    match curr.core.cmp(&prev.core) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (prev.pre, curr.pre) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => false,
            (Some(pa), Some(pb)) => cmp_prerelease(pb, pa) == std::cmp::Ordering::Greater,
        },
    }
}

/// 纯函数：根据触发来源与严格 SemVer 升级对比推导 5 类精确 `resolved_by` 归因
pub fn determine_resolved_by(
    source: ResolutionTriggerSource,
    last_failed_version: &str,
    current_version: &str,
) -> &'static str {
    if source.is_preflight() && is_strict_semver_upgrade(last_failed_version, current_version) {
        return "version_upgrade";
    }
    match source {
        ResolutionTriggerSource::AutoFix => "auto_fix",
        ResolutionTriggerSource::OneClickFix => "one_click_fix",
        ResolutionTriggerSource::ManualPreflight => "manual_preflight",
        ResolutionTriggerSource::BackgroundPreflight => "background_preflight",
    }
}

/// 纯函数：由已冻结恢复快照的账单条目构造幂等 `fix_incident_resolved` 事件
pub fn build_fix_incident_resolved_event(entry: &PendingIncidentEntry) -> Option<Value> {
    let res = entry.resolved_pending.as_ref()?;
    let sig = format!(
        "resolved_by={} from={} to={} attempts={} elapsed={}s",
        res.resolved_by,
        entry.last_failed_version,
        res.resolved_version,
        entry.attempts,
        res.elapsed_secs
    );
    Some(json!({
        "category": "tool_diag",
        "event_type": "fix_incident_resolved",
        "level": "info",
        "tag": entry.tag,
        "signature": sig,
        "repeat_count": 1,
        "pre_ban_factors": [],
        "env": {
            "incidentId": entry.incident_id,
            "failedClientEventId": entry.failed_client_event_id,
            "failedClientEventIds": if entry.failed_client_event_ids.is_empty() {
                vec![entry.failed_client_event_id.clone()]
            } else {
                entry.failed_client_event_ids.clone()
            },
            "firstFailedAtUnix": entry.first_failed_at_unix,
            "failedEventType": entry.failed_event_type,
            "resolvedBy": res.resolved_by,
            "firstFailedVersion": entry.first_failed_version,
            "lastFailedVersion": entry.last_failed_version,
            "resolvedVersion": res.resolved_version,
            "resolvedAtUnix": res.resolved_at_unix,
            "attempts": entry.attempts,
            "elapsedSecs": res.elapsed_secs,
        },
        "client_event_id": format!("resolved:{}", entry.incident_id),
    }))
}

pub fn is_tag_resolved_in_report(
    tag: &str,
    report: &PreflightReport,
    locked_node: Option<&str>,
    current_node: &str,
) -> bool {
    if tag == "node_lock" {
        let group_ok = report
            .items
            .iter()
            .any(|i| i.id == "node_group" && i.status == CheckStatus::Ok);
        let geo_ok = report
            .items
            .iter()
            .any(|i| i.id == "node_geo" && i.status == CheckStatus::Ok);
        let aligned_to_lock = match locked_node.map(str::trim).filter(|s| !s.is_empty()) {
            Some(locked) => !current_node.trim().is_empty() && current_node.trim() == locked,
            None => true,
        };
        return group_ok && geo_ok && aligned_to_lock;
    }
    report
        .items
        .iter()
        .any(|i| i.id == tag && i.status == CheckStatus::Ok)
}

/// 纯函数：结合最新预检结果扫描账本，将刚变为 `Ok` 的未结账单冻结为 `resolved_pending`，并返回全部待发送的恢复回执事件列表
pub fn evaluate_resolutions_in_ledger_with<F>(
    ledger: &mut PendingIncidentLedger,
    is_tag_ok: F,
    source: ResolutionTriggerSource,
    current_version: &str,
    now_unix: i64,
) -> (bool, Vec<Value>)
where
    F: Fn(&str) -> bool,
{
    let mut dirty = prune_expired_and_cap(ledger, now_unix);
    let mut events = Vec::new();
    for entry in &mut ledger.entries {
        if entry.resolved_pending.is_none() && is_tag_ok(&entry.tag) {
            let resolved_by =
                determine_resolved_by(source, &entry.last_failed_version, current_version);
            let elapsed_secs = now_unix.saturating_sub(entry.first_failed_at_unix).max(0);
            entry.resolved_pending = Some(ResolvedIncidentSnapshot {
                resolved_by: resolved_by.to_string(),
                resolved_version: current_version.to_string(),
                resolved_at_unix: now_unix,
                elapsed_secs,
            });
            dirty = true;
        }
        if let Some(ev) = build_fix_incident_resolved_event(entry) {
            events.push(ev);
        }
    }
    (dirty, events)
}

/// 纯函数：HTTP 2xx 成功后，按 `incident_id` 精确将已送达的已冻结 `fix_incident_resolved` 条目从账本销账移除
pub fn remove_delivered_resolutions_from_ledger(
    ledger: &mut PendingIncidentLedger,
    sent_events: &[Value],
) -> bool {
    let mut delivered_ids: Vec<String> = Vec::new();
    for ev in sent_events {
        if !is_resolution_telemetry_event(ev) {
            continue;
        }
        if let Some(cid) = ev.get("client_event_id").and_then(Value::as_str) {
            if let Some(inc_id) = cid.trim().strip_prefix("resolved:") {
                delivered_ids.push(inc_id.to_string());
            }
        }
    }
    if delivered_ids.is_empty() {
        return false;
    }
    let before = ledger.entries.len();
    ledger.entries.retain(|e| {
        !(e.resolved_pending.is_some() && delivered_ids.iter().any(|d| d == &e.incident_id))
    });
    ledger.entries.len() != before
}

/// 纯函数：与生产 `sync_ledger_after_batch_2xx` 完全同序执行「先销账已送达恢复回执 → 再登记本批送达新故障」
pub fn sync_ledger_entries_after_batch_2xx(
    ledger: &mut PendingIncidentLedger,
    sent_events: &[Value],
    current_version: &str,
    now_unix: i64,
) -> bool {
    let d1 = remove_delivered_resolutions_from_ledger(ledger, sent_events);
    let d2 = register_reported_failures_in_ledger(ledger, sent_events, current_version, now_unix);
    d1 || d2
}

/// 生产入口：HTTP 2xx 成功后同步更新磁盘 `pending-incidents.json`（先销账已送达恢复回执 & 再登记新故障）
pub fn sync_ledger_after_batch_2xx(
    tool_diag_enabled: bool,
    sent_events: &[Value],
    now_unix: i64,
) {
    if !tool_diag_enabled {
        return;
    }
    let Some(path) = default_incidents_path() else {
        return;
    };
    let Ok(_guard) = ledger_lock().lock() else {
        return;
    };
    let mut ledger = load_ledger_from(&path);
    if sync_ledger_entries_after_batch_2xx(
        &mut ledger,
        sent_events,
        env!("CARGO_PKG_VERSION"),
        now_unix,
    ) {
        save_ledger_to(&path, &ledger);
    }
}

/// 生产入口：预检或修复完成后检查磁盘账本是否有监控项恢复为 `Ok`，返回待上报的 `fix_incident_resolved` 事件
pub fn collect_resolved_incident_events_on_report(
    cfg: &AppConfig,
    report: &PreflightReport,
    current_node: &str,
    source: ResolutionTriggerSource,
    now_unix: i64,
) -> Vec<Value> {
    if !cfg.telemetry_tool_diag_enabled {
        return Vec::new();
    }
    let Some(path) = default_incidents_path() else {
        return Vec::new();
    };
    if !path.exists() {
        return Vec::new();
    }
    let Ok(_guard) = ledger_lock().lock() else {
        return Vec::new();
    };
    let mut ledger = load_ledger_from(&path);
    if ledger.entries.is_empty() {
        return Vec::new();
    }
    let locked_opt = cfg.locked_node_for_ip.as_deref();
    let (dirty, events) = evaluate_resolutions_in_ledger_with(
        &mut ledger,
        |tag| is_tag_resolved_in_report(tag, report, locked_opt, current_node),
        source,
        env!("CARGO_PKG_VERSION"),
        now_unix,
    );
    if dirty {
        save_ledger_to(&path, &ledger);
    }
    events
}

/// 生产入口：当单项子系统（如 `node_lock` 后台对账切回成功）独立恢复时，检查并产出对应的 `fix_incident_resolved` 事件
pub fn collect_resolved_incident_for_single_tag(
    cfg: &AppConfig,
    resolved_tag: &str,
    source: ResolutionTriggerSource,
    now_unix: i64,
) -> Vec<Value> {
    if !cfg.telemetry_tool_diag_enabled {
        return Vec::new();
    }
    let Some(path) = default_incidents_path() else {
        return Vec::new();
    };
    if !path.exists() {
        return Vec::new();
    }
    let Ok(_guard) = ledger_lock().lock() else {
        return Vec::new();
    };
    let mut ledger = load_ledger_from(&path);
    if !ledger.entries.iter().any(|e| e.tag == resolved_tag) {
        return Vec::new();
    }
    let (dirty, all_events) = evaluate_resolutions_in_ledger_with(
        &mut ledger,
        |t| t == resolved_tag,
        source,
        env!("CARGO_PKG_VERSION"),
        now_unix,
    );
    if dirty {
        save_ledger_to(&path, &ledger);
    }
    all_events
        .into_iter()
        .filter(|ev| ev.get("tag").and_then(Value::as_str) == Some(resolved_tag))
        .collect()
}

#[cfg(test)]
#[path = "incidents_tests.rs"]
mod tests;
