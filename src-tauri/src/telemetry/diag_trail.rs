//! L2 工具诊断黑匣子尾迹（`diagTrail`）、精简运行快照（`runtimeSnap`）与 3KB 硬门禁模块（DIAG-01）
//!
//! 设计契约：
//! 1. 仅在 `telemetry_tool_diag_enabled == true` 且触发真实 L2 工具故障事件时按需采集；
//! 2. `collect_recent_diag_trail` 仅提取故障前 60 秒内最近 10 条结构化运行日志的白名单键：
//!    `{ ts, level, module, event, reason, durationMs, msg }`（优先 `ERROR`/`WARN` 及探针失败事件）；
//! 3. `msg` 强制先执行私有节点名掩码（`redact_proxy_node_name_in_telemetry`），再走 `sanitize_for_telemetry` 并截断至 120 字符；
//! 4. 整条 `event_json` 序列化体积硬控 `<= 3072` 字节，超限时自动从最旧的 `diagTrail` 条目起逐条裁剪直至达标。

use crate::maintenance::{sanitize_for_telemetry, sanitize_json_value_for_telemetry};
use crate::state::{CheckPart, CheckStatus, GuardSnapshot, PreflightReport};
use crate::telemetry::redact_proxy_node_name_in_telemetry;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// 单条 L2 遥测事件序列化后的最大字节预算（3 KiB 硬门禁）
pub const MAX_TELEMETRY_EVENT_JSON_BYTES: usize = 3072;
/// 黑匣子尾迹回溯时间窗口（60 秒）
const DIAG_TRAIL_WINDOW_SECS: i64 = 60;
/// 单次最多附带的尾迹条数
const DIAG_TRAIL_MAX_ITEMS: usize = 10;

/// 判断该 `event_type` 是否属于需要挂载 `diagTrail` 与 `runtimeSnap` 的 L2 工具故障事件
pub fn is_tool_failure_event_needing_trail(ev: &Value) -> bool {
    let cat = ev.get("category").and_then(Value::as_str).unwrap_or("");
    if cat != "tool_diag" {
        return false;
    }
    let et = ev.get("event_type").and_then(Value::as_str).unwrap_or("");
    if et.is_empty() || et == "fix_incident_resolved" {
        return false;
    }
    // 唤醒正常恢复的 info 事件无需附带故障尾迹，仅非正常/熔断退出或故障事件挂载
    if et == "wake_preblock_exit" {
        let lvl = ev.get("level").and_then(Value::as_str).unwrap_or("info");
        return lvl != "info";
    }
    true
}

fn is_high_priority_log_record(level: &str, event: &str) -> bool {
    if matches!(level, "ERROR" | "WARN") {
        return true;
    }
    let ev_low = event.to_ascii_lowercase();
    ev_low.contains("fail")
        || ev_low.contains("timeout")
        || ev_low.contains("reject")
        || ev_low.contains("block")
        || ev_low.contains("error")
        || ev_low.contains("killswitch")
        || ev_low.contains("probe")
}

/// 日志 `meta` 中承载节点原名的字段（切换前的旧节点只能从这里得知）
const LOG_META_NODE_KEYS: [&str; 8] = [
    "node",
    "snapshotNode",
    "liveNode",
    "prevLiveNode",
    "prevNode",
    "curNode",
    "newNode",
    "currentNode",
];

/// 汇总待掩码节点名为 `(原名, 标签)`，长名在前。仅当前节点可标注当前地区；
/// 锁定节点与日志旧节点地区未知，统一标 `XX`。空串/过短名/协议保留词沿用通用掩码的跳过规则。
fn build_node_mask_table(
    logs: &[Value],
    current_node: &str,
    locked_node: Option<&str>,
    region_code: &str,
) -> Vec<(String, String)> {
    let current = current_node.trim();
    let from_meta = logs
        .iter()
        .filter_map(|obj| obj.get("meta"))
        .flat_map(|meta| LOG_META_NODE_KEYS.iter().filter_map(|k| meta.get(*k).and_then(Value::as_str)));
    let mut table: Vec<(String, String)> = Vec::new();
    for name in [current].into_iter().chain(locked_node).chain(from_meta).map(str::trim) {
        if name.is_empty() || table.iter().any(|(n, _)| n == name) {
            continue;
        }
        let region = if name == current { region_code } else { "XX" };
        let tag = redact_proxy_node_name_in_telemetry(name, name, region);
        if tag != name {
            table.push((name.to_string(), tag));
        }
    }
    table.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    table
}

/// 历史日志可能只有正文，且节点名可带空格、引号或分隔符。遇到节点槽位
/// 只保留前缀，不猜测名字终点，避免泄露后续节点、代理链和错误回显。
fn trim_node_payload(text: &str) -> String {
    let markers = [
        "node=", "snapshot=", "prev=", "chain=", "节点「", "切换离「", "由「", "已从「",
        "锁定值已跟随更新为「", "Claude-Fixed 从「", "Claude-Fixed 被外部改为「",
        "Claude-Fixed 当前为「", "Claude-Fixed 终端节点不合规:", "切节点读回核验未通过",
        "切换策略组 ", "未命中预期节点 ", "实际走 ",
    ];
    let mut end = markers
        .iter()
        .filter_map(|marker| text.find(marker).map(|i| i + marker.len()))
        .min();
    // 词边界匹配 live=（避免误截 alive=true）
    let mut search_from = 0;
    while let Some(rel) = text[search_from..].find("live=") {
        let idx = search_from + rel;
        let prev_ok = text[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if prev_ok {
            let candidate = idx + "live=".len();
            end = Some(end.map_or(candidate, |cur| cur.min(candidate)));
            break;
        }
        search_from = idx + "live=".len();
    }
    match end {
        Some(i) => format!("{}[NODE]", &text[..i]),
        None => text.to_owned(),
    }
}

/// 单遍最长匹配替换：节点名互为子串时长名优先，且已生成的标签不会被二次替换
fn mask_diag_text_nodes(raw: &str, table: &[(String, String)]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(ch) = rest.chars().next() {
        if let Some((name, tag)) = table.iter().find(|(name, _)| rest.starts_with(name.as_str())) {
            out.push_str(tag);
            rest = &rest[name.len()..];
        } else {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

/// 从指定运行日志目录采集 `now_utc` 前 60 秒内最近 10 条白名单强脱敏记录（供离线单测与生产共用）
pub fn collect_recent_diag_trail_in(
    log_dir: &Path,
    now_utc: DateTime<Utc>,
    current_node: &str,
    region_code: &str,
) -> Vec<Value> {
    collect_recent_diag_trail_in_with_locked(log_dir, now_utc, current_node, None, region_code)
}

pub fn collect_recent_diag_trail_in_with_locked(
    log_dir: &Path,
    now_utc: DateTime<Utc>,
    current_node: &str,
    locked_node: Option<&str>,
    region_code: &str,
) -> Vec<Value> {
    let raw_lines = crate::logger::read_recent_logs_in(log_dir, 120);
    collect_recent_diag_trail_from_lines_with_locked(
        &raw_lines,
        now_utc,
        current_node,
        locked_node,
        region_code,
    )
}

/// 纯函数：从 JSONL 行切片筛选 60s 窗口内最近 10 条白名单记录（优先 ERROR/WARN 与探针失败事件）
pub fn collect_recent_diag_trail_from_lines(
    raw_lines: &[String],
    now_utc: DateTime<Utc>,
    current_node: &str,
    region_code: &str,
) -> Vec<Value> {
    collect_recent_diag_trail_from_lines_with_locked(
        raw_lines,
        now_utc,
        current_node,
        None,
        region_code,
    )
}

pub fn collect_recent_diag_trail_from_lines_with_locked(
    raw_lines: &[String],
    now_utc: DateTime<Utc>,
    current_node: &str,
    locked_node: Option<&str>,
    region_code: &str,
) -> Vec<Value> {
    let now_ms = now_utc.timestamp_millis();
    let min_ms = now_ms - DIAG_TRAIL_WINDOW_SECS * 1000;
    let max_ms = now_ms + 10_000; // 容忍 10s 内微小墙钟抖动

    let mut parsed_window: Vec<(usize, bool, Value)> = Vec::new();
    // 非 JSON 行直接丢弃；节点名须从全部已读日志（含时间窗外）收集
    let logs: Vec<Value> = raw_lines.iter().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let node_table = build_node_mask_table(&logs, current_node, locked_node, region_code);
    for (idx, obj) in logs.iter().enumerate() {
        let ts_raw = obj.get("ts").and_then(Value::as_str).unwrap_or("").trim();
        let Ok(dt) = DateTime::parse_from_rfc3339(ts_raw) else {
            continue;
        };
        let ts_ms = dt.timestamp_millis();
        if ts_ms < min_ms || ts_ms > max_ms {
            continue;
        }
        let level = obj
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("INFO")
            .trim()
            .to_ascii_uppercase();
        let module: String = sanitize_for_telemetry(
            obj.get("module").and_then(Value::as_str).unwrap_or(""),
        )
        .chars()
        .take(32)
        .collect();
        let event: String = sanitize_for_telemetry(
            obj.get("event").and_then(Value::as_str).unwrap_or("log"),
        )
        .chars()
        .take(48)
        .collect();
        if event == "log_writer_recovery" {
            continue;
        }
        let reason_raw = obj
            .get("meta")
            .and_then(|m| {
                m.get("reason")
                    .or_else(|| m.get("reasonCode"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        let reason_masked = mask_diag_text_nodes(reason_raw, &node_table);
        let reason: String = sanitize_for_telemetry(&trim_node_payload(&reason_masked)).chars().take(40).collect();
        let duration_ms = obj.get("durationMs").and_then(Value::as_u64);
        let msg_raw = obj.get("message").and_then(Value::as_str).unwrap_or("");
        let msg_masked = mask_diag_text_nodes(msg_raw, &node_table);
        let msg: String = sanitize_for_telemetry(&trim_node_payload(&msg_masked)).chars().take(120).collect();

        let high_prio = is_high_priority_log_record(&level, &event);
        let entry = json!({
            "ts": dt.with_timezone(&Utc).format("%H:%M:%S%.3fZ").to_string(),
            "level": level,
            "module": module,
            "event": event,
            "reason": reason,
            "durationMs": duration_ms,
            "msg": msg,
        });
        parsed_window.push((idx, high_prio, entry));
    }

    if parsed_window.len() <= DIAG_TRAIL_MAX_ITEMS {
        return parsed_window.into_iter().map(|(_, _, v)| v).collect();
    }

    // 超过 10 条时：优先保留最新高优先级条目，剩余名额用最新普通条目补齐，最后恢复原始时序
    let mut selected_indices: Vec<usize> = parsed_window
        .iter()
        .rev()
        .filter(|(_, hi, _)| *hi)
        .take(DIAG_TRAIL_MAX_ITEMS)
        .map(|(i, _, _)| *i)
        .collect();
    if selected_indices.len() < DIAG_TRAIL_MAX_ITEMS {
        for (i, hi, _) in parsed_window.iter().rev() {
            if !*hi && !selected_indices.contains(i) {
                selected_indices.push(*i);
                if selected_indices.len() >= DIAG_TRAIL_MAX_ITEMS {
                    break;
                }
            }
        }
    }
    selected_indices.sort_unstable();
    parsed_window
        .into_iter()
        .filter(|(i, _, _)| selected_indices.contains(i))
        .map(|(_, _, v)| v)
        .collect()
}

/// 生产入口：刷新日志缓冲并从本机运行日志目录采集近 60 秒尾迹
pub fn collect_recent_diag_trail(
    now_utc: DateTime<Utc>,
    current_node: &str,
    region_code: &str,
) -> Vec<Value> {
    collect_recent_diag_trail_with_locked(now_utc, current_node, None, region_code)
}

pub fn collect_recent_diag_trail_with_locked(
    now_utc: DateTime<Utc>,
    current_node: &str,
    locked_node: Option<&str>,
    region_code: &str,
) -> Vec<Value> {
    crate::logger::flush_logger();
    collect_recent_diag_trail_in_with_locked(
        &crate::logger::guard_logs_dir(),
        now_utc,
        current_node,
        locked_node,
        region_code,
    )
}

/// 构造精简运行环境快照（严格白名单键，绝不含账号、节点明文或本机路径）
pub fn build_compact_runtime_snap(snapshot: &GuardSnapshot) -> Value {
    build_compact_runtime_snap_with_elevated(
        snapshot,
        crate::rollback::is_current_process_elevated(),
    )
}

pub fn build_compact_runtime_snap_with_elevated(
    snapshot: &GuardSnapshot,
    elevated: bool,
) -> Value {
    let clash_ver: String = sanitize_for_telemetry(&snapshot.clash_version)
        .chars()
        .take(48)
        .collect();
    json!({
        "osArch": format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        "elevated": elevated,
        "clashOnline": snapshot.clash_online,
        "clashPort": snapshot.clash_port,
        "clashVersion": clash_ver,
        "region": sanitize_for_telemetry(&snapshot.region_code).chars().take(8).collect::<String>(),
        "mustPassed": snapshot.must_passed,
        "mustTotal": snapshot.must_total,
    })
}

fn serialized_len(val: &Value) -> usize {
    serde_json::to_string(val).map(|s| s.len()).unwrap_or(usize::MAX)
}

/// 将 `diagTrail` 与 `runtimeSnap` 注入 `env`，并强制执行整条事件序列化 `<= 3072` 字节硬裁剪门禁
pub fn attach_diag_context_and_enforce_budget(
    tev: &mut Value,
    mut trail: Vec<Value>,
    runtime_snap: Value,
) {
    if !tev.get("env").is_some_and(Value::is_object) {
        if let Some(root) = tev.as_object_mut() {
            root.insert("env".into(), Value::Object(Map::new()));
        }
    }
    if let Some(env_obj) = tev.get_mut("env").and_then(Value::as_object_mut) {
        if !env_obj.contains_key("runtimeSnap") {
            env_obj.insert("runtimeSnap".into(), runtime_snap);
        }
        if !env_obj.contains_key("diagTrail") {
            env_obj.insert("diagTrail".into(), Value::Array(trail.clone()));
        } else if let Some(existing) = env_obj.get("diagTrail").and_then(Value::as_array) {
            trail = existing.clone();
        }
    }

    // 第 1 步：若超出 3072 字节，优先从最旧的 diagTrail 条目逐条移除，保留离故障最近的尾部记录
    while serialized_len(tev) > MAX_TELEMETRY_EVENT_JSON_BYTES && !trail.is_empty() {
        trail.remove(0);
        if let Some(env_obj) = tev.get_mut("env").and_then(Value::as_object_mut) {
            env_obj.insert("diagTrail".into(), Value::Array(trail.clone()));
        }
    }

    // 第 2 步：极端兜底（即使 diagTrail 为空仍超 3072B 时），裁剪长证据与签名字串
    for field in ["failedEvidence", "failedSummary"] {
        if serialized_len(tev) <= MAX_TELEMETRY_EVENT_JSON_BYTES {
            break;
        }
        if let Some(env_obj) = tev.get_mut("env").and_then(Value::as_object_mut) {
            if let Some(s) = env_obj.get(field).and_then(Value::as_str) {
                let short: String = s.chars().take(96).collect();
                env_obj.insert(field.into(), Value::String(short));
            }
        }
    }
    if serialized_len(tev) > MAX_TELEMETRY_EVENT_JSON_BYTES {
        if let Some(root) = tev.as_object_mut() {
            if let Some(sig) = root.get("signature").and_then(Value::as_str) {
                let short: String = sig.chars().take(96).collect();
                root.insert("signature".into(), Value::String(short));
            }
        }
    }

    // 第 3 步：硬预算终极兜底——若 env 中存在超大扩展字段仍使整包 > 3072B，依次剥离可选大字段直至绝对 <= 3072B
    for removable in [
        "diagTrail",
        "dnsProbe",
        "itemStatuses",
        "failedEvidence",
        "runtimeSnap",
    ] {
        if serialized_len(tev) <= MAX_TELEMETRY_EVENT_JSON_BYTES {
            break;
        }
        if let Some(env_obj) = tev.get_mut("env").and_then(Value::as_object_mut) {
            env_obj.remove(removable);
        }
    }
    if serialized_len(tev) > MAX_TELEMETRY_EVENT_JSON_BYTES {
        let mut keys: Vec<String> = tev
            .get("env")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        // 归因核心键最后裁剪：其他元数据 → actionOk → attempted → failedSummary
        keys.sort_by_key(|k| match k.as_str() {
            "failedSummary" => 3,
            "attempted" => 2,
            "actionOk" => 1,
            _ => 0,
        });
        for k in keys {
            if serialized_len(tev) <= MAX_TELEMETRY_EVENT_JSON_BYTES {
                break;
            }
            if let Some(env_obj) = tev.get_mut("env").and_then(Value::as_object_mut) {
                env_obj.remove(&k);
            }
        }
    }
}

/// 节点可达性（`node_geo`）常规网络抖动判定为持久化故障的最小持续时长（120 秒）：
/// 避免 18 秒级别的跨洋瞬态抖动误记为持久化故障并紧接着回传伪恢复回执。
pub const PERSISTENT_NODE_GEO_MIN_SPAN_SECS: i64 = 120;

/// 单个必检项的连续失败跟踪状态（次数 + 首次失败时间）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentFailState {
    pub count: u32,
    pub first_failed_unix: i64,
}

fn is_explicit_cf_block(summary: &str, evidence: &str) -> bool {
    let mut hay = format!("{summary} {evidence}").to_ascii_lowercase();
    for neg in [
        "非 cf 403",
        "非cf 403",
        "非 cf_403",
        "非cf_403",
        "非 cloudflare 403",
        "非cloudflare 403",
        "无拉黑",
        "未拉黑",
        "非拉黑",
    ] {
        hay = hay.replace(neg, "");
    }
    hay.contains("cf 403")
        || hay.contains("cf_403")
        || hay.contains("cloudflare 403")
        || hay.contains("已拉黑")
}

/// 纯函数：带持续时间窗约束的连续失败判定（生产入口）：
/// - `node_geo` 常规超时/抖动须同时满足连续失败 `>= 2` 次且距首次失败 `>= 120s` 才上报；
/// - `node_geo` 明确命中 CF 403 拉黑或其他必检配置故障保持连续 `>= 2` 次即上报。
pub fn evaluate_persistent_must_fail_with_state(
    states: &mut HashMap<String, PersistentFailState>,
    report: &PreflightReport,
    snapshot: &GuardSnapshot,
    now_utc: DateTime<Utc>,
) -> Option<Value> {
    let proxy_item_failed = report
        .items
        .iter()
        .any(|i| i.id == "node_proxy" && i.status == CheckStatus::Fail);
    // Clash 未启动离线时跳过下游级联失败，避免用户未开代理软件时产生无意义持续失败上报
    if !snapshot.clash_online || proxy_item_failed {
        states.clear();
        return None;
    }

    let now_unix = now_utc.timestamp();
    let mut status_map = Map::new();
    let mut triggered_item = None;
    for item in report.items.iter().filter(|i| i.part == CheckPart::Must) {
        let st_str = match item.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        };
        status_map.insert(item.id.clone(), Value::String(st_str.into()));
        // 跳过纯账号人工确认/本地污染清理引导项，聚焦工具与代理系统必检项
        if matches!(item.id.as_str(), "claude_ban" | "claude_acct") {
            continue;
        }
        if item.status == CheckStatus::Fail {
            let entry = states
                .entry(item.id.clone())
                .or_insert(PersistentFailState {
                    count: 0,
                    first_failed_unix: now_unix,
                });
            entry.count = entry.count.saturating_add(1);
            if now_unix < entry.first_failed_unix {
                entry.first_failed_unix = now_unix;
            }
            let span_secs = now_unix.saturating_sub(entry.first_failed_unix);
            let needs_span_guard = item.id == "node_geo"
                && !is_explicit_cf_block(&item.summary, &item.evidence);
            let span_ready = !needs_span_guard || span_secs >= PERSISTENT_NODE_GEO_MIN_SPAN_SECS;
            if entry.count >= 2 && span_ready && triggered_item.is_none() {
                triggered_item = Some((item, entry.count));
            }
        } else {
            states.remove(&item.id);
        }
    }

    let (failed_item, streak_cnt) = triggered_item?;
    let node = &snapshot.current_node;
    let region = &snapshot.region_code;
    let clean_sum: String = sanitize_for_telemetry(&redact_proxy_node_name_in_telemetry(
        &failed_item.summary,
        node,
        region,
    ))
    .chars()
    .take(180)
    .collect();
    let clean_ev: String = sanitize_for_telemetry(&redact_proxy_node_name_in_telemetry(
        &failed_item.evidence,
        node,
        region,
    ))
    .chars()
    .take(260)
    .collect();

    Some(sanitize_json_value_for_telemetry(json!({
        "category": "tool_diag",
        "event_type": "preflight_must_persistent_fail",
        "level": "warn",
        "tag": failed_item.id,
        "signature": format!("persistent_fail tag={} streak={} {}", failed_item.id, streak_cnt, clean_sum)
            .chars()
            .take(200)
            .collect::<String>(),
        "repeat_count": streak_cnt,
        "pre_ban_factors": [],
        "env": {
            "streak": streak_cnt,
            "failedSummary": clean_sum,
            "failedEvidence": clean_ev,
            "itemStatuses": Value::Object(status_map),
        },
        "client_event_id": format!("pf_persist:{}:{}", failed_item.id, now_utc.format("%Y%m%d%H")),
    })))
}

/// 纯函数（兼容旧签名）：观测单轮预检结果，更新连续失败计数表并在同一非离线必检项连续 `>= 2` 次 `Fail` 时产出 `preflight_must_persistent_fail`
pub fn evaluate_persistent_must_fail_with_streaks(
    streaks: &mut HashMap<String, u32>,
    report: &PreflightReport,
    snapshot: &GuardSnapshot,
    now_utc: DateTime<Utc>,
) -> Option<Value> {
    let now_unix = now_utc.timestamp();
    let mut states: HashMap<String, PersistentFailState> = streaks
        .iter()
        .map(|(k, &v)| {
            (
                k.clone(),
                PersistentFailState {
                    count: v,
                    first_failed_unix: now_unix - PERSISTENT_NODE_GEO_MIN_SPAN_SECS,
                },
            )
        })
        .collect();
    let out = evaluate_persistent_must_fail_with_state(&mut states, report, snapshot, now_utc);
    streaks.clear();
    for (k, st) in states {
        streaks.insert(k, st.count);
    }
    out
}

/// 进程级全局连续失败检测入口（带 `node_geo` 120 秒瞬态抖动防误报窗口）
pub fn observe_preflight_for_persistent_fail(
    report: &PreflightReport,
    snapshot: &GuardSnapshot,
    now_utc: DateTime<Utc>,
) -> Option<Value> {
    static STATES: OnceLock<Mutex<HashMap<String, PersistentFailState>>> = OnceLock::new();
    let mutex = STATES.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = mutex.lock() else {
        return None;
    };
    evaluate_persistent_must_fail_with_state(&mut guard, report, snapshot, now_utc)
}

/// 构造节点锁定恢复失败 L2 诊断事件（`node_lock_restore_failed`）
pub fn build_node_lock_restore_failed_event(
    drifted_node: &str,
    target_locked_node: &str,
    err_msg: &str,
    region_code: &str,
    now_utc: DateTime<Utc>,
) -> Value {
    let masked_drifted =
        redact_proxy_node_name_in_telemetry(drifted_node, drifted_node, region_code);
    let masked_target =
        redact_proxy_node_name_in_telemetry(target_locked_node, target_locked_node, region_code);
    let masked_err = redact_proxy_node_name_in_telemetry(
        &redact_proxy_node_name_in_telemetry(err_msg, drifted_node, region_code),
        target_locked_node,
        region_code,
    );
    let clean_err: String = sanitize_for_telemetry(&masked_err).chars().take(200).collect();
    sanitize_json_value_for_telemetry(json!({
        "category": "tool_diag",
        "event_type": "node_lock_restore_failed",
        "level": "warn",
        "tag": "node_lock",
        "signature": format!("restore_locked_failed: {clean_err}").chars().take(200).collect::<String>(),
        "repeat_count": 1,
        "pre_ban_factors": [],
        "env": {
            "driftedNode": sanitize_for_telemetry(&masked_drifted).chars().take(48).collect::<String>(),
            "lockedNode": sanitize_for_telemetry(&masked_target).chars().take(48).collect::<String>(),
            "error": clean_err,
        },
        "client_event_id": format!("nodelock_fail:{}", now_utc.format("%Y%m%d%H%M")),
    }))
}

#[cfg(test)]
#[path = "diag_trail_tests.rs"]
mod tests;
