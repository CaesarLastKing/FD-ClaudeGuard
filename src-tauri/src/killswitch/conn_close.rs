//! 熔断第 2 层「并发掐断全部 Claude 活跃连接」（自 mod.rs 迁出以守住函数体积红线，逻辑不变，仅补失败留痕）。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::Semaphore;

use super::{conn_parse, live_conns, obs, ClaudeConn};
use crate::mihomo::{discover_endpoint, mihomo_request, MihomoEndpoint};

/// 并发 DELETE `/connections/{id}` 最大并发数（与 `pipe_client.rs` 管道池空闲上限 4 对齐，避免触发管道重建与 ERROR_PIPE_BUSY）
const MAX_CONCURRENT_CONN_CLOSES: usize = 4;
/// 单次关闭连接请求硬超时
const SINGLE_CONN_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// 整批关闭连接事务硬超时（防止大量异常连接拖死切节点/Kill-Hold）
const BATCH_CONN_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// AGY 核心推理/服务域名（不含新节点且非 REJECT 时均应清理）
const AGY_CORE_DOMAINS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
    "antigravity.google",
    "ai.google.dev",
    "gemini.google.com",
    "aistudio.google.com",
];

/// 通用 Google 域名（仅当命中 Claude-Fixed 链路时才清理，防止误杀 DIRECT/其他组浏览器连接）
const GOOGLE_GENERIC_DOMAINS: &[&str] = &[
    "google.com",
    "gstatic.com",
    "googleapis.com",
];

/// AGY 专属客户端/语言服务进程名（不含 orca.exe 等多用途宿主，命中非 DIRECT 且非新节点旧连接才清理）
const GOOGLE_AGY_PROCESSES: &[&str] = &[
    "agy",
    "agy.exe",
    "antigravity",
    "antigravity.exe",
    "gemini.exe",
    "geminiconnector.exe",
    "language_server.exe",
    "language_server_windows_x64.exe",
];

/// 规范化主机名并严谨剥离 `:port`：
/// - 正确解析 `[IPv6]:port` 与 `[IPv6]`；
/// - 对裸 IPv6（含 2 个及以上冒号，如 `::1` / `2001:db8::1`）完整保留绝不截断；
/// - 仅在含单个冒号且端口段为空或纯数字时剥离 `:port`。
fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &rest[..end]
        } else {
            trimmed.as_str()
        }
    } else {
        let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
        if colon_count == 1 {
            if let Some((h, port)) = trimmed.split_once(':') {
                if port.is_empty() || port.bytes().all(|b| b.is_ascii_digit()) {
                    h
                } else {
                    trimmed.as_str()
                }
            } else {
                trimmed.as_str()
            }
        } else {
            trimmed.as_str()
        }
    };
    host_only.trim().trim_end_matches('.').to_string()
}

fn matches_domain_list(host: &str, domains: &[&str]) -> bool {
    let h = normalize_host(host);
    !h.is_empty() && domains.iter().any(|&d| h == d || h.ends_with(&format!(".{d}")))
}

fn matches_google_agy_process(process: &str, process_path: &str) -> bool {
    let hit = |name: &str| GOOGLE_AGY_PROCESSES.contains(&name);
    hit(&process.trim().to_ascii_lowercase())
        || process_path
            .trim()
            .to_ascii_lowercase()
            .rsplit(['\\', '/'])
            .next()
            .map(hit)
            .unwrap_or(false)
}

fn is_loopback_addr_or_host(raw: &str) -> bool {
    let h = normalize_host(raw);
    if h.is_empty() {
        return false;
    }
    if h == "localhost" || h.ends_with(".localhost") || h == "::1" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    false
}

/// 判断连接目标是否属于本机回环（优先判定 host/sniffHost，纯 IP 连接回退 destinationIP）
fn is_loopback_connection(host: &str, sniff: &str, dest_ip: &str) -> bool {
    let h = normalize_host(host);
    if !h.is_empty() {
        return is_loopback_addr_or_host(&h);
    }
    let s = normalize_host(sniff);
    if !s.is_empty() {
        return is_loopback_addr_or_host(&s);
    }
    let d = normalize_host(dest_ip);
    if !d.is_empty() {
        return is_loopback_addr_or_host(&d);
    }
    false
}

/// 内部纯函数：从已解析的 `/connections` JSON `Value` 筛选待清理的 Google/AGY 残留连接 ID：
/// - 始终跳过 `REJECT`/`REJECT-DROP`；
/// - 泛 Google 域走 `DIRECT`（如浏览器直连）跳过；
/// - P1-C3：AGY 核心域或非本机回环的 AGY 专属进程连接，即使 `chains` 含 `DIRECT` 也必须纳入清理并记告警原因，防止直连泄漏漏清！
fn select_stale_google_agy_conn_ids_from_value(
    val: &Value,
    exclude_node: Option<&str>,
) -> Vec<String> {
    let Some(conns_val) = val.as_object().and_then(|obj| obj.get("connections")) else {
        obs::failure("killswitch", "agy_stale_conn_schema_invalid", "parse_error", "", None, "筛选 Google/AGY 连接失败：/connections 响应缺少 connections 字段");
        return Vec::new();
    };
    if conns_val.is_null() {
        return Vec::new();
    }
    let Some(arr) = conns_val.as_array() else {
        obs::failure("killswitch", "agy_stale_conn_schema_invalid", "parse_error", "", None, "筛选 Google/AGY 连接失败：connections 字段既非数组也非 null");
        return Vec::new();
    };
    let target = exclude_node.map(str::trim).unwrap_or("");
    let mut ids = Vec::new();
    for conn in arr {
        let id = conn.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
        if id.is_empty() {
            continue;
        }
        let chains: Vec<&str> = conn
            .get("chains")
            .and_then(|v| v.as_array())
            .map(|xs| xs.iter().filter_map(|x| x.as_str().map(str::trim)).collect())
            .unwrap_or_default();
        if chains.iter().any(|c| c.eq_ignore_ascii_case("REJECT") || c.eq_ignore_ascii_case("REJECT-DROP")) {
            continue;
        }
        let is_direct = chains.iter().any(|c| c.eq_ignore_ascii_case("DIRECT"));
        let meta = conn.get("metadata");
        let host = meta.and_then(|m| m.get("host")).and_then(|v| v.as_str()).unwrap_or("");
        let sniff = meta.and_then(|m| m.get("sniffHost")).and_then(|v| v.as_str()).unwrap_or("");
        let dest_ip = meta.and_then(|m| m.get("destinationIP")).and_then(|v| v.as_str()).unwrap_or("");
        let proc_name = meta.and_then(|m| m.get("process")).and_then(|v| v.as_str()).unwrap_or("");
        let proc_path = meta.and_then(|m| m.get("processPath")).and_then(|v| v.as_str()).unwrap_or("");
        let is_agy_domain = matches_domain_list(host, AGY_CORE_DOMAINS) || matches_domain_list(sniff, AGY_CORE_DOMAINS);
        let is_agy_proc = matches_google_agy_process(proc_name, proc_path);
        if is_direct {
            let is_loopback = is_loopback_connection(host, sniff, dest_ip);
            if (is_agy_domain || is_agy_proc) && !is_loopback {
                let reason = if is_agy_domain { "agy_core_domain_direct_leak" } else { "agy_process_direct_leak" };
                let target_host = if !host.is_empty() { host } else if !sniff.is_empty() { sniff } else { dest_ip };
                crate::logger::log_event(
                    "WARN",
                    "killswitch",
                    "agy_direct_leak_conn_selected",
                    None,
                    format!("AGY 直连泄漏连接已纳入清理: reason={reason} host={target_host} process={proc_name}"),
                    Some(json!({ "reason": reason, "isAgyDomain": is_agy_domain, "isAgyProc": is_agy_proc })),
                );
                ids.push(id.to_string());
            }
            continue;
        }
        if !target.is_empty() && chains.contains(&target) {
            continue;
        }
        let is_claude_fixed = chains.iter().any(|c| c.eq_ignore_ascii_case("Claude-Fixed"));
        let is_generic_google = matches_domain_list(host, GOOGLE_GENERIC_DOMAINS) || matches_domain_list(sniff, GOOGLE_GENERIC_DOMAINS);
        if is_agy_domain || is_agy_proc || (is_generic_google && is_claude_fixed) {
            ids.push(id.to_string());
        }
    }
    ids
}

/// 纯函数：从 Mihomo `/connections` JSON 筛选非 `REJECT`/`DIRECT` 且不含 `exclude_node` 的 Google/AGY 残留连接 ID；
/// - `exclude_node = None`（切前全量清）：清理所有非 `REJECT`/`DIRECT` 的 Google/AGY 旧长连接；
/// - `exclude_node = Some(new_node)`（切后清理）：排除 `chains` 已含 `new_node` 的新连接；
/// - JSON 非法或缺少 `connections` 数组时经 `obs::failure` 记录 `parse_error`，不再静默返空。
pub fn select_stale_google_agy_conn_ids_opt(
    connections_json: &str,
    exclude_node: Option<&str>,
) -> Vec<String> {
    let val = match serde_json::from_str::<Value>(connections_json) {
        Ok(v) => v,
        Err(e) => {
            obs::failure(
                "killswitch",
                "agy_stale_conn_parse_failed",
                "parse_error",
                "",
                None,
                format!("解析 /connections JSON 筛选 Google/AGY 连接失败: {e}"),
            );
            return Vec::new();
        }
    };
    select_stale_google_agy_conn_ids_from_value(&val, exclude_node)
}

/// 兼容旧签名：从 Mihomo `/connections` JSON 筛选非 `REJECT`/`DIRECT` 且 `chains` 不含 `new_node` 的 Google/AGY 残留连接 ID
pub fn select_stale_google_agy_conn_ids(connections_json: &str, new_node: &str) -> Vec<String> {
    let opt = Some(new_node.trim()).filter(|s| !s.is_empty());
    select_stale_google_agy_conn_ids_opt(connections_json, opt)
}

/// 纯函数：合并已审计的 Claude 连接与 `/connections` 中的 Google/AGY 残留连接，输出单一保序去重 ID 列表
#[cfg(test)]
pub fn select_merged_claude_and_google_agy_conn_ids(
    connections_json: &str,
    claude_conns: &[ClaudeConn],
    exclude_node: Option<&str>,
) -> Vec<String> {
    let val = match serde_json::from_str::<Value>(connections_json) {
        Ok(v) => v,
        Err(e) => {
            obs::failure(
                "killswitch",
                "merged_stale_conn_parse_failed",
                "parse_error",
                "",
                None,
                format!("解析 /connections JSON 合并筛选连接失败: {e}"),
            );
            // JSON 异常降级时按 Fail-Closed 策略收集 claude_conns（不对拼接串二次 split，宁多清不漏清）
            return collect_claude_conn_ids_dedup_with_raw_chains(claude_conns, exclude_node, None);
        }
    };
    merge_claude_and_google_agy_ids_from_value(&val, claude_conns, exclude_node)
}

/// 纯函数：结合原始 `/connections` JSON 中的 `chains` 数组，仅筛选待清理的 Claude 连接 ID（供全量急断复用）
pub(super) fn select_claude_conn_ids_from_json(
    connections_json: &str,
    claude_conns: &[ClaudeConn],
    exclude_node: Option<&str>,
) -> Vec<String> {
    let raw_map = match serde_json::from_str::<Value>(connections_json) {
        Ok(val) => Some(conn_parse::extract_raw_chains_by_id(&val)),
        Err(e) => {
            obs::failure(
                "killswitch",
                "claude_conn_raw_chains_parse_failed",
                "parse_error",
                "",
                None,
                format!("解析 /connections JSON 提取原始 chains 失败，降级 Fail-Closed 清理: {e}"),
            );
            None
        }
    };
    collect_claude_conn_ids_dedup_with_raw_chains(claude_conns, exclude_node, raw_map.as_ref())
}

/// 判定单条 ClaudeConn 是否已走 `REJECT`/`REJECT-DROP` 或已命中新目标节点 `target`：
/// - 优先严格校验该 ID 在 Mihomo 原始 JSON 中出现的**全部** `raw_chains` 记录（仅当 `!list.is_empty()` 且全部记录均命中 `REJECT` 或 `target` 时才允许跳过，彻底阻断重复 ID 后写覆盖与 `US-01 → REJECT` 拼接注入绕过）；
/// - 无原始数组记录时严禁对 `c.chain` 按 `" → "` 二次 `split`（Fail-Closed：仅认单段精确 `REJECT`/`REJECT-DROP`、结构化已拦截标记或单段精确目标名）。
fn should_skip_claude_conn(
    c: &ClaudeConn,
    target: &str,
    raw_chains_list: Option<&Vec<Vec<String>>>,
) -> bool {
    if let Some(list) = raw_chains_list {
        return !list.is_empty()
            && list.iter().all(|chains| {
                conn_parse::raw_chains_has_reject(chains)
                    || conn_parse::raw_chains_contains_node(chains, target)
            });
    }
    let whole_chain = c.chain.trim();
    if c.action == "已拦截（防回传）"
        || whole_chain.eq_ignore_ascii_case("REJECT")
        || whole_chain.eq_ignore_ascii_case("REJECT-DROP")
    {
        return true;
    }
    !target.is_empty() && whole_chain == target
}

fn collect_claude_conn_ids_dedup_with_raw_chains(
    claude_conns: &[ClaudeConn],
    exclude_node: Option<&str>,
    raw_chains_map: Option<&HashMap<String, Vec<Vec<String>>>>,
) -> Vec<String> {
    let target = exclude_node.map(str::trim).unwrap_or("");
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for c in claude_conns {
        let id = c.id.trim();
        if id.is_empty() {
            continue;
        }
        let raw_chains_list = raw_chains_map.and_then(|m| m.get(id));
        if should_skip_claude_conn(c, target, raw_chains_list) {
            continue;
        }
        if seen.insert(id.to_string()) {
            ids.push(id.to_string());
        }
    }
    ids
}

fn merge_claude_and_google_agy_ids_from_value(
    val: &Value,
    claude_conns: &[ClaudeConn],
    exclude_node: Option<&str>,
) -> Vec<String> {
    let raw_chains_map = conn_parse::extract_raw_chains_by_id(val);
    let mut ids =
        collect_claude_conn_ids_dedup_with_raw_chains(claude_conns, exclude_node, Some(&raw_chains_map));
    let mut seen: HashSet<String> = ids.iter().cloned().collect();
    for id in select_stale_google_agy_conn_ids_from_value(val, exclude_node) {
        if seen.insert(id.clone()) {
            ids.push(id);
        }
    }
    ids
}

async fn close_conn_ids_concurrently_detailed(
    ep: &MihomoEndpoint,
    ids: Vec<String>,
    event_name: &'static str,
) -> (HashSet<String>, Option<String>) {
    if ids.is_empty() {
        return (HashSet::new(), None);
    }
    let total = ids.len();
    let batch_timeout_secs = BATCH_CONN_CLOSE_TIMEOUT.as_secs();
    let started = Instant::now();
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONN_CLOSES));
    let mut set = tokio::task::JoinSet::new();
    for id_c in ids {
        let ep_c = ep.clone();
        let sem_c = Arc::clone(&sem);
        set.spawn(async move {
            let Ok(_permit) = sem_c.acquire_owned().await else {
                return None;
            };
            let path = format!("/connections/{}", urlencoding::encode(&id_c));
            match tokio::time::timeout(
                SINGLE_CONN_CLOSE_TIMEOUT,
                mihomo_request(&ep_c, "DELETE", &path, None),
            )
            .await
            {
                Ok(Ok((status, _))) if (200..300).contains(&status) => Some(id_c),
                Ok(Ok((status, _))) => {
                    obs::failure("killswitch", event_name, "http_status", "", None, format!("HTTP {status}"));
                    None
                }
                Ok(Err(e)) => {
                    obs::swallow("killswitch", event_name, obs::classify(&e.to_string()), &e);
                    None
                }
                Err(_) => {
                    obs::failure("killswitch", event_name, "timeout", "", Some(SINGLE_CONN_CLOSE_TIMEOUT.as_millis() as u64), "关闭单条连接超时");
                    None
                }
            }
        });
    }
    let mut closed_ids = HashSet::new();
    let mut failed = 0usize;
    let mut timed_out = false;
    let deadline = tokio::time::Instant::now() + BATCH_CONN_CLOSE_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            timed_out = true;
            break;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(Some(id)))) => { closed_ids.insert(id); }
            Ok(Some(Ok(None))) => failed += 1,
            Ok(Some(Err(e))) => {
                failed += 1;
                obs::join_failed("killswitch", "conn_close_join", &e);
            }
            Ok(None) => break,
            Err(_) => {
                set.abort_all();
                timed_out = true;
                break;
            }
        }
    }
    if timed_out {
        while let Some(res) = set.try_join_next() {
            match res {
                Ok(Some(id)) => { closed_ids.insert(id); }
                Ok(None) => failed += 1,
                Err(e) if e.is_cancelled() => {}
                Err(e) => {
                    failed += 1;
                    obs::join_failed("killswitch", "conn_close_join", &e);
                }
            }
        }
        obs::failure(
            "killswitch",
            event_name,
            "timeout",
            "",
            Some(started.elapsed().as_millis() as u64),
            format!("批量关闭连接超 {batch_timeout_secs}s 硬上限，已关 {}/{total}，中止剩余任务", closed_ids.len()),
        );
    }
    let closed = closed_ids.len();
    let skipped = total.saturating_sub(closed + failed);
    if failed > 0 || skipped > 0 {
        let duration_ms = started.elapsed().as_millis() as u64;
        crate::logger::log_event(
            "WARN",
            "killswitch",
            "conn_close_batch_summary",
            Some(duration_ms),
            format!(
                "批量关闭连接汇总 ({event_name}): closed={closed} failed={failed} skipped={skipped} total={total} timed_out={timed_out} duration_ms={duration_ms}"
            ),
            Some(json!({
                "event": event_name,
                "closed": closed,
                "failed": failed,
                "skipped": skipped,
                "total": total,
                "timedOut": timed_out,
                "durationMs": duration_ms,
            })),
        );
    } else if total > 0 {
        let duration_ms = started.elapsed().as_millis() as u64;
        crate::logger::log_event(
            "INFO",
            "killswitch",
            "conn_close_batch_ok",
            Some(duration_ms),
            format!(
                "批量关闭连接成功 ({event_name}): closed={closed}/{total} duration_ms={duration_ms}"
            ),
            Some(json!({
                "event": event_name,
                "closed": closed,
                "total": total,
                "durationMs": duration_ms,
            })),
        );
    }
    let err_msg = (failed > 0 || skipped > 0)
        .then(|| format!("清理残留连接不完整：成功 {closed}/{total}，失败 {failed}，超时跳过 {skipped}"));
    (closed_ids, err_msg)
}

async fn close_conn_ids_concurrently_report(ep: &MihomoEndpoint, ids: Vec<String>, event_name: &'static str) -> (usize, Option<String>) {
    let (closed_ids, err_msg) = close_conn_ids_concurrently_detailed(ep, ids, event_name).await;
    (closed_ids.len(), err_msg)
}

pub(super) async fn close_conn_ids_concurrently_with_ids(ep: &MihomoEndpoint, ids: Vec<String>, event_name: &'static str) -> HashSet<String> {
    close_conn_ids_concurrently_detailed(ep, ids, event_name).await.0
}

pub(super) async fn close_conn_ids_concurrently(ep: &MihomoEndpoint, ids: Vec<String>, event_name: &'static str) -> usize {
    close_conn_ids_concurrently_report(ep, ids, event_name).await.0
}

/// 严格解析单轮合并待清连接 ID（JSON 或 Claude 连接解析失败均返回 Err，区分「解析失败」与「0 残留」）
fn parse_merged_stale_conn_ids_strict(body: &str, exclude_node: Option<&str>) -> Result<Vec<String>, String> {
    let val: Value = serde_json::from_str(body)
        .map_err(|e| format!("解析 /connections JSON 失败：{e}"))?;
    let (custom_claude, custom_reject, lock_cf) = live_conns::load_live_conn_domain_rules_cached();
    let claude_conns = live_conns::parse_live_connections_http_response(
        Ok((200, body.to_string())),
        &custom_claude,
        &custom_reject,
        lock_cf,
    )
    .map_err(|e| format!("解析 Claude 连接失败：{e}"))?;
    Ok(merge_claude_and_google_agy_ids_from_value(&val, &claude_conns, exclude_node))
}

/// 严格版切点后单轮合并清连接：查询失败、JSON 解析失败或 DELETE 失败均返回 Err，正常无残留返回 Ok(0)
pub async fn try_close_all_live_claude_connections_except_node_on(
    endpoint: &MihomoEndpoint,
    keep_node: Option<&str>,
) -> Result<usize, String> {
    let body = match mihomo_request(endpoint, "GET", "/connections", None).await {
        Ok((200, b)) => b,
        Ok((status, _)) => {
            let msg = format!("单轮合并清理 GET /connections 返回 HTTP {status}");
            obs::failure("killswitch", "merged_stale_conn_list_failed", "http_status", "", None, msg.clone());
            return Err(msg);
        }
        Err(e) => {
            obs::swallow("killswitch", "merged_stale_conn_list_failed", obs::classify(&e.to_string()), &e);
            return Err(format!("查询 /connections 失败：{e}"));
        }
    };
    let exclude_owned = keep_node.map(str::to_string);
    let ids = tokio::task::spawn_blocking(move || parse_merged_stale_conn_ids_strict(&body, exclude_owned.as_deref()))
        .await
        .map_err(|e| {
            obs::join_failed("killswitch", "merged_stale_conn_parse_join", &e);
            format!("解析连接任务异常：{e}")
        })??;
    if ids.is_empty() {
        return Ok(0);
    }
    let (closed, err_msg) = close_conn_ids_concurrently_report(endpoint, ids, "merged_stale_conn_close_failed").await;
    if let Some(err) = err_msg {
        return Err(err);
    }
    Ok(closed)
}

/// 严格版切点前全量清理活跃 Claude 与 Google/AGY 旧连接：查询/解析/删除任一失败返回 Err，正常 0 残留返回 Ok(0)
pub async fn try_close_all_live_claude_connections_on(endpoint: &MihomoEndpoint) -> Result<usize, String> {
    try_close_all_live_claude_connections_except_node_on(endpoint, None).await
}

/// 单轮合并清连接（兼容薄封装：委托 `try_close_all_live_claude_connections_except_node_on`，失败留痕并回退 0）
pub(super) async fn close_all_live_claude_and_google_agy_connections_except_node_on(
    ep: &MihomoEndpoint,
    exclude_node: Option<&str>,
) -> usize {
    match try_close_all_live_claude_connections_except_node_on(ep, exclude_node).await {
        Ok(closed) => closed,
        Err(e) => {
            obs::failure("killswitch", "merged_stale_conn_cleanup_failed", "cleanup_failed", "", None, e);
            0
        }
    }
}

/// 切节点后并发清理 `chains` 不含 `new_node` 的旧 Google / AGY 残留长连接（返回成功关闭条数）
pub async fn close_stale_google_agy_connections_except_node_on(
    ep: &MihomoEndpoint,
    new_node: &str,
) -> usize {
    let body = match mihomo_request(ep, "GET", "/connections", None).await {
        Ok((200, b)) => b,
        Ok((status, _)) => {
            obs::failure("killswitch", "agy_stale_conn_list_failed", "http_status", "", None, format!("HTTP {status}"));
            return 0;
        }
        Err(e) => {
            obs::swallow("killswitch", "agy_stale_conn_list_failed", obs::classify(&e.to_string()), &e);
            return 0;
        }
    };
    let ids = select_stale_google_agy_conn_ids(&body, new_node);
    if ids.is_empty() {
        return 0;
    }
    close_conn_ids_concurrently(ep, ids, "agy_stale_conn_close_failed").await
}

/// 返回成功关闭的连接数；无 Mihomo 端点时返回 0 并记 `conn_close_skipped`。
/// 直接读取原始 `/connections` JSON，保证全程按原始 `chains` 数组元素判定 `REJECT`，杜绝拼接串注入绕过。
pub(super) async fn close_all_claude_conns() -> usize {
    let Some(ep) = discover_endpoint().await else {
        obs::failure(
            "killswitch",
            "conn_close_skipped",
            "not_ready",
            "",
            None,
            "未发现 Mihomo 端点，跳过掐连接（仅靠进程急杀与防火墙）",
        );
        return 0;
    };
    let body = match mihomo_request(&ep, "GET", "/connections", None).await {
        Ok((200, b)) => b,
        Ok((status, _)) => {
            obs::failure("killswitch", "conn_close_list_failed", "http_status", "", None, format!("HTTP {status}"));
            return 0;
        }
        Err(e) => {
            obs::swallow("killswitch", "conn_close_list_failed", obs::classify(&e.to_string()), &e);
            return 0;
        }
    };
    let ids = match tokio::task::spawn_blocking(move || {
        let (custom_claude, custom_reject, lock_cf) = live_conns::load_live_conn_domain_rules_cached();
        let claude_conns = match live_conns::parse_live_connections_http_response(
            Ok((200, body.clone())),
            &custom_claude,
            &custom_reject,
            lock_cf,
        ) {
            Ok(conns) => conns,
            Err(_) => return Vec::new(),
        };
        select_claude_conn_ids_from_json(&body, &claude_conns, None)
    })
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            obs::join_failed("killswitch", "conn_close_parse_join", &e);
            return 0;
        }
    };
    close_conn_ids_concurrently(&ep, ids, "conn_close_failed").await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_claude_conn(id: &str, host: &str, chain: &str) -> ClaudeConn {
        ClaudeConn {
            id: id.into(),
            anomaly: false,
            process: "Claude.exe".into(),
            host: host.into(),
            rule: "DOMAIN-SUFFIX".into(),
            chain: chain.into(),
            action: "PROXY".into(),
            time: String::new(),
            started_at_ms: None,
            bytes_label: "0 B".into(),
            total_bytes: 0,
            domain_category: String::new(),
            domain_kind: String::new(),
            purpose_label: String::new(),
            purpose_detail: String::new(),
            is_unlisted_domain: false,
            client_surface: "desktop".into(),
            client_surface_label: "客户端".into(),
            ended_at_ms: None,
            acked: false,
            severe_leak: false,
            ai_platform: "claude".into(),
        }
    }

    #[test]
    fn selects_only_stale_non_rejected_google_agy_connections() {
        let payload = serde_json::json!({
            "connections": [
                { "id": "stale-mtalk", "chains": ["Old-US-01", "Claude-Fixed"], "metadata": { "host": "mtalk.google.com", "sniffHost": "", "process": "chrome.exe" } },
                { "id": "stale-agy-proc", "chains": ["Old-US-01", "Claude-Fixed"], "metadata": { "host": "142.250.1.1", "sniffHost": "", "process": "language_server_windows_x64.exe" } },
                { "id": "fresh-new-node", "chains": ["New-JP-02", "Claude-Fixed"], "metadata": { "host": "cloudcode-pa.googleapis.com", "sniffHost": "", "process": "agy.exe" } },
                { "id": "already-rejected", "chains": ["REJECT"], "metadata": { "host": "play.googleapis.com", "sniffHost": "", "process": "agy.exe" } },
                { "id": "unrelated-site", "chains": ["Old-US-01", "PROXY"], "metadata": { "host": "example.org", "sniffHost": "", "process": "git.exe" } },
                { "id": "stale-sniff-aistudio", "chains": ["Old-US-01", "Claude-Fixed"], "metadata": { "host": "", "sniffHost": "gemini.google.com", "process": "msedge.exe" } },
                { "id": "direct-browser-google", "chains": ["DIRECT"], "metadata": { "host": "www.google.com", "sniffHost": "", "process": "chrome.exe" } },
                { "id": "other-group-gstatic", "chains": ["HK-01", "PROXY"], "metadata": { "host": "fonts.gstatic.com", "sniffHost": "", "process": "chrome.exe" } },
                { "id": "other-group-agy-core", "chains": ["Old-US-01", "PROXY"], "metadata": { "host": "cloudcode-pa.googleapis.com", "sniffHost": "", "process": "curl.exe" } },
                { "id": "orca-sidecar-proxy-non-google", "chains": ["Old-US-01", "PROXY"], "metadata": { "host": "142.250.2.2", "sniffHost": "", "process": "orca-sidecar.exe" } },
                { "id": "orca-direct-local", "chains": ["DIRECT"], "metadata": { "host": "api.github.com", "sniffHost": "", "process": "orca.exe" } },
                { "id": "orca-sidecar-claude-fixed-google", "chains": ["Old-US-01", "Claude-Fixed"], "metadata": { "host": "oauth2.googleapis.com", "sniffHost": "", "process": "orca-sidecar.exe" } },
                { "id": "agy-direct-must-not-close", "chains": ["DIRECT"], "metadata": { "host": "127.0.0.1", "sniffHost": "", "process": "agy.exe" } }
            ]
        }).to_string();
        let ids = select_stale_google_agy_conn_ids(&payload, "New-JP-02");
        assert_eq!(ids, vec!["stale-mtalk", "stale-agy-proc", "stale-sniff-aistudio", "other-group-agy-core", "orca-sidecar-claude-fixed-google"]);
    }

    #[test]
    fn pre_switch_full_clean_includes_google_agy_and_direct_leaks_while_excluding_loopback_and_reject() {
        let payload = serde_json::json!({
            "connections": [
                { "id": "agy-old", "chains": ["US-01", "claude-fixed"], "metadata": { "host": "cloudcode-pa.googleapis.com:443", "sniffHost": "", "process": "agy.exe" } },
                { "id": "google-fixed-ci", "chains": ["US-01", "CLAUDE-FIXED"], "metadata": { "host": "www.google.com", "sniffHost": "", "process": "chrome.exe" } },
                { "id": "agy-direct-leak", "chains": ["DIRECT"], "metadata": { "host": "cloudcode-pa.googleapis.com", "sniffHost": "", "process": "agy.exe" } },
                { "id": "agy-direct-loopback", "chains": ["DIRECT"], "metadata": { "host": "127.0.0.1:41234", "sniffHost": "", "process": "agy.exe" } },
                { "id": "agy-reject-drop", "chains": ["REJECT-DROP"], "metadata": { "host": "gemini.google.com", "sniffHost": "", "process": "agy.exe" } }
            ]
        }).to_string();
        let ids = select_stale_google_agy_conn_ids_opt(&payload, None);
        assert_eq!(ids, vec!["agy-old", "google-fixed-ci", "agy-direct-leak"]);
    }

    #[test]
    fn p1_c3_agy_direct_leak_is_cleaned_while_loopback_and_generic_google_direct_are_kept() {
        let payload = serde_json::json!({
            "connections": [
                { "id": "direct-agy-domain-curl", "chains": ["DIRECT"], "metadata": { "host": "daily-cloudcode-pa.googleapis.com", "sniffHost": "", "process": "curl.exe" } },
                { "id": "direct-agy-proc-ext-ip", "chains": ["DIRECT"], "metadata": { "host": "", "sniffHost": "", "destinationIP": "142.250.190.10", "process": "language_server_windows_x64.exe" } },
                { "id": "direct-agy-proc-loopback-v4", "chains": ["DIRECT"], "metadata": { "host": "127.0.0.1:8080", "sniffHost": "", "process": "agy.exe" } },
                { "id": "direct-agy-proc-loopback-v6", "chains": ["DIRECT"], "metadata": { "host": "[::1]:9000", "sniffHost": "", "process": "Antigravity.exe" } },
                { "id": "direct-agy-proc-localhost", "chains": ["DIRECT"], "metadata": { "host": "localhost:5000", "sniffHost": "", "process": "agy.exe" } },
                { "id": "direct-agy-proc-dest-loopback", "chains": ["DIRECT"], "metadata": { "host": "", "sniffHost": "", "destinationIP": "127.0.1.1", "process": "language_server.exe" } },
                { "id": "direct-browser-generic-google", "chains": ["DIRECT"], "metadata": { "host": "fonts.googleapis.com", "sniffHost": "", "process": "chrome.exe" } }
            ]
        }).to_string();
        assert_eq!(
            select_stale_google_agy_conn_ids(&payload, "New-JP-02"),
            vec!["direct-agy-domain-curl", "direct-agy-proc-ext-ip"]
        );
    }

    #[test]
    fn merged_selection_dedups_shared_claude_and_google_agy_without_skipping_others() {
        let payload = serde_json::json!({
            "connections": [
                {
                    "id": "shared-1",
                    "chains": ["Old-US-01", "Claude-Fixed"],
                    "metadata": { "host": "cloudcode-pa.googleapis.com", "sniffHost": "", "process": "agy.exe" }
                },
                {
                    "id": "agy-only-2",
                    "chains": ["Old-US-01", "claude-fixed"],
                    "metadata": { "host": "oauth2.googleapis.com", "sniffHost": "", "process": "chrome.exe" }
                },
                {
                    "id": "new-node-3",
                    "chains": ["New-JP-02", "Claude-Fixed"],
                    "metadata": { "host": "gemini.google.com", "sniffHost": "", "process": "agy.exe" }
                }
            ]
        }).to_string();
        let claude_conns = vec![
            make_claude_conn("claude-only-0", "claude.ai", "Claude-Fixed → Old-US-01"),
            make_claude_conn("shared-1", "cloudcode-pa.googleapis.com", "Claude-Fixed → Old-US-01"),
            make_claude_conn("new-node-3", "gemini.google.com", "Claude-Fixed → New-JP-02"),
            make_claude_conn("rejected-4", "claude.ai", "REJECT"),
        ];
        // 切后排除 New-JP-02：shared-1 仅出现一次，claude-only-0 和 agy-only-2 均保留，new-node-3 与 rejected-4 被排除
        let merged = select_merged_claude_and_google_agy_conn_ids(&payload, &claude_conns, Some("New-JP-02"));
        assert_eq!(merged, vec!["claude-only-0", "shared-1", "agy-only-2"]);

        // 切前 exclude_node = None：包含 new-node-3，仍去重且跳过 REJECT
        let pre_switch = select_merged_claude_and_google_agy_conn_ids(&payload, &claude_conns, None);
        assert_eq!(pre_switch, vec!["claude-only-0", "shared-1", "new-node-3", "agy-only-2"]);
    }

    #[test]
    fn node_name_containing_reject_substring_is_not_skipped() {
        let payload = serde_json::json!({
            "connections": [
                {
                    "id": "keep-noreject",
                    "chains": ["NoReject-US-01", "Claude-Fixed"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                },
                {
                    "id": "skip-reject",
                    "chains": ["REJECT"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                },
                {
                    "id": "skip-reject-seg",
                    "chains": ["reject-drop", "Claude-Fixed"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                }
            ]
        }).to_string();
        let claude_conns = vec![
            make_claude_conn("keep-noreject", "claude.ai", "Claude-Fixed → NoReject-US-01"),
            make_claude_conn("skip-reject", "claude.ai", "REJECT"),
            make_claude_conn("skip-reject-seg", "claude.ai", "Claude-Fixed → reject-drop"),
        ];
        assert_eq!(
            select_claude_conn_ids_from_json(&payload, &claude_conns, Some("New-JP-02")),
            vec!["keep-noreject"]
        );
        assert_eq!(
            select_merged_claude_and_google_agy_conn_ids(&payload, &claude_conns, Some("New-JP-02")),
            vec!["keep-noreject"]
        );
    }

    #[test]
    fn malicious_arrow_node_names_cannot_bypass_cleanup_as_reject_or_new_node() {
        // 对抗用例：恶意节点名伪造 `" → "` 分隔符冒充 REJECT / REJECT-DROP / 新目标节点 New-JP-02
        let payload = serde_json::json!({
            "connections": [
                {
                    "id": "evil-reject-spoof",
                    "chains": ["US-01 → REJECT", "Claude-Fixed"],
                    "metadata": { "host": "api.anthropic.com", "process": "Claude.exe" }
                },
                {
                    "id": "evil-reject-drop-spoof",
                    "chains": ["US-01 → REJECT-DROP", "Claude-Fixed"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                },
                {
                    "id": "evil-new-node-spoof",
                    "chains": ["US-01 → New-JP-02", "Claude-Fixed"],
                    "metadata": { "host": "api.anthropic.com", "process": "Claude.exe" }
                },
                {
                    "id": "legit-new-node",
                    "chains": ["New-JP-02", "Claude-Fixed"],
                    "metadata": { "host": "api.anthropic.com", "process": "Claude.exe" }
                },
                {
                    "id": "legit-reject",
                    "chains": ["REJECT", "Claude-Fixed"],
                    "metadata": { "host": "statsig.anthropic.com", "process": "Claude.exe" }
                }
            ]
        }).to_string();
        let empty = HashMap::new();
        let claude_conns = conn_parse::parse_claude_connections_with_options(
            &payload, &empty, &empty, &[], &[], true,
        );

        // 切后清理（排除 New-JP-02）：3 条恶意节点名连接全部必须被清理，仅跳过真实 New-JP-02 与真实 REJECT
        let post_switch = select_merged_claude_and_google_agy_conn_ids(
            &payload,
            &claude_conns,
            Some("New-JP-02"),
        );
        assert_eq!(
            post_switch,
            vec!["evil-reject-spoof", "evil-reject-drop-spoof", "evil-new-node-spoof"]
        );

        // 熔断全量清理（无排除节点）：3 条恶意节点名 + legit-new-node 全部清理，仅跳过真实 REJECT
        let kill_all = select_claude_conn_ids_from_json(&payload, &claude_conns, None);
        assert_eq!(
            kill_all,
            vec![
                "evil-reject-spoof",
                "evil-reject-drop-spoof",
                "evil-new-node-spoof",
                "legit-new-node"
            ]
        );

        // 即使 JSON 损坏触发 Fail-Closed 降级，恶意拼接节点名仍不得绕过清理
        let degraded = select_merged_claude_and_google_agy_conn_ids(
            "{broken-json",
            &claude_conns,
            Some("New-JP-02"),
        );
        assert!(degraded.contains(&"evil-reject-spoof".to_string()));
        assert!(degraded.contains(&"evil-reject-drop-spoof".to_string()));
        assert!(degraded.contains(&"evil-new-node-spoof".to_string()));
        assert!(!degraded.contains(&"legit-reject".to_string()));
    }

    #[test]
    fn normalize_host_preserves_ipv6_and_strips_ports_safely() {
        assert_eq!(normalize_host("[::1]:443"), "::1");
        assert_eq!(normalize_host("[2001:db8::1]:8443"), "2001:db8::1");
        assert_eq!(normalize_host("[2001:DB8::1]"), "2001:db8::1");
        assert_eq!(normalize_host("::1"), "::1");
        assert_eq!(normalize_host("2001:db8::1"), "2001:db8::1");
        assert_eq!(normalize_host("CloudCode-PA.GoogleAPIs.com:443"), "cloudcode-pa.googleapis.com");
        assert_eq!(normalize_host("gemini.google.com."), "gemini.google.com");
        assert_eq!(normalize_host("142.250.1.1:443"), "142.250.1.1");
    }

    #[test]
    fn invalid_json_and_missing_connections_do_not_panic() {
        assert!(select_stale_google_agy_conn_ids("{not-json", "New-JP-02").is_empty());
        assert!(select_stale_google_agy_conn_ids("{}", "New-JP-02").is_empty());
        assert!(select_stale_google_agy_conn_ids(r#"{"connections": null}"#, "New-JP-02").is_empty());
        assert!(select_stale_google_agy_conn_ids(r#"{"connections": 123}"#, "New-JP-02").is_empty());
        let claude_conns = vec![make_claude_conn("c-1", "claude.ai", "Claude-Fixed → Old-US-01")];
        assert_eq!(
            select_merged_claude_and_google_agy_conn_ids("{broken", &claude_conns, Some("New-JP-02")),
            vec!["c-1"]
        );
    }

    #[test]
    fn r2_p1_10_duplicate_conn_id_with_trailing_reject_or_new_node_cannot_skip_old_conn() {
        // 对抗用例：重复连接 ID 前为旧节点、后为 REJECT 或新节点 New-JP-02，严禁后写覆盖导致漏清
        let payload = serde_json::json!({
            "connections": [
                {
                    "id": "dup-old-then-reject",
                    "chains": ["Old-US-01", "Claude-Fixed"],
                    "metadata": { "host": "api.anthropic.com", "process": "Claude.exe" }
                },
                {
                    "id": "dup-old-then-reject",
                    "chains": ["REJECT"],
                    "metadata": { "host": "statsig.anthropic.com", "process": "Claude.exe" }
                },
                {
                    "id": "dup-old-then-new",
                    "chains": ["Old-US-01", "Claude-Fixed"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                },
                {
                    "id": "dup-old-then-new",
                    "chains": ["New-JP-02", "Claude-Fixed"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                },
                {
                    "id": "dup-all-safe",
                    "chains": ["REJECT"],
                    "metadata": { "host": "statsig.anthropic.com", "process": "Claude.exe" }
                },
                {
                    "id": "dup-all-safe",
                    "chains": ["New-JP-02", "Claude-Fixed"],
                    "metadata": { "host": "claude.ai", "process": "Claude.exe" }
                }
            ]
        })
        .to_string();
        let empty = HashMap::new();
        let claude_conns = conn_parse::parse_claude_connections_with_options(
            &payload, &empty, &empty, &[], &[], true,
        );

        // 切后排除 New-JP-02：两条含旧节点的重复 ID 均必须保留清理，仅全部记录安全时跳过
        let post_switch = select_merged_claude_and_google_agy_conn_ids(
            &payload,
            &claude_conns,
            Some("New-JP-02"),
        );
        assert_eq!(post_switch, vec!["dup-old-then-reject", "dup-old-then-new"]);

        // 全量急断（无排除节点）：含非 REJECT 记录的 3 个 ID 全部保留清理
        let kill_all = select_claude_conn_ids_from_json(&payload, &claude_conns, None);
        assert_eq!(
            kill_all,
            vec!["dup-old-then-reject", "dup-old-then-new", "dup-all-safe"]
        );
    }

    #[tokio::test]
    async fn p1_5_try_close_distinguishes_query_or_parse_failure_from_zero_stale() {
        use std::io::{Read, Write};
        fn spawn_once_http(response: &'static str) -> String {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    assert!(stream.read(&mut buf).is_ok());
                    assert!(stream.write_all(response.as_bytes()).is_ok());
                }
            });
            format!("http://{addr}")
        }
        // 1. 正常 200 且空连接列表 -> 明确返回 Ok(0)
        let ok_ep = MihomoEndpoint::Http(spawn_once_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"connections\":[]}",
        ));
        assert_eq!(try_close_all_live_claude_connections_on(&ok_ep).await, Ok(0));
        // 2. 查询返回 HTTP 500 -> 明确返回 Err，绝不冒充 0 残留
        let err_ep = MihomoEndpoint::Http(spawn_once_http(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ));
        assert!(try_close_all_live_claude_connections_except_node_on(&err_ep, Some("US-NEW")).await.is_err());
        // 3. 200 但响应 JSON 损坏 -> 明确返回 Err
        let bad_ep = MihomoEndpoint::Http(spawn_once_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{broken",
        ));
        assert!(try_close_all_live_claude_connections_on(&bad_ep).await.is_err());
    }
}
