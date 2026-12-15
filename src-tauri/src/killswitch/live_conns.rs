//! Mihomo 实时 Claude 连接采集与快照异常计数联动（M-03）：
//! 严格区分「采集成功（含真实空列表）」与「端点未发现 / 请求失败 / HTTP 非 200 / JSON 解析失败」。

use super::{
    build_local_port_process_map, mihomo_connections_value_need_local_port_lookup, obs, ClaudeConn,
};
use crate::mihomo::{discover_endpoint, mihomo_request, MihomoEndpoint};
use serde_json::Value;
use std::collections::HashSet;

type LiveConnCfgCache = (std::time::Instant, Vec<String>, Vec<String>, bool);
static LIVE_CONN_CFG_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<LiveConnCfgCache>>> =
    std::sync::OnceLock::new();

pub(super) fn load_live_conn_domain_rules_cached() -> (Vec<String>, Vec<String>, bool) {
    let lock = LIVE_CONN_CFG_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((ts, ref claude, ref reject, lock_cf)) = *guard {
            if ts.elapsed() < std::time::Duration::from_secs(5) {
                return (claude.clone(), reject.clone(), lock_cf);
            }
        }
    }
    let cfg = crate::config::load_config(&crate::config::default_config_path());
    let val = (
        cfg.custom_claude_domains,
        cfg.custom_reject_domains,
        cfg.lock_cf_and_stripe_to_claude,
    );
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((std::time::Instant::now(), val.0.clone(), val.1.clone(), val.2));
    }
    val
}

/// 解析 `/connections` HTTP 响应体（供生产与离线单元测试共用）
pub fn parse_live_connections_http_response(
    http_res: Result<(u16, String), String>,
    custom_claude: &[String],
    custom_reject: &[String],
    lock_cf: bool,
) -> Result<Vec<ClaudeConn>, String> {
    let (status, body) = match http_res {
        Ok(pair) => pair,
        Err(e) => {
            obs::failure(
                "killswitch",
                "live_conns_request_failed",
                "io_error",
                "",
                None,
                format!("请求 Mihomo GET /connections 失败: {e}"),
            );
            return Err(format!("请求 Mihomo 实时连接失败: {e}"));
        }
    };
    if status != 200 {
        obs::failure(
            "killswitch",
            "live_conns_fetch_failed",
            "http_status",
            "",
            None,
            format!("GET /connections 返回 HTTP {status}，保留上轮基线"),
        );
        return Err(format!("Mihomo 实时连接接口返回异常状态 (HTTP {status})"));
    }
    let val = serde_json::from_str::<Value>(&body).map_err(|e| {
        obs::failure(
            "killswitch",
            "live_conns_parse_failed",
            "parse_error",
            "",
            None,
            format!("解析 /connections JSON 失败: {e}"),
        );
        format!("解析 Mihomo 实时连接 JSON 失败: {e}")
    })?;
    let Some(conns_val) = val.as_object().and_then(|obj| obj.get("connections")) else {
        obs::failure(
            "killswitch",
            "live_conns_schema_invalid",
            "parse_error",
            "",
            None,
            "GET /connections JSON 顶层缺少 connections 对象键，保留上轮基线",
        );
        return Err("Mihomo 实时连接响应缺少 connections 字段".to_string());
    };
    if conns_val.is_null() {
        return Ok(Vec::new());
    }
    if !conns_val.is_array() {
        obs::failure(
            "killswitch",
            "live_conns_schema_invalid",
            "parse_error",
            "",
            None,
            "GET /connections 的 connections 字段既非数组也非 null，保留上轮基线",
        );
        return Err("Mihomo 实时连接 connections 字段格式非法".to_string());
    }
    let (tcp_map, udp_map) = if mihomo_connections_value_need_local_port_lookup(&val) {
        build_local_port_process_map()
    } else {
        (
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
        )
    };
    let claude_hosts = if cfg!(test)
        || !super::conn_parse::mihomo_connections_value_need_claude_host_scan(
            &val, &tcp_map, &udp_map,
        )
    {
        crate::process::ClaudeProcHostBreakdown::default()
    } else {
        crate::process::summarize_claude_process_hosts()
    };
    Ok(super::conn_parse::parse_claude_connections_value_with_hosts(
        &val,
        &tcp_map,
        &udp_map,
        custom_claude,
        custom_reject,
        lock_cf,
        claude_hosts,
    ))
}

/// 在已发现端点上实时拉取连接，返回明确错误原因
pub async fn try_get_live_claude_connections_on_result(
    ep: &MihomoEndpoint,
) -> Result<Vec<ClaudeConn>, String> {
    let http_res = mihomo_request(ep, "GET", "/connections", None).await;
    tokio::task::spawn_blocking(move || {
        let (custom_claude, custom_reject, lock_cf) = load_live_conn_domain_rules_cached();
        parse_live_connections_http_response(http_res, &custom_claude, &custom_reject, lock_cf)
    })
    .await
    .map_err(|e| {
        obs::join_failed("killswitch", "live_conns_join", &e);
        format!("实时连接解析任务调度失败: {e}")
    })?
}

/// 在已发现的 Mihomo 端点上实时拉取 Claude 相关连接，区分「拉取成功（含空列表）」与「请求/解析失败（None）」；
/// 供 500ms 防泄漏雷达与网页端流量追踪器在瞬态拉取失败时保留基线。
pub async fn try_get_live_claude_connections_on(ep: &MihomoEndpoint) -> Option<Vec<ClaudeConn>> {
    // swallow-ok: 失败已在 try_get_live_claude_connections_on_result 内部记录结构化失败日志，返回 None 保留基线
    try_get_live_claude_connections_on_result(ep).await.ok()
}

/// 在已发现的 Mihomo 端点上实时拉取 Claude 相关连接（失败回退空表，供内部非快照清零路径使用）
pub async fn get_live_claude_connections_on(ep: &MihomoEndpoint) -> Vec<ClaudeConn> {
    // swallow-ok: 失败已在 try_get_live_claude_connections_on_result 内部记录结构化失败日志，回退空表
    try_get_live_claude_connections_on_result(ep).await.unwrap_or_default()
}

/// M-03：实时拉取 Mihomo 中的 Claude 相关连接；端点未发现、请求失败、非 200、解析失败均返回明确 Err
pub async fn try_get_live_claude_connections() -> Result<Vec<ClaudeConn>, String> {
    let Some(ep) = discover_endpoint().await else {
        crate::logger::log_failure(
            "killswitch",
            "live_conns_endpoint_missing",
            "not_ready",
            None,
            "拉取实时连接失败：未检测到在线的 Clash Verge Mihomo 实例",
            None,
        );
        return Err("未检测到在线的 Clash Verge Mihomo 实例".to_string());
    };
    try_get_live_claude_connections_on_result(&ep).await
}

/// 兼容旧调用方（如只读预检辅助诊断）的空表兜底接口
pub async fn get_live_claude_connections() -> Vec<ClaudeConn> {
    // swallow-ok: 失败已在 try_get_live_claude_connections 内部记录结构化失败日志，回退空表
    try_get_live_claude_connections().await.unwrap_or_default()
}

/// 毫秒级掐断指定连接 ID (`DELETE /connections/{id}`)
pub async fn close_mihomo_connection(id: &str) -> Result<(), String> {
    let ep = discover_endpoint()
        .await
        .ok_or_else(|| "未检测到在线的 Clash Verge Mihomo 实例".to_string())?;
    let path = format!("/connections/{}", urlencoding::encode(id));
    let (status, body) = mihomo_request(&ep, "DELETE", &path, None).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("掐断连接失败 (HTTP {status}): {body}"))
    }
}

/// M-03：将已成功采集的实时连接打上已确认标记并计算未确认异常数；采集失败原样返回 Err 绝不静默清零
pub fn apply_fetched_live_connections(
    conns_res: Result<Vec<ClaudeConn>, String>,
    acked_ids: &HashSet<String>,
) -> Result<(Vec<ClaudeConn>, usize), String> {
    let mut conns = conns_res?;
    for c in &mut conns {
        if acked_ids.contains(&c.id) {
            c.acked = true;
        }
    }
    let live_anom = conns.iter().filter(|c| c.anomaly && !c.acked).count();
    Ok((conns, live_anom))
}

/// `ack_flow_anomalies` 登记 ID 并按采集结果决定是否重算异常数
pub fn register_acked_flow_ids_and_recompute(
    acked_set: &mut HashSet<String>,
    new_ids: Vec<String>,
    conns_res: Result<Vec<ClaudeConn>, String>,
) -> Option<usize> {
    for id in new_ids {
        if !id.is_empty() {
            acked_set.insert(id);
        }
    }
    match conns_res {
        Ok(conns) => {
            if acked_set.len() > 2000 {
                let live_ids: HashSet<&str> = conns.iter().map(|c| c.id.as_str()).collect();
                acked_set.retain(|id| live_ids.contains(id.as_str()));
            }
            let live_anom = conns
                .iter()
                .filter(|c| c.anomaly && !c.acked && !acked_set.contains(&c.id))
                .count();
            Some(live_anom)
        }
        Err(err) => {
            crate::logger::log_failure(
                "traffic",
                "ack_flow_recompute_skipped",
                "fetch_failed",
                None,
                format!("已登记已处理流量异常 ID，但复查实时连接失败跳过快照重算: {err}"),
                None,
            );
            None
        }
    }
}

/// `close_connection` 掐断成功后按复查结果决定是否重算快照异常数
pub fn recompute_after_close_connection(
    acked_ids: &HashSet<String>,
    conns_res: Result<Vec<ClaudeConn>, String>,
) -> Option<usize> {
    match conns_res {
        Ok(conns) => Some(
            conns
                .into_iter()
                .filter(|c| c.anomaly && !c.acked && !acked_ids.contains(&c.id))
                .count(),
        ),
        Err(err) => {
            crate::logger::log_failure(
                "traffic",
                "close_conn_recompute_skipped",
                "fetch_failed",
                None,
                format!("连接已掐断，但复查实时连接失败跳过快照重算: {err}"),
                None,
            );
            None
        }
    }
}

#[cfg(test)]
#[path = "live_conns_tests.rs"]
mod live_conns_tests;
