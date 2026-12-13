//! 官方状态页只读探测（单一 2500 ms 截止预算 + 离线可注入传输）与 `preflight_done` 结构化汇总派生。
//! - 本地代理未就绪（`mixed_port == None`）时直接跳过，严禁无代理直连暴露真实公网 IP；
//! - 严格区分未就绪、初始化、超时、请求、HTTP、解析、字段缺失、未知枚举与正常值，绝不假报 `"none"`；
//! - 禁止读取非 2xx 响应正文，禁止记录原始响应体、账号或凭据；`preflight_done` 每轮仅输出 1 次。

use crate::mihomo::ClaudeRuleAuditReport;
use crate::protocol::{FD_ERR_IPV6_LEAK, FD_ERR_LOG_POLLUTE, FD_ERR_PROXY_OFFLINE, FD_ERR_RULE_DRIFT};
use crate::state::{CheckPart, CheckStatus, GuardSnapshot, PreflightItem, PreflightReport};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, Instant};

use super::{AnthropicServiceStatus, PreflightTimings};

/// 官方状态页探测单一总截止预算（毫秒）
pub(crate) const STATUS_TIMEOUT_MS: u64 = 2500;
const OFFICIAL_STATUS_URL: &str = "https://status.anthropic.com/api/v2/summary.json";
const MSG_PROXY_NOT_READY: &str = "本地代理尚未就绪，已安全跳过官方状态页探测（防直连暴露真实 IP）";
const MSG_INIT_ERROR: &str = "状态探测初始化失败";
const MSG_UNAVAILABLE: &str = "官方状态页暂未响应";

/// 官方状态页结构化诊断摘要（挂入当轮唯一一条 `preflight_done.meta.officialStatus`）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OfficialStatusDiag {
    pub indicator: String,
    pub reason_code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub duration_ms: u64,
}

pub(crate) trait StatusClock: Send + Sync {
    fn elapsed_ms(&self) -> u64;
}

struct MonotonicStatusClock {
    origin: Instant,
}

impl StatusClock for MonotonicStatusClock {
    fn elapsed_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusSendError {
    Timeout,
    Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusBodyError {
    Timeout,
    Read,
}

/// 离线可注入的官方状态页传输抽象（覆盖代理校验、客户端构建、请求发送与响应体读取）
pub(crate) trait StatusTransport: Send + Sync {
    type ProxyHandle: Send;
    type ClientHandle: Send;
    type ResponseHandle: Send;

    fn parse_proxy(&self, proxy_url: &str) -> Result<Self::ProxyHandle, ()>;
    fn build_client(&self, proxy: Self::ProxyHandle, timeout_ms: u64) -> Result<Self::ClientHandle, ()>;
    fn send_get(
        &self,
        client: Self::ClientHandle,
        url: &'static str,
        budget_ms: u64,
    ) -> impl Future<Output = Result<(u16, Self::ResponseHandle), StatusSendError>> + Send;
    fn read_body(
        &self,
        resp: Self::ResponseHandle,
        budget_ms: u64,
    ) -> impl Future<Output = Result<Vec<u8>, StatusBodyError>> + Send;
}

struct ReqwestStatusTransport;

impl StatusTransport for ReqwestStatusTransport {
    type ProxyHandle = reqwest::Proxy;
    type ClientHandle = reqwest::Client;
    type ResponseHandle = reqwest::Response;

    fn parse_proxy(&self, proxy_url: &str) -> Result<Self::ProxyHandle, ()> {
        if proxy_url.trim().is_empty() { return Err(()); }
        reqwest::Proxy::all(proxy_url).map_err(|_| ())
    }

    fn build_client(&self, proxy: Self::ProxyHandle, timeout_ms: u64) -> Result<Self::ClientHandle, ()> {
        reqwest::Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_millis(timeout_ms))
            .user_agent(super::NEUTRAL_HTTP_PROBE_UA)
            .build()
            .map_err(|_| ())
    }

    async fn send_get(&self, client: Self::ClientHandle, url: &'static str, budget_ms: u64) -> Result<(u16, Self::ResponseHandle), StatusSendError> {
        match tokio::time::timeout(Duration::from_millis(budget_ms), client.get(url).send()).await {
            Err(_) => Err(StatusSendError::Timeout),
            Ok(Err(e)) if e.is_timeout() => Err(StatusSendError::Timeout),
            Ok(Err(_)) => Err(StatusSendError::Request),
            Ok(Ok(resp)) => Ok((resp.status().as_u16(), resp)),
        }
    }

    async fn read_body(&self, resp: Self::ResponseHandle, budget_ms: u64) -> Result<Vec<u8>, StatusBodyError> {
        match tokio::time::timeout(Duration::from_millis(budget_ms), resp.bytes()).await {
            Err(_) => Err(StatusBodyError::Timeout),
            Ok(Err(e)) if e.is_timeout() => Err(StatusBodyError::Timeout),
            Ok(Err(_)) => Err(StatusBodyError::Read),
            Ok(Ok(bytes)) => Ok(bytes.to_vec()),
        }
    }
}

fn unknown_status_pair(reason_code: &'static str, http_status: Option<u16>, duration_ms: u64, description: &str) -> (AnthropicServiceStatus, OfficialStatusDiag) {
    (
        AnthropicServiceStatus { indicator: "unknown".into(), description: description.into() },
        OfficialStatusDiag { indicator: "unknown".into(), reason_code, http_status, duration_ms },
    )
}

fn is_valid_status_indicator(norm: &str) -> bool {
    matches!(norm, "none" | "minor" | "major" | "critical" | "maintenance")
}

fn parse_official_status_payload(raw_bytes: &[u8], http_code: u16, duration_ms: u64) -> (AnthropicServiceStatus, OfficialStatusDiag) {
    let Ok(val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return unknown_status_pair("parse_error", Some(http_code), duration_ms, MSG_UNAVAILABLE);
    };
    let Some(status_obj) = val.get("status").and_then(Value::as_object) else {
        return unknown_status_pair("missing_field", Some(http_code), duration_ms, MSG_UNAVAILABLE);
    };
    let Some(raw_ind) = status_obj.get("indicator").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) else {
        return unknown_status_pair("missing_field", Some(http_code), duration_ms, MSG_UNAVAILABLE);
    };
    let norm = raw_ind.trim().to_ascii_lowercase();
    if !is_valid_status_indicator(&norm) {
        return unknown_status_pair("unknown_indicator", Some(http_code), duration_ms, MSG_UNAVAILABLE);
    }
    let raw_desc = status_obj.get("description").and_then(Value::as_str).unwrap_or("");
    let fallback_desc = if raw_desc.trim().is_empty() && norm == "maintenance" { "系统维护中" } else { raw_desc };
    let description = super::translate_anthropic_status_zh(&norm, fallback_desc);
    (
        AnthropicServiceStatus { indicator: norm.clone(), description },
        OfficialStatusDiag { indicator: norm, reason_code: "ok", http_status: Some(http_code), duration_ms },
    )
}

/// 使用可注入时钟与传输层执行官方状态页探测（供离线确定性单测直接验证）
pub(crate) async fn probe_official_status_with<C: StatusClock, T: StatusTransport>(
    mixed_port: Option<u16>,
    clock: &C,
    transport: &T,
) -> (AnthropicServiceStatus, OfficialStatusDiag) {
    let Some(port) = mixed_port else {
        return unknown_status_pair("proxy_not_ready", None, clock.elapsed_ms(), MSG_PROXY_NOT_READY);
    };
    if port == 0 {
        return unknown_status_pair("init_error", None, clock.elapsed_ms(), MSG_INIT_ERROR);
    }
    let Ok(proxy) = transport.parse_proxy(&format!("http://127.0.0.1:{port}")) else {
        return unknown_status_pair("init_error", None, clock.elapsed_ms(), MSG_INIT_ERROR);
    };
    let Ok(client) = transport.build_client(proxy, STATUS_TIMEOUT_MS) else {
        return unknown_status_pair("init_error", None, clock.elapsed_ms(), MSG_INIT_ERROR);
    };

    let rem_send = STATUS_TIMEOUT_MS.saturating_sub(clock.elapsed_ms());
    if rem_send == 0 {
        return unknown_status_pair("timeout", None, clock.elapsed_ms(), MSG_UNAVAILABLE);
    }
    let (code, resp_handle) = match transport.send_get(client, OFFICIAL_STATUS_URL, rem_send).await {
        Ok(pair) => pair,
        Err(StatusSendError::Timeout) => return unknown_status_pair("timeout", None, clock.elapsed_ms(), MSG_UNAVAILABLE),
        Err(StatusSendError::Request) => return unknown_status_pair("request_error", None, clock.elapsed_ms(), MSG_UNAVAILABLE),
    };

    // 非 2xx 状态码绝不读取响应正文，防止异常网关页面耗时或泄露敏感信息
    if !(200..300).contains(&code) {
        return unknown_status_pair("http_error", Some(code), clock.elapsed_ms(), MSG_UNAVAILABLE);
    }
    let rem_body = STATUS_TIMEOUT_MS.saturating_sub(clock.elapsed_ms());
    if rem_body == 0 {
        return unknown_status_pair("timeout", Some(code), clock.elapsed_ms(), MSG_UNAVAILABLE);
    }
    match transport.read_body(resp_handle, rem_body).await {
        Ok(bytes) => parse_official_status_payload(&bytes, code, clock.elapsed_ms()),
        Err(StatusBodyError::Timeout) => unknown_status_pair("timeout", Some(code), clock.elapsed_ms(), MSG_UNAVAILABLE),
        Err(StatusBodyError::Read) => unknown_status_pair("parse_error", Some(code), clock.elapsed_ms(), MSG_UNAVAILABLE),
    }
}

/// 生产入口：经本地 Clash 混合端口探测 Anthropic 官方状态页并返回结构化诊断摘要
pub(crate) async fn probe_official_status(mixed_port: Option<u16>) -> (AnthropicServiceStatus, OfficialStatusDiag) {
    let clock = MonotonicStatusClock { origin: Instant::now() };
    probe_official_status_with(mixed_port, &clock, &ReqwestStatusTransport).await
}

/// 统计预检条目 Must/Opt 通过数与总数：`(must_passed, must_total, opt_passed, opt_total, must_fail)`
pub(crate) fn count_preflight_parts(items: &[PreflightItem]) -> (u32, u32, u32, u32, u32) {
    let (mut must_passed, mut must_total, mut opt_passed, mut opt_total) = (0u32, 0u32, 0u32, 0u32);
    for item in items {
        match item.part {
            CheckPart::Must => {
                must_total += 1;
                if item.status == CheckStatus::Ok { must_passed += 1; }
            }
            CheckPart::Opt => {
                opt_total += 1;
                if item.status == CheckStatus::Ok { opt_passed += 1; }
            }
        }
    }
    (must_passed, must_total, opt_passed, opt_total, must_total.saturating_sub(must_passed))
}

/// 显式分项实测耗时表：未登记的条目保持 `None`，绝不伪填 `0`
#[derive(Debug, Clone, Default)]
pub(crate) struct ItemDurationTable {
    entries: HashMap<&'static str, u64>,
}

impl ItemDurationTable {
    pub(crate) fn insert(&mut self, item_id: &'static str, duration_ms: u64) {
        self.entries.insert(item_id, duration_ms);
    }

    pub(crate) fn get(&self, item_id: &str) -> Option<u64> {
        self.entries.get(item_id).copied()
    }

    pub(crate) fn from_timings(t: &PreflightTimings) -> Self {
        let mut table = Self::default();
        for (id, ms) in [
            ("node_proxy", t.probe_proxy_ms), ("node_group", t.probe_group_ms), ("node_tun", t.tun_ms),
            ("node_dns", t.dns_ms), ("node_geo", t.exit_geo_ms), ("opt_exit_geo", t.exit_geo_ms),
            ("sys_ipv6", t.ipv6_ms), ("sys_env", t.sys_env_ms), ("sys_location", t.location_ms),
            ("claude_ban", t.ban_log_ms), ("claude_acct", t.single_acct_ms), ("claude_endpoint", t.endpoint_ms),
            ("claude_tel", t.privacy_ms), ("opt_boot", t.startup_ms), ("opt_ntp", t.ntp_ms),
            ("opt_fw", t.firewall_ms), ("opt_webrtc", t.webrtc_ms), ("opt_tz", t.timezone_ms),
            ("opt_browser_ext", t.browser_ext_ms),
        ] {
            table.insert(id, ms);
        }
        table
    }
}

/// 当轮预检结构化原因信号集合（禁止通过脆弱中文自然语言猜测失败原因）
#[derive(Debug, Clone, Default)]
pub(crate) struct StructuredReasonSignals<'a> {
    pub clash_online: bool,
    pub endpoint_kind: &'a str,
    pub node_is_blocked: bool,
    pub geo_blocked: bool,
    pub cf_blocked: bool,
    pub geo_source_failed: bool,
    pub landing_drifted: bool,
    pub oauth_triggered: bool,
    pub ban_triggered: bool,
    pub acct_conflict: bool,
    pub endpoint_risk: bool,
    pub boot_risk: bool,
    pub rule_audit: Option<&'a ClaudeRuleAuditReport>,
}

/// 单项未通过（`Warn` / `Fail`）条目的结构化诊断明细
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FailedItemDetail {
    pub id: String,
    pub part: &'static str,
    pub status: &'static str,
    pub stage: &'static str,
    #[serde(rename = "reasonCode")]
    pub reason_code: &'static str,
    #[serde(rename = "durationMs", skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// 按真实 `report.items` 派生的预检统计与失败明细（供单测直接断言计数与状态一致性）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PreflightDoneSummary<'a> {
    pub must_passed: u32,
    pub must_total: u32,
    pub must_failed: u32,
    pub has_must_failure: bool,
    pub opt_passed: u32,
    pub opt_total: u32,
    pub opt_failed: u32,
    pub failed_must: Vec<&'a str>,
    pub failed_opt: Vec<&'a str>,
    pub failed_details: Vec<FailedItemDetail>,
}

pub(crate) fn map_item_stage(item_id: &str) -> &'static str {
    match item_id {
        "node_proxy" => "proxy_port",
        "node_group" => "rule_audit",
        "node_tun" => "tun_adapter",
        "node_dns" => "dns_probe",
        "node_geo" | "opt_exit_geo" => "exit_geo",
        "sys_ipv6" | "sys_env" | "sys_location" => "system_env",
        "claude_ban" | "claude_acct" | "claude_endpoint" | "claude_tel" => "claude_hygiene",
        "opt_boot" | "opt_ntp" | "opt_fw" | "opt_webrtc" | "opt_tz" | "opt_browser_ext" => "advisory_env",
        _ => "unknown",
    }
}

fn extract_protocol_code(summary: &str, evidence: &str) -> Option<&'static str> {
    let has = |t: &str| summary.contains(t) || evidence.contains(t);
    if has("[FD-E101]") || has(FD_ERR_PROXY_OFFLINE) { Some("proxy_offline") }
    else if has("[FD-E102]") || has(FD_ERR_RULE_DRIFT) { Some("rule_drift") }
    else if has("[FD-E201]") || has(FD_ERR_IPV6_LEAK) { Some("ipv6_leak") }
    else if has("[FD-E301]") || has(FD_ERR_LOG_POLLUTE) { Some("env_or_log_pollute") }
    else { None }
}

fn extract_dns_probe_reason(evidence: &str) -> Option<&'static str> {
    for line in evidence.lines().filter(|l| l.starts_with("Real DNS Probe")) {
        if line.contains("outcome=timeout") { return Some("dns_timeout"); }
        if line.contains("outcome=real_ipv6") { return Some("dns_real_ipv6"); }
        if line.contains("outcome=real_ip") { return Some("dns_real_ip"); }
        if line.contains("outcome=error") { return Some("dns_error"); }
    }
    None
}

fn derive_rule_audit_reason(audit: &ClaudeRuleAuditReport) -> Option<&'static str> {
    if !audit.core_domains_hijacked.is_empty() { Some("core_rule_hijacked") }
    else if !audit.core_domains_missing.is_empty() { Some("core_rule_missing") }
    else if !audit.exit_probe_missing.is_empty() { Some("exit_probe_rule_missing") }
    else if !audit.quic_block_missing.is_empty() { Some("quic_rule_missing") }
    else if !audit.telemetry_escape_items.is_empty() { Some("telemetry_rule_escape") }
    else if audit.dns_ipv6_enabled { Some("dns_ipv6_enabled") }
    else if audit.find_process_mode_off { Some("find_process_mode_off") }
    else if audit.script_drift_reason.is_some() { Some("script_drift") }
    else if audit.has_required_upgrade_gap() { Some("rule_upgrade_required") }
    else { None }
}

fn has_api_unreachable(evidence: &str) -> bool {
    evidence
        .lines()
        .find_map(|l| l.strip_prefix("Anthropic API (api.anthropic.com): "))
        .is_some_and(|v| !v.trim_start().starts_with("可达"))
}

fn has_dual_stack_split(evidence: &str) -> bool {
    evidence
        .lines()
        .any(|l| l.split_once(" | Split: ").is_some_and(|(_, tail)| !tail.trim().ends_with("Consistent")))
}

/// 严格从结构化布尔/枚举信号与确定性 ASCII 协议码/探针键提取原因码；无结构化证据时一律返回 `"unknown"`
pub(crate) fn derive_structured_reason_code(item: &PreflightItem, signals: &StructuredReasonSignals<'_>) -> &'static str {
    let ev = item.evidence.as_str();
    let specific = match item.id.as_str() {
        "node_proxy" if !signals.clash_online && signals.endpoint_kind == "none" => Some("endpoint_not_found"),
        "node_proxy" if !signals.clash_online => Some("proxy_offline"),
        "node_group" if !signals.clash_online => Some("proxy_offline"),
        "node_group" if signals.node_is_blocked => Some("blocked_node"),
        "node_group" => signals.rule_audit.and_then(derive_rule_audit_reason),
        "node_tun" if ev.contains("Mihomo tun.enable: false") => Some("tun_disabled"),
        "node_tun" if ev.contains("Wintun Adapter: NOT FOUND") || ev.contains("Wintun / Mihomo Adapter: Inactive") => Some("wintun_missing"),
        "node_tun" if ev.contains("TUN Route Bypass Risks:") => Some("tun_route_bypass"),
        "node_tun" if !signals.clash_online => Some("proxy_offline"),
        "node_dns" => extract_dns_probe_reason(ev).or(if !signals.clash_online { Some("proxy_offline") } else { None }),
        "node_geo" | "opt_exit_geo" => {
            if !signals.clash_online { Some("proxy_offline") }
            else if signals.cf_blocked { Some("cf_blocked") }
            else if signals.geo_blocked || signals.node_is_blocked { Some("geo_blocked") }
            else if signals.geo_source_failed { Some("geo_probe_failed") }
            else if item.id == "node_geo" && has_api_unreachable(ev) { Some("api_unreachable") }
            else if ev.contains("Multi-IP Pool: YES") { Some("multi_ip_pool") }
            else if item.id == "opt_exit_geo" && has_dual_stack_split(ev) { Some("dual_stack_split") }
            else if signals.landing_drifted { Some("landing_drifted") }
            else if item.id == "opt_exit_geo" && signals.rule_audit.is_some_and(|a| !a.advisory_cross_group_conflicts().is_empty()) {
                Some("cross_group_conflict")
            } else { None }
        }
        "sys_env" if signals.oauth_triggered => Some("third_party_env_conflict"),
        "claude_ban" if signals.ban_triggered => Some("ban_contamination"),
        "claude_acct" if signals.acct_conflict => Some("multi_account_conflict"),
        "claude_endpoint" if signals.endpoint_risk => Some("unofficial_endpoint"),
        "opt_boot" if signals.boot_risk => Some("claude_autostart_risk"),
        _ => None,
    };
    specific.or_else(|| extract_protocol_code(&item.summary, ev)).unwrap_or("unknown")
}

/// 纯函数：按真实 `report.items` 的分组与 `status != CheckStatus::Ok` 派生全部计数与失败明细
pub(crate) fn build_preflight_summary<'a>(
    report: &'a PreflightReport,
    signals: &StructuredReasonSignals<'_>,
    durations: &ItemDurationTable,
) -> PreflightDoneSummary<'a> {
    let (mut must_total, mut must_passed, mut opt_total, mut opt_passed) = (0u32, 0u32, 0u32, 0u32);
    let (mut failed_must, mut failed_opt, mut failed_details) = (Vec::new(), Vec::new(), Vec::new());

    for item in &report.items {
        let part_label = match item.part {
            CheckPart::Must => {
                must_total += 1;
                if item.status == CheckStatus::Ok { must_passed += 1; } else { failed_must.push(item.id.as_str()); }
                "must"
            }
            CheckPart::Opt => {
                opt_total += 1;
                if item.status == CheckStatus::Ok { opt_passed += 1; } else { failed_opt.push(item.id.as_str()); }
                "opt"
            }
        };
        let status_label = match item.status {
            CheckStatus::Ok => continue,
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        };
        failed_details.push(FailedItemDetail {
            id: item.id.clone(),
            part: part_label,
            status: status_label,
            stage: map_item_stage(&item.id),
            reason_code: derive_structured_reason_code(item, signals),
            duration_ms: durations.get(&item.id),
        });
    }

    let must_failed = must_total.saturating_sub(must_passed);
    let opt_failed = opt_total.saturating_sub(opt_passed);
    debug_assert_eq!(must_failed as usize, failed_must.len());
    debug_assert_eq!(opt_failed as usize, failed_opt.len());

    PreflightDoneSummary {
        must_passed, must_total, must_failed, has_must_failure: must_failed > 0,
        opt_passed, opt_total, opt_failed, failed_must, failed_opt, failed_details,
    }
}

/// 纯函数：组装 `preflight_done` 结构化 `meta` JSON（100% 保留既有 11 个字段，向后兼容追加 6 个诊断字段）
pub(crate) fn build_preflight_done_meta(
    summary: &PreflightDoneSummary<'_>,
    bg_claude_procs: u32,
    region: &str,
    timings: &PreflightTimings,
    official_status: &OfficialStatusDiag,
    signals: &StructuredReasonSignals<'_>,
) -> Value {
    json!({
        "endpointKind": signals.endpoint_kind,
        "bgClaudeProcs": bg_claude_procs,
        "mustPassed": summary.must_passed,
        "mustTotal": summary.must_total,
        "optPassed": summary.opt_passed,
        "optTotal": summary.opt_total,
        "region": region,
        "landingDrifted": signals.landing_drifted,
        "cfBlocked": signals.cf_blocked,
        "failedMust": summary.failed_must,
        "timingsMs": timings,
        "hasMustFailure": summary.has_must_failure,
        "mustFailed": summary.must_failed,
        "optFailed": summary.opt_failed,
        "failedOpt": summary.failed_opt,
        "failedDetails": summary.failed_details,
        "officialStatus": official_status,
    })
}

/// 每轮预检收尾发射唯一一条 `preflight_done` 结构化日志
pub(crate) fn emit_preflight_done(
    report: &PreflightReport,
    snapshot: &GuardSnapshot,
    timings: &PreflightTimings,
    official_status: &OfficialStatusDiag,
    signals: &StructuredReasonSignals<'_>,
) {
    let durations = ItemDurationTable::from_timings(timings);
    let summary = build_preflight_summary(report, signals, &durations);
    let meta = build_preflight_done_meta(&summary, snapshot.bg_claude_procs, &snapshot.region_code, timings, official_status, signals);
    let msg = format!(
        "{} 项真实探针完成 ({}ms) | ep={} | claude={} | must={}/{} | opt={}/{} | node={} ({}) | ip={} | status={} | failed_must={:?}",
        report.items.len(), timings.total_ms, signals.endpoint_kind, snapshot.bg_claude_procs,
        summary.must_passed, summary.must_total, summary.opt_passed, summary.opt_total,
        snapshot.current_node, snapshot.region_code, snapshot.exit_ip_masked,
        snapshot.anthropic_status_indicator, summary.failed_must
    );
    crate::logger::log_event("INFO", "preflight", "preflight_done", Some(timings.total_ms), msg, Some(meta));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const MUST_IDS: [&str; 12] = [
        "node_proxy", "node_group", "node_tun", "node_dns", "node_geo", "sys_ipv6",
        "sys_env", "sys_location", "claude_ban", "claude_acct", "claude_endpoint", "claude_tel",
    ];
    const OPT_IDS: [&str; 7] = [
        "opt_boot", "opt_ntp", "opt_fw", "opt_webrtc", "opt_tz", "opt_exit_geo", "opt_browser_ext",
    ];

    fn make_item(id: &str, part: CheckPart, status: CheckStatus) -> PreflightItem {
        PreflightItem {
            id: id.into(), part, cat: "test".into(), icon: "shield".into(), mode: "auto".into(),
            title: format!("Title {id}"), status,
            summary: "仅包含自然语言描述而不含结构化错误码".into(),
            evidence: "自然语言补充说明".into(),
            guide: String::new(), fix_label: None, is_kill_item: false, is_failover: false,
        }
    }

    fn make_full_19_report() -> PreflightReport {
        let mut items = Vec::with_capacity(19);
        for id in MUST_IDS { items.push(make_item(id, CheckPart::Must, CheckStatus::Ok)); }
        for id in OPT_IDS { items.push(make_item(id, CheckPart::Opt, CheckStatus::Ok)); }
        PreflightReport { checked_at: "2026-12-13 16:00:00".into(), stage: "v1.6".into(), items }
    }

    struct FakeClock(AtomicU64);
    impl FakeClock {
        fn new(ms: u64) -> Self { Self(AtomicU64::new(ms)) }
        fn advance(&self, delta: u64) { self.0.fetch_add(delta, Ordering::SeqCst); }
    }
    impl StatusClock for FakeClock {
        fn elapsed_ms(&self) -> u64 { self.0.load(Ordering::SeqCst) }
    }

    #[derive(Clone)]
    enum FakeStep {
        ProxyErr,
        BuildErr,
        SendTimeout(u64),
        SendRequestErr(u64),
        BodyErr { code: u16, send_ms: u64, body_ms: u64, err: StatusBodyError },
        HttpResp { code: u16, send_ms: u64, body_ms: u64, body: Vec<u8> },
    }

    struct FakeStatusTransport<'a> {
        clock: &'a FakeClock,
        step: FakeStep,
        send_calls: AtomicUsize,
        body_calls: AtomicUsize,
    }

    impl<'a> FakeStatusTransport<'a> {
        fn new(clock: &'a FakeClock, step: FakeStep) -> Self {
            Self { clock, step, send_calls: AtomicUsize::new(0), body_calls: AtomicUsize::new(0) }
        }
        fn resp(clock: &'a FakeClock, code: u16, send_ms: u64, body_ms: u64, body: impl Into<Vec<u8>>) -> Self {
            Self::new(clock, FakeStep::HttpResp { code, send_ms, body_ms, body: body.into() })
        }
    }

    impl StatusTransport for FakeStatusTransport<'_> {
        type ProxyHandle = String;
        type ClientHandle = ();
        type ResponseHandle = (u64, Vec<u8>, Option<StatusBodyError>);

        fn parse_proxy(&self, proxy_url: &str) -> Result<Self::ProxyHandle, ()> {
            assert!(proxy_url.starts_with("http://127.0.0.1:"), "必须严格绑定本地回环代理");
            if matches!(self.step, FakeStep::ProxyErr) { Err(()) } else { Ok(proxy_url.to_string()) }
        }

        fn build_client(&self, _proxy: Self::ProxyHandle, timeout_ms: u64) -> Result<(), ()> {
            assert_eq!(timeout_ms, STATUS_TIMEOUT_MS);
            if matches!(self.step, FakeStep::BuildErr) { Err(()) } else { Ok(()) }
        }

        async fn send_get(&self, _client: (), url: &'static str, budget_ms: u64) -> Result<(u16, Self::ResponseHandle), StatusSendError> {
            assert_eq!(url, OFFICIAL_STATUS_URL);
            assert!(budget_ms <= STATUS_TIMEOUT_MS);
            self.send_calls.fetch_add(1, Ordering::SeqCst);
            match &self.step {
                FakeStep::SendTimeout(ms) => { self.clock.advance(*ms); Err(StatusSendError::Timeout) }
                FakeStep::SendRequestErr(ms) => { self.clock.advance(*ms); Err(StatusSendError::Request) }
                FakeStep::BodyErr { code, send_ms, body_ms, err } => {
                    self.clock.advance(*send_ms);
                    Ok((*code, (*body_ms, Vec::new(), Some(*err))))
                }
                FakeStep::HttpResp { code, send_ms, body_ms, body } => {
                    self.clock.advance(*send_ms);
                    Ok((*code, (*body_ms, body.clone(), None)))
                }
                FakeStep::ProxyErr | FakeStep::BuildErr => unreachable!(),
            }
        }

        async fn read_body(&self, resp: Self::ResponseHandle, budget_ms: u64) -> Result<Vec<u8>, StatusBodyError> {
            assert!(budget_ms <= STATUS_TIMEOUT_MS);
            self.body_calls.fetch_add(1, Ordering::SeqCst);
            self.clock.advance(resp.0);
            resp.2.map_or(Ok(resp.1), Err)
        }
    }

    #[test]
    fn preflight_summary_all_passed_preserves_legacy_fields_and_zero_failures() {
        let report = make_full_19_report();
        let signals = StructuredReasonSignals { clash_online: true, endpoint_kind: "named_pipe", ..Default::default() };
        let timings = PreflightTimings { total_ms: 312, ..Default::default() };
        let summary = build_preflight_summary(&report, &signals, &ItemDurationTable::from_timings(&timings));
        let official = OfficialStatusDiag { indicator: "none".into(), reason_code: "ok", http_status: Some(200), duration_ms: 85 };
        let meta = build_preflight_done_meta(&summary, 2, "US", &timings, &official, &signals);

        assert_eq!(count_preflight_parts(&report.items), (12, 12, 7, 7, 0));
        assert_eq!((&meta["endpointKind"], &meta["bgClaudeProcs"], &meta["region"]), (&json!("named_pipe"), &json!(2), &json!("US")));
        assert_eq!((&meta["mustPassed"], &meta["mustTotal"], &meta["optPassed"], &meta["optTotal"]), (&json!(12), &json!(12), &json!(7), &json!(7)));
        assert_eq!((&meta["landingDrifted"], &meta["cfBlocked"], &meta["failedMust"]), (&json!(false), &json!(false), &json!([])));
        assert!(meta["timingsMs"].is_object() && meta["timingsMs"]["totalMs"] == json!(312));
        assert_eq!((&meta["hasMustFailure"], &meta["mustFailed"], &meta["optFailed"]), (&json!(false), &json!(0), &json!(0)));
        assert_eq!((&meta["failedOpt"], &meta["failedDetails"]), (&json!([]), &json!([])));
        assert_eq!(meta["officialStatus"], json!({ "indicator": "none", "reasonCode": "ok", "httpStatus": 200, "durationMs": 85 }));
    }

    #[test]
    fn preflight_summary_advisory_only_failures_keep_warn_vs_fail_and_align_counts() {
        let mut report = make_full_19_report();
        report.items.iter_mut().find(|i| i.id == "opt_boot").unwrap().status = CheckStatus::Warn;
        report.items.iter_mut().find(|i| i.id == "opt_tz").unwrap().status = CheckStatus::Fail;

        let signals = StructuredReasonSignals { clash_online: true, endpoint_kind: "named_pipe", boot_risk: true, ..Default::default() };
        let mut durations = ItemDurationTable::default();
        durations.insert("opt_boot", 18);
        durations.insert("opt_tz", 4);

        let summary = build_preflight_summary(&report, &signals, &durations);
        assert!(!summary.has_must_failure && summary.must_failed == 0 && summary.failed_must.is_empty());
        assert_eq!((summary.opt_total, summary.opt_passed, summary.opt_failed), (7, 5, 2));
        assert_eq!(summary.opt_failed, summary.opt_total - summary.opt_passed);
        assert_eq!(summary.opt_failed as usize, summary.failed_opt.len());
        assert_eq!(summary.failed_opt, vec!["opt_boot", "opt_tz"]);
        assert_eq!(summary.failed_details.len(), 2);
        assert_eq!((summary.failed_details[0].id.as_str(), summary.failed_details[0].part, summary.failed_details[0].status, summary.failed_details[0].stage, summary.failed_details[0].reason_code), ("opt_boot", "opt", "warn", "advisory_env", "claude_autostart_risk"));
        assert_eq!((summary.failed_details[1].id.as_str(), summary.failed_details[1].part, summary.failed_details[1].status, summary.failed_details[1].reason_code), ("opt_tz", "opt", "fail", "unknown"));
    }

    #[test]
    fn preflight_summary_must_and_mixed_failures_align_counts_and_never_fake_zero_duration() {
        let mut report = make_full_19_report();
        let dns = report.items.iter_mut().find(|i| i.id == "node_dns").unwrap();
        dns.status = CheckStatus::Fail;
        dns.evidence = "Real DNS Probe (api.anthropic.com): 104.18.0.1 [A] outcome=real_ip ms=9".into();

        let geo = report.items.iter_mut().find(|i| i.id == "node_geo").unwrap();
        geo.status = CheckStatus::Fail;
        geo.evidence = "Exit IP: 104.28.*.* (US · Whitelisted)\nAnthropic API (api.anthropic.com): 超时未响应 (4500ms)".into();

        let ipv6 = report.items.iter_mut().find(|i| i.id == "sys_ipv6").unwrap();
        ipv6.status = CheckStatus::Warn;
        ipv6.summary = "[FD-E201] Teredo tunnel active".into();

        let loc = report.items.iter_mut().find(|i| i.id == "sys_location").unwrap();
        loc.status = CheckStatus::Fail;
        loc.summary = "系统定位权限处于开启状态".into();

        let opt_geo = report.items.iter_mut().find(|i| i.id == "opt_exit_geo").unwrap();
        opt_geo.status = CheckStatus::Warn;
        opt_geo.evidence = "Claude Edge Trace (claude.ai): US | Multi-IP Pool: NO | Split: IPv6 JP != IPv4 US".into();

        let signals = StructuredReasonSignals { clash_online: true, endpoint_kind: "http", ..Default::default() };
        let mut durations = ItemDurationTable::default();
        durations.insert("node_dns", 0); // 真实测得 Some(0) 必须保留 0
        durations.insert("opt_exit_geo", 420); // node_geo / sys_ipv6 / sys_location 未登记计时槽位 -> 保持 None

        let summary = build_preflight_summary(&report, &signals, &durations);
        assert!(summary.has_must_failure);
        assert_eq!((summary.must_total, summary.must_passed, summary.must_failed), (12, 8, 4));
        assert_eq!(summary.must_failed, summary.must_total - summary.must_passed);
        assert_eq!(summary.failed_must, vec!["node_dns", "node_geo", "sys_ipv6", "sys_location"]);
        assert_eq!(summary.opt_failed, summary.opt_total - summary.opt_passed);
        assert_eq!(summary.failed_opt, vec!["opt_exit_geo"]);

        let arr = serde_json::to_value(&summary.failed_details).unwrap();
        assert_eq!(arr[0], json!({ "id": "node_dns", "part": "must", "status": "fail", "stage": "dns_probe", "reasonCode": "dns_real_ip", "durationMs": 0 }));
        assert_eq!(arr[1], json!({ "id": "node_geo", "part": "must", "status": "fail", "stage": "exit_geo", "reasonCode": "api_unreachable" }));
        assert!(arr[1].get("durationMs").is_none());
        assert_eq!(arr[2], json!({ "id": "sys_ipv6", "part": "must", "status": "warn", "stage": "system_env", "reasonCode": "ipv6_leak" }));
        assert!(arr[2].get("durationMs").is_none());
        assert_eq!(arr[3], json!({ "id": "sys_location", "part": "must", "status": "fail", "stage": "system_env", "reasonCode": "unknown" }));
        assert!(arr[3].get("durationMs").is_none());
        assert_eq!(arr[4], json!({ "id": "opt_exit_geo", "part": "opt", "status": "warn", "stage": "exit_geo", "reasonCode": "dual_stack_split", "durationMs": 420 }));
        let mut pool_item = make_item("opt_exit_geo", CheckPart::Opt, CheckStatus::Warn);
        pool_item.evidence = "Claude Edge Trace (claude.ai): US | Multi-IP Pool: YES | Split: Consistent".into();
        assert_eq!(derive_structured_reason_code(&pool_item, &signals), "multi_ip_pool");
    }

    #[tokio::test]
    async fn official_status_covers_not_ready_init_timeout_request_http_and_parse_errors() {
        let c0 = FakeClock::new(0);
        let t0 = FakeStatusTransport::new(&c0, FakeStep::ProxyErr);
        let (st, diag) = probe_official_status_with(None, &c0, &t0).await;
        assert_eq!((st.indicator.as_str(), diag.reason_code, diag.http_status, t0.send_calls.load(Ordering::SeqCst)), ("unknown", "proxy_not_ready", None, 0));

        for step in [FakeStep::ProxyErr, FakeStep::BuildErr] {
            let c = FakeClock::new(3);
            let t = FakeStatusTransport::new(&c, step);
            let (st, diag) = probe_official_status_with(Some(7897), &c, &t).await;
            assert_eq!((st.indicator.as_str(), diag.reason_code, diag.http_status, t.send_calls.load(Ordering::SeqCst)), ("unknown", "init_error", None, 0));
        }

        let c_to1 = FakeClock::new(0);
        let (st1, diag1) = probe_official_status_with(Some(7897), &c_to1, &FakeStatusTransport::new(&c_to1, FakeStep::SendTimeout(2500))).await;
        assert_eq!((st1.indicator.as_str(), diag1.reason_code, diag1.http_status, diag1.duration_ms), ("unknown", "timeout", None, 2500));

        let c_to2 = FakeClock::new(0);
        let t_to2 = FakeStatusTransport::new(&c_to2, FakeStep::BodyErr { code: 200, send_ms: 900, body_ms: 1600, err: StatusBodyError::Timeout });
        let (st2, diag2) = probe_official_status_with(Some(7897), &c_to2, &t_to2).await;
        assert_eq!((st2.indicator.as_str(), diag2.reason_code, diag2.http_status), ("unknown", "timeout", Some(200)));

        let c_req = FakeClock::new(0);
        let (st_r, diag_r) = probe_official_status_with(Some(7897), &c_req, &FakeStatusTransport::new(&c_req, FakeStep::SendRequestErr(45))).await;
        assert_eq!((st_r.indicator.as_str(), diag_r.reason_code, diag_r.http_status), ("unknown", "request_error", None));

        let secret_body = b"<html>503 token=sk-ant-sid01-SYNTHETIC_SECRET_999 user=alice@corp</html>".to_vec();
        let c_http = FakeClock::new(0);
        let t_http = FakeStatusTransport::resp(&c_http, 503, 60, 10, secret_body.clone());
        let (st_h, diag_h) = probe_official_status_with(Some(7897), &c_http, &t_http).await;
        assert_eq!((st_h.indicator.as_str(), diag_h.reason_code, diag_h.http_status, t_http.body_calls.load(Ordering::SeqCst)), ("unknown", "http_error", Some(503), 0));

        let c_parse = FakeClock::new(0);
        let (st_p, diag_p) = probe_official_status_with(Some(7897), &c_parse, &FakeStatusTransport::resp(&c_parse, 200, 50, 12, secret_body)).await;
        assert_eq!((st_p.indicator.as_str(), diag_p.reason_code, diag_p.http_status), ("unknown", "parse_error", Some(200)));
        let dumped = format!("{}|{}", serde_json::to_string(&st_p).unwrap(), serde_json::to_string(&diag_p).unwrap());
        assert!(!dumped.contains("SYNTHETIC_SECRET") && !dumped.contains("sk-ant-") && !dumped.contains("alice@corp"));

        let c_re = FakeClock::new(0);
        let (_, diag_re) = probe_official_status_with(Some(7897), &c_re, &FakeStatusTransport::new(&c_re, FakeStep::BodyErr { code: 200, send_ms: 40, body_ms: 15, err: StatusBodyError::Read })).await;
        assert_eq!((diag_re.reason_code, diag_re.http_status), ("parse_error", Some(200)));
    }

    #[tokio::test]
    async fn official_status_separates_missing_blank_and_unknown_enum_while_preserving_valid_indicators() {
        for payload in [r#"{}"#, r#"{"status":{}}"#, r#"{"status":{"indicator":null}}"#, r#"{"status":{"indicator":123}}"#, r#"{"status":{"indicator":"   "}}"#] {
            let c = FakeClock::new(0);
            let (st, diag) = probe_official_status_with(Some(7897), &c, &FakeStatusTransport::resp(&c, 200, 30, 5, payload.as_bytes())).await;
            assert_eq!((st.indicator.as_str(), diag.indicator.as_str(), diag.reason_code, diag.http_status), ("unknown", "unknown", "missing_field", Some(200)));
        }

        let c_unk = FakeClock::new(0);
        let (st_unk, diag_unk) = probe_official_status_with(Some(7897), &c_unk, &FakeStatusTransport::resp(&c_unk, 200, 25, 5, &br#"{"status":{"indicator":"weird_state","description":"Unexpected"}}"#[..])).await;
        assert_eq!((st_unk.indicator.as_str(), diag_unk.indicator.as_str(), diag_unk.reason_code, diag_unk.http_status), ("unknown", "unknown", "unknown_indicator", Some(200)));

        let valid_cases = [
            (r#"{"status":{"indicator":"none","description":"All Systems Operational"}}"#, "none", "全部服务正常"),
            (r#"{"status":{"indicator":"NONE"}}"#, "none", "全部服务正常"),
            (r#"{"status":{"indicator":"minor","description":"Partially Degraded Service"}}"#, "minor", "部分服务降级"),
            (r#"{"status":{"indicator":"major","description":"Partial System Outage"}}"#, "major", "部分服务中断"),
            (r#"{"status":{"indicator":"critical","description":"Major Service Outage"}}"#, "critical", "重大服务故障"),
            (r#"{"status":{"indicator":"maintenance","description":""}}"#, "maintenance", "系统维护中"),
        ];
        for (payload, expected_ind, expected_zh) in valid_cases {
            let c = FakeClock::new(0);
            let (st, diag) = probe_official_status_with(Some(7897), &c, &FakeStatusTransport::resp(&c, 200, 40, 8, payload.as_bytes())).await;
            assert_eq!((st.indicator.as_str(), st.description.as_str(), diag.indicator.as_str(), diag.reason_code, diag.http_status, diag.duration_ms), (expected_ind, expected_zh, expected_ind, "ok", Some(200), 48));
        }
    }

    #[tokio::test]
    async fn official_status_failure_never_inflates_must_failure_counts() {
        let report = make_full_19_report();
        let signals = StructuredReasonSignals { clash_online: true, endpoint_kind: "named_pipe", ..Default::default() };
        let timings = PreflightTimings::default();
        let durations = ItemDurationTable::from_timings(&timings);

        for (step, expected_reason) in [
            (FakeStep::SendTimeout(2500), "timeout"),
            (FakeStep::HttpResp { code: 502, send_ms: 50, body_ms: 0, body: Vec::new() }, "http_error"),
            (FakeStep::HttpResp { code: 200, send_ms: 35, body_ms: 5, body: br#"{"status":{}}"#.to_vec() }, "missing_field"),
        ] {
            let clock = FakeClock::new(0);
            let (st, diag) = probe_official_status_with(Some(7897), &clock, &FakeStatusTransport::new(&clock, step)).await;
            assert_eq!((st.indicator.as_str(), diag.reason_code), ("unknown", expected_reason));

            let summary = build_preflight_summary(&report, &signals, &durations);
            let meta = build_preflight_done_meta(&summary, 0, "JP", &timings, &diag, &signals);
            assert_eq!((&meta["hasMustFailure"], &meta["mustFailed"], &meta["mustPassed"], &meta["failedMust"]), (&json!(false), &json!(0), &json!(12), &json!([])));
            assert_eq!((&meta["officialStatus"]["indicator"], &meta["officialStatus"]["reasonCode"]), (&json!("unknown"), &json!(expected_reason)));
        }
    }
}
