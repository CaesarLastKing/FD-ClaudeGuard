use crate::config::AppConfig;
use crate::maintenance::backup_and_clean_claude_dirs;
#[cfg(test)]
use crate::mihomo::{verify_claude_rules, verify_exit_probe_rules};
use crate::mihomo::{
    audit_claude_rules, clash_verge_config_dir, discover_endpoint, extract_proxy_group,
    extract_region_code, fetch_configs, fetch_proxies_raw, fetch_rules_raw, fetch_version,
    is_blocked_country, is_blocked_node_name, patch_clash_mode_rule, patch_ipv6_disabled,
    patch_tun_enabled, reload_config_via_payload, select_proxy_in_group, ClaudeRuleAuditReport,
    CrossGroupConflict, MihomoConfigs, MihomoEndpoint, AGY_GOOGLE_AI_DOMAINS, AGY_PROCESS_NAMES,
    AGY_TELEMETRY_DOMAINS, CF_STRIPE_OPTIONAL_DOMAINS, CF_STRIPE_OPTIONAL_QUIC_REJECT_RULES,
    CLAUDE_CORE_DOMAINS, EXIT_PROBE_DOMAINS, GOOGLE_ANTI_DIRECT_DOMAINS,
    GOOGLE_CLOUD_DEV_DOMAINS, GOOGLE_ECOSYSTEM_DOMAINS, GOOGLE_FALLBACK_FILTER_DOMAINS,
    QUIC_REJECT_RULES, TELEMETRY_REJECT_DOMAINS,
};
use crate::protocol::{
    FD_ERR_IPV6_LEAK, FD_ERR_LOG_POLLUTE, FD_ERR_PROXY_OFFLINE, FD_ERR_RULE_DRIFT,
    FULL_AUDIT_INTERVAL_MS,
};
use crate::startup_audit::audit_windows_startup_items;
use crate::state::{
    now_epoch_ms, CheckPart, CheckStatus, GuardSnapshot, HudEventLine, PreflightItem,
    PreflightReport,
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixResult {
    pub item_id: String,
    pub success: bool,
    pub requires_manual_step: bool,
    pub message: String,
    pub report: PreflightReport,
    pub snapshot: GuardSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchFixResult {
    pub fixed_ids: Vec<String>,
    pub skipped_manual_id: Option<String>,
    pub summary: String,
    pub report: PreflightReport,
    pub snapshot: GuardSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnthropicServiceStatus {
    pub indicator: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitGeoSubTimings {
    pub geo_api_ms: u64,
    pub geo_source: String,
    pub anthropic_api_ms: u64,
    pub web_cf_ms: u64,
    pub pure_rtt_ms: u64,
    pub claude_trace_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightTimings {
    pub total_ms: u64,
    pub discover_endpoint_ms: u64,
    pub mihomo_ipc_ms: u64,
    pub probe_proxy_ms: u64,
    pub probe_group_ms: u64,
    pub parallel_phase_ms: u64,
    pub tun_ms: u64,
    pub dns_ms: u64,
    pub exit_geo_ms: u64,
    pub exit_geo_sub: ExitGeoSubTimings,
    pub ipv6_ms: u64,
    pub sys_env_ms: u64,
    pub location_ms: u64,
    pub ban_log_ms: u64,
    pub single_acct_ms: u64,
    pub endpoint_ms: u64,
    pub privacy_ms: u64,
    pub startup_ms: u64,
    pub ntp_ms: u64,
    pub firewall_ms: u64,
    pub webrtc_ms: u64,
    pub browser_ext_ms: u64,
    pub anthropic_status_ms: u64,
    pub timezone_ms: u64,
    pub live_flow_ms: u64,
}

pub struct PreflightBundle {
    pub report: PreflightReport,
    pub snapshot: GuardSnapshot,
    /// 本次实测检测到的脱敏出口 IP 签名（供持久化记录历史落地 IP 基线）
    pub detected_landing_sig: Option<String>,
    /// 本次检测到的主号 orgId 前缀
    pub detected_org_id: Option<String>,
    /// 本次运行态规则深度审计报告（供账户审计槽位 12 等模块实时消费）
    pub rule_audit: ClaudeRuleAuditReport,
    /// 本次体检全链路分项耗时（毫秒）
    pub timings: PreflightTimings,
}

pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

pub fn mask_ip_address(ip: &str) -> String {
    let trimmed = ip.trim();
    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        let o = v4.octets();
        return format!("{}.{}.xx.xx", o[0], o[1]);
    }
    if trimmed.contains(':') {
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() >= 2 {
            return format!("{}:{}:****", parts[0], parts[1]);
        }
    }
    trimmed.to_string()
}

pub fn is_third_party_base_url(raw: &str) -> bool {
    crate::config::is_non_official_anthropic_url(raw)
}

pub fn merge_claude_privacy_settings(existing_json: Option<&str>) -> Result<String, String> {
    let (merged, _) = crate::account_audit::patch_settings_json_privacy_4(existing_json)?;
    Ok(merged)
}

/// 精准扫描本地 Claude 日志中的「确认封禁 / 强制吊销 / 地区封锁」污染残留
/// 注：len=164（Persona 身份验证 KYC 或尚未开通付费订阅权限）绝不当作封号污染红灯！
pub fn scan_text_for_ban_contamination(text: &str) -> Vec<&'static str> {
    let lower = text.to_lowercase();
    let mut hits = Vec::new();
    let simple = [
        ("account_banned", "account_banned"),
        ("account_suspended", "account_suspended"),
        ("organization_disabled", "organization_disabled"),
        ("region_unavailable", "region_unavailable"),
        ("ban_evasion", "ban_evasion"),
        ("oauth token revoked", "oauth_token_revoked"),
        ("400 invalid_grant", "oauth_invalid_grant"),
    ];
    for (pat, label) in simple {
        if lower.contains(pat) {
            hits.push(label);
        }
    }
    if lower.contains("a live token was expired early") && lower.contains("forced_renewal") {
        hits.push("forced_token_revocation");
    }
    // 依据真实取证日志：封号强吊为 permission_error len=130/len=123；而 len=164 为身份验证(KYC)/未订阅，不计为封号污染
    if lower.contains("permission_error") && (lower.contains("len=130") || lower.contains("len=123"))
    {
        hits.push("oauth_403_revoked_permission");
    }
    hits
}

/// 检测本地日志中是否存在「需身份验证(KYC)/无有效订阅权限(len=164)」模糊提示记录（标黄风险，待用户核实或清理）
pub fn scan_text_for_kyc_or_perm_notice(text: &str) -> bool {
    let lower = text.to_lowercase();
    (lower.contains("permission_error") && lower.contains("len=164"))
        || (lower.contains("fresh exchange failed") && lower.contains("auth_error"))
}

/// 检测本地日志中是否存在实锤身份认证（Persona KYC / Verification Portal）遗留特征
pub fn scan_text_for_identity_verify_confirmed(text: &str) -> Vec<&'static str> {
    let lower = text.to_lowercase();
    let mut hits = Vec::new();
    let portal_patterns = [
        "portal.anthropic.com/verify",
        "verification_portal",
        "verification_required",
        "identity_verification_required",
    ];
    if portal_patterns.iter().any(|p| lower.contains(p)) {
        hits.push("portal_verification");
    }
    let persona_patterns = [
        "withpersona",
        "persona_kyc",
        "persona_verification",
        "persona_inquiry",
        "kyc_required",
        "kyc_expired",
        "kyc_blocked",
        "kyc_pending",
        "\"kyc_status\":\"pending\"",
        "\"kyc_status\":\"required\"",
        "\"kyc_status\":\"expired\"",
        "\"kyc_status\":\"failed\"",
    ];
    if persona_patterns.iter().any(|p| lower.contains(p)) {
        hits.push("persona_kyc_verification");
    }
    hits
}

/// 控制台本次启动会话内的卫生确认与节点换绑状态（重启后自动重置，防呆更安全）
#[derive(Debug, Clone, Default)]
struct ConsoleGuardSessionState {
    confirmed_current_account_key: Option<String>,
    contaminated_node_name: Option<String>,
    /// 本次会话是否从「纯净 0 号未登录态」经本工具安全启动拉起 Claude（用于新登唯一健康单号自动确认，避免刚安全启动登录就被误判待确认）
    launched_clean_empty_in_session: bool,
}

fn console_guard_session() -> &'static std::sync::RwLock<ConsoleGuardSessionState> {
    static SESSION: std::sync::OnceLock<std::sync::RwLock<ConsoleGuardSessionState>> =
        std::sync::OnceLock::new();
    SESSION.get_or_init(|| std::sync::RwLock::new(ConsoleGuardSessionState::default()))
}

pub fn confirm_current_account_in_session(account_key: &str) {
    let key = account_key.trim().to_ascii_lowercase();
    if key.is_empty() {
        return;
    }
    if let Ok(mut st) = console_guard_session().write() {
        st.confirmed_current_account_key = Some(key);
        st.launched_clean_empty_in_session = false;
    }
}

/// 标记本次会话已从「纯净 0 号未登录状态」通过安全启动拉起 Claude
pub fn mark_clean_empty_launch_in_session() {
    if let Ok(mut st) = console_guard_session().write() {
        st.launched_clean_empty_in_session = true;
    }
}

pub fn is_current_account_confirmed_in_session(account_key: &str) -> bool {
    let key = account_key.trim().to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    console_guard_session()
        .read()
        .ok()
        .and_then(|st| st.confirmed_current_account_key.clone())
        .map(|confirmed| confirmed == key)
        .unwrap_or(false)
}

pub fn acknowledge_ban_warn_in_session() {
    if let Ok(mut st) = console_guard_session().write() {
        st.contaminated_node_name = None;
    }
}

pub fn reset_console_session_on_cleanup() {
    if let Ok(mut st) = console_guard_session().write() {
        st.confirmed_current_account_key = None;
        st.launched_clean_empty_in_session = false;
    }
}

pub fn record_contaminated_node_in_session(node_name: &str) {
    let trimmed = node_name.trim();
    if trimmed.is_empty() || trimmed == "未连接" || trimmed == "正在探测" {
        return;
    }
    if let Ok(mut st) = console_guard_session().write() {
        st.contaminated_node_name = Some(trimmed.to_string());
    }
}

pub fn clear_contaminated_node_if_switched(new_node: &str) {
    let trimmed = new_node.trim();
    if trimmed.is_empty() || trimmed == "未连接" || trimmed == "正在探测" {
        return;
    }
    if let Ok(mut st) = console_guard_session().write() {
        if let Some(ref old) = st.contaminated_node_name {
            if old != trimmed {
                st.contaminated_node_name = None;
            }
        }
    }
}

#[cfg(test)]
pub fn reset_all_console_session_for_test() {
    if let Ok(mut st) = console_guard_session().write() {
        *st = ConsoleGuardSessionState::default();
    }
}

pub fn parse_ntp_drift_seconds(packet: &[u8], now_unix_secs: f64) -> Result<f64, String> {
    if packet.len() < 48 {
        return Err("SNTP 响应包不足 48 字节".to_string());
    }
    let secs = u32::from_be_bytes([packet[40], packet[41], packet[42], packet[43]]) as f64;
    let frac = u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]) as f64;
    if secs < 2_208_988_800.0 {
        return Err("SNTP 返回无效时间戳".to_string());
    }
    let ntp_unix = (secs - 2_208_988_800.0) + (frac / 4_294_967_296.0);
    Ok(now_unix_secs - ntp_unix)
}

/// 将 Anthropic Statuspage 英文状态描述统一映射为清晰简体中文
pub fn translate_anthropic_status_zh(indicator: &str, raw_desc: &str) -> String {
    let trimmed = raw_desc.trim();
    if trimmed.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) {
        return trimmed.to_string();
    }
    let lower = trimmed.to_lowercase();
    if lower.contains("all systems operational") {
        return "全部服务正常".into();
    }
    if lower.contains("partially degraded") || lower.contains("degraded") {
        return "部分服务降级".into();
    }
    if lower.contains("minor service outage") || lower.contains("minor") {
        return "轻微服务波动".into();
    }
    if lower.contains("partial system outage") || lower.contains("partial") {
        return "部分服务中断".into();
    }
    if lower.contains("major service outage") || lower.contains("major") || lower.contains("critical") {
        return "重大服务故障".into();
    }
    if lower.contains("maintenance") {
        return "系统维护中".into();
    }
    match indicator.to_ascii_lowercase().as_str() {
        "none" => "全部服务正常".into(),
        "minor" => "部分服务降级".into(),
        "major" => "部分服务中断".into(),
        "critical" => "重大服务故障".into(),
        _ => "官方状态暂未响应".into(),
    }
}

const NEUTRAL_HTTP_PROBE_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

/// 增量 5 + ANTI-IOC-01：实时拉取 Anthropic 官方状态页 API，区分官方宕机/529 与本地风控
/// 绝对红线：当 Clash 本地代理未就绪（`mixed_port == None`）时直接跳过，严禁回退无代理直连暴露国内/禁区真实公网 IP，且严禁发送防封工具专属 UA 指纹！
pub async fn fetch_anthropic_official_status(mixed_port: Option<u16>) -> AnthropicServiceStatus {
    let Some(port) = mixed_port else {
        return AnthropicServiceStatus {
            indicator: "unknown".into(),
            description: "本地代理尚未就绪，已安全跳过官方状态页探测（防直连暴露真实 IP）".into(),
        };
    };
    let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
        return AnthropicServiceStatus {
            indicator: "unknown".into(),
            description: "状态探测代理初始化失败".into(),
        };
    };
    let Ok(c) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(2500))
        .user_agent(NEUTRAL_HTTP_PROBE_UA)
        .build()
    else {
        return AnthropicServiceStatus {
            indicator: "unknown".into(),
            description: "状态探测初始化失败".into(),
        };
    };

    if let Ok(resp) = c
        .get("https://status.anthropic.com/api/v2/summary.json")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<Value>().await {
                let indicator = val
                    .get("status")
                    .and_then(|s| s.get("indicator"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("none")
                    .to_string();
                let desc = val
                    .get("status")
                    .and_then(|s| s.get("description"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("All Systems Operational");
                return AnthropicServiceStatus {
                    description: translate_anthropic_status_zh(&indicator, desc),
                    indicator,
                };
            }
        }
    }

    AnthropicServiceStatus {
        indicator: "unknown".into(),
        description: "官方状态页暂未响应".into(),
    }
}

/// 并行执行全部两级三大纯粹操作边界真实探针（12 项必须 + 7 项建议，共 19 项）
pub async fn run_all_preflight_checks(cfg: &AppConfig, bg_claude_procs: u32) -> PreflightBundle {
    let total_start = std::time::Instant::now();
    let t_discover = std::time::Instant::now();
    let endpoint = discover_endpoint().await;
    let discover_endpoint_ms = t_discover.elapsed().as_millis() as u64;
    // 精简端点类型标签（不记录完整命名管道路径，并入 preflight_done 消除独立 preflight_start 行）
    let endpoint_kind = match &endpoint {
        Some(crate::mihomo::MihomoEndpoint::NamedPipe(_)) => "named_pipe",
        Some(crate::mihomo::MihomoEndpoint::Http(_)) => "http",
        None => "none",
    };

    // 命名管道请求串行执行（单次 <3ms），避免 Windows ERROR_PIPE_BUSY
    let t_ipc = std::time::Instant::now();
    let (version_res, configs_res, proxies_res, rules_res) = match &endpoint {
        Some(ep) => {
            let v = fetch_version(ep).await;
            let c = fetch_configs(ep).await;
            let p = fetch_proxies_raw(ep).await;
            let r = fetch_rules_raw(ep).await;
            (v, c, p, r)
        }
        None => (
            Err(format!("[{FD_ERR_PROXY_OFFLINE}] 未发现 Clash Verge Mihomo 命名管道")),
            Err("未连接 Mihomo".into()),
            Err("未连接 Mihomo".into()),
            Err("未连接 Mihomo".into()),
        ),
    };
    let mihomo_ipc_ms = t_ipc.elapsed().as_millis() as u64;

    let mihomo_cfg = configs_res.as_ref().ok().cloned();
    // BUG-P1-13：Mihomo 离线时仍从 verge.yaml / clash-verge.yaml 读出真实端口（如 7897），避免退回 7890 导致 sys_env 假冲突死循环
    let mixed_port = match mihomo_cfg.as_ref() {
        Some(c) => c.mixed_port,
        None => resolve_active_mixed_port().await,
    };
    let clash_version = version_res
        .as_ref()
        .map(|v| format!("Mihomo {}", v.version))
        .unwrap_or_else(|_| "未在线".into());

    let t_proxy = std::time::Instant::now();
    let (item_proxy, clash_online) =
        probe_proxy_and_ports(endpoint.as_ref(), &clash_version, mixed_port).await;
    let probe_proxy_ms = t_proxy.elapsed().as_millis() as u64;

    let t_group = std::time::Instant::now();
    let (item_group, current_node, group_ok, node_is_blocked, rule_audit) = probe_group_and_rules(
        proxies_res.as_ref().ok(),
        rules_res.as_ref().ok(),
        mihomo_cfg.as_ref(),
        cfg.locked_node_for_ip.as_deref(),
        cfg.lock_cf_and_stripe_to_claude,
    );
    let probe_group_ms = t_group.elapsed().as_millis() as u64;
    let advisory_conflicts: Vec<CrossGroupConflict> = rule_audit
        .advisory_cross_group_conflicts()
        .into_iter()
        .cloned()
        .collect();

    // 通过 oneshot 将 `probe_single_account_lock` 的 `scan_local_profile` 衍生的 `bound_geo` 零重复扫盘传递给 `probe_exit_geo`
    let (bound_geo_tx, bound_geo_rx) = tokio::sync::oneshot::channel::<Option<String>>();

    let t_parallel = std::time::Instant::now();
    let (
        (item_tun, tun_ms),
        (item_dns, dns_ms),
        (
            (
                item_geo,
                item_opt_exit_geo,
                exit_ip_masked,
                exit_latency_ms,
                exit_latency_label,
                geo_country,
                geo_blocked,
                landing_sig,
                landing_drifted,
                cf_blocked,
                exit_geo_sub,
            ),
            exit_geo_ms,
        ),
        (item_ipv6, ipv6_ms),
        ((item_sys_env, oauth_triggered), sys_env_ms),
        (item_location, location_ms),
        ((item_ban, ban_triggered), ban_log_ms),
        ((item_acct, acct_conflict, detected_org_id), single_acct_ms),
        ((item_endpoint, endpoint_risk), endpoint_ms),
        (item_tel, privacy_ms),
        ((item_boot, boot_risk), startup_ms),
        (item_ntp, ntp_ms),
        (item_fw, firewall_ms),
        (item_webrtc, webrtc_ms),
        (item_browser_ext, browser_ext_ms),
        (anthropic_status, anthropic_status_ms),
    ) = tokio::join!(
        async {
            let t = std::time::Instant::now();
            let r = probe_tun_adapter(endpoint.as_ref(), mihomo_cfg.as_ref(), cfg.allow_tun_route_exclude).await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_dns_fake_ip(mihomo_cfg.as_ref()).await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_exit_geo(
                endpoint.as_ref(),
                mixed_port,
                clash_online,
                group_ok,
                &current_node,
                cfg,
                &advisory_conflicts,
                bound_geo_rx,
            ).await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_ipv6_windows_only().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_system_proxy_and_env(mixed_port).await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_windows_location_privacy().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_local_ban_contamination(&current_node).await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_single_account_lock(Some(bound_geo_tx)).await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_claude_official_endpoint().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_claude_privacy_settings().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let boot_start = cfg.boot_start;
            let audit = tokio::time::timeout(
                Duration::from_secs(6),
                tokio::task::spawn_blocking(move || audit_windows_startup_items(boot_start)),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_else(|| crate::state::StartupAuditReport {
                entries: Vec::new(),
                claude_autostart_risk: false,
            });
            let item = build_startup_item(&audit);
            ((item, audit.claude_autostart_risk), t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_ntp_drift().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_firewall_ready().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_browser_webrtc_policy().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = probe_browser_proxy_extensions().await;
            (r, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let r = fetch_anthropic_official_status(if clash_online { Some(mixed_port) } else { None }).await;
            (r, t.elapsed().as_millis() as u64)
        },
    );
    let parallel_phase_ms = t_parallel.elapsed().as_millis() as u64;

    let t_tz = std::time::Instant::now();
    let effective_region_for_tz = if !geo_country.is_empty() {
        geo_country.clone()
    } else {
        extract_region_code(&current_node)
    };
    let item_tz = probe_system_timezone_consistency(&effective_region_for_tz);
    let timezone_ms = t_tz.elapsed().as_millis() as u64;

    // 严格按「修改对象」三大纯粹边界排序：改 Clash(5) + 改系统(3) + 改 Claude(4) + 建议优化(7，其中出口合规性紧跟时区下方)
    let items = vec![
        item_proxy,
        item_group,
        item_tun,
        item_dns,
        item_geo,
        item_ipv6,
        item_sys_env,
        item_location,
        item_ban,
        item_acct,
        item_endpoint,
        item_tel,
        item_boot,
        item_ntp,
        item_fw,
        item_webrtc,
        item_tz,
        item_opt_exit_geo,
        item_browser_ext,
    ];

    let must_all: Vec<&PreflightItem> = items.iter().filter(|i| i.part == CheckPart::Must).collect();
    let must_passed = must_all.iter().filter(|i| i.status == CheckStatus::Ok).count() as u32;
    let must_total = must_all.len() as u32;
    let opt_all: Vec<&PreflightItem> = items.iter().filter(|i| i.part == CheckPart::Opt).collect();
    let opt_passed = opt_all.iter().filter(|i| i.status == CheckStatus::Ok).count() as u32;
    let opt_total = opt_all.len() as u32;
    let must_fail = must_total.saturating_sub(must_passed);

    let mut triggered_playbook_ids = Vec::new();
    if cfg.calm_24h {
        triggered_playbook_ids.push("pb_24h".to_string());
    }
    if oauth_triggered || endpoint_risk {
        triggered_playbook_ids.push("pb_oauth".to_string());
    }
    if ban_triggered || acct_conflict {
        triggered_playbook_ids.push("pb_pay".to_string());
    }
    if boot_risk {
        triggered_playbook_ids.push("pb_boot".to_string());
    }
    if node_is_blocked || geo_blocked || cf_blocked {
        triggered_playbook_ids.push("pb_node".to_string());
    }

    let now = chrono::Local::now().format("%H:%M").to_string();
    let is_danger = node_is_blocked || geo_blocked || cf_blocked;
    let health_level = if is_danger {
        "danger"
    } else if must_fail > 0 || landing_drifted {
        "warn"
    } else {
        "ok"
    }
    .to_string();

    let status_label = if cf_blocked {
        "节点 CF 403 拉黑".to_string()
    } else if is_danger {
        "检测到禁区风险".to_string()
    } else if must_fail > 0 {
        format!("{must_fail} 项待办")
    } else if landing_drifted {
        "落地 IP 静默漂移".to_string()
    } else {
        "守护正常".to_string()
    };

    let region_code = if !geo_country.is_empty() {
        geo_country
    } else {
        extract_region_code(&current_node)
    };

    let mut hud_events = Vec::new();
    if cf_blocked {
        hud_events.push(HudEventLine {
            message: "当前节点被 Cloudflare 403 拉黑，请前往节点流量重选".into(),
            time: now.clone(),
            level: "danger".into(),
            target_tab: "nodes".into(),
        });
    } else if is_danger {
        hud_events.push(HudEventLine {
            message: format!("[{FD_ERR_RULE_DRIFT}] 出口或节点落入禁区，禁止启动 Claude"),
            time: now.clone(),
            level: "danger".into(),
            target_tab: "console".into(),
        });
    } else if must_fail > 0 {
        hud_events.push(HudEventLine {
            message: format!("启动前体检 {must_passed}/{must_total}，还有 {must_fail} 项待处理"),
            time: now.clone(),
            level: "warn".into(),
            target_tab: "console".into(),
        });
    } else {
        hud_events.push(HudEventLine {
            message: format!("{must_total} 项启动前真实探针与卫生检查全部通过"),
            time: now.clone(),
            level: "ok".into(),
            target_tab: "console".into(),
        });
    }

    if landing_drifted {
        hud_events.push(HudEventLine {
            message: format!("预警：节点名未变但落地 IP 发生静默漂移（{exit_ip_masked}）"),
            time: now.clone(),
            level: "warn".into(),
            target_tab: "console".into(),
        });
    } else if anthropic_status.indicator != "none" && anthropic_status.indicator != "unknown" {
        hud_events.push(HudEventLine {
            message: format!("Anthropic 官方状态异常：{}", anthropic_status.description),
            time: now.clone(),
            level: "warn".into(),
            target_tab: "logs".into(),
        });
    } else if boot_risk {
        hud_events.push(HudEventLine {
            message: "开机监测：Claude 设了自启，留意抢跑裸奔风险".into(),
            time: now.clone(),
            level: "warn".into(),
            target_tab: "config".into(),
        });
    } else if !group_ok {
        hud_events.push(HudEventLine {
            message: "尚未锁定 Claude-Fixed 策略组，请前往控制台处理".into(),
            time: now.clone(),
            level: "warn".into(),
            target_tab: "console".into(),
        });
    } else {
        hud_events.push(HudEventLine {
            message: format!("锁定节点 {current_node} · {exit_ip_masked}"),
            time: now.clone(),
            level: "ok".into(),
            target_tab: "nodes".into(),
        });
    }

    // 同步计算三方唯一真源：节点真正不可用 (node_down) vs 节点漂移风险 (node_drift_warn) vs 真实实时连接拦截数 (live_flow_anomalies)
    let geo_failed = items
        .iter()
        .any(|i| i.id == "node_geo" && i.status == CheckStatus::Fail);
    let node_unusable_now = geo_failed || node_is_blocked || geo_blocked || cf_blocked;
    let node_has_issue = node_unusable_now || landing_drifted;
    let t_live_flow = std::time::Instant::now();
    let live_flow_anomalies = if clash_online {
        crate::killswitch::get_live_claude_connections()
            .await
            .into_iter()
            .filter(|c| c.anomaly)
            .count()
    } else {
        0
    };
    let live_flow_ms = t_live_flow.elapsed().as_millis() as u64;
    let snapshot = GuardSnapshot {
        rev: 0, health_level,
        status_label,
        current_node,
        region_code,
        exit_ip_masked,
        latency_ms: exit_latency_ms,
        latency_label: exit_latency_label,
        bg_claude_procs,
        kill_switch_active: false,
        kill_hold_active: false,
        kill_hold_remaining_secs: 0,
        kill_hold_blocked_count: 0,
        kill_hold_tx_locked: false,
        kill_hold_reason: String::new(),
        node_down: node_unusable_now,
        node_drift_warn: landing_drifted,
        must_passed,
        must_total,
        opt_passed,
        opt_total,
        clash_version,
        clash_port: mixed_port,
        clash_online,
        clash_installed: clash_online || is_clash_verge_installed(),
        anthropic_status_indicator: anthropic_status.indicator,
        anthropic_status_desc: anthropic_status.description,
        unread_log_anomalies: 0,
        unread_log_critical: 0,
        unread_log_warnings: 0,
        active_flow_anomalies: live_flow_anomalies + usize::from(node_has_issue),
        live_flow_anomalies,
        next_full_audit_epoch_ms: now_epoch_ms() + FULL_AUDIT_INTERVAL_MS,
        triggered_playbook_ids,
        hud_events,
        quota_five_hour_pct: None,
        quota_five_hour_expired: false,
        quota_five_hour_resets_at: None,
        quota_seven_day_pct: None,
        quota_seven_day_resets_at: None,
        quota_source_label: String::new(),
        quota_stamp_short: String::new(),
        quota_stamp_tooltip: String::new(),
    };

    let report = PreflightReport {
        checked_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        stage: "v1.6".to_string(),
        items,
    };

    let failed_ids: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.part == CheckPart::Must && i.status != CheckStatus::Ok)
        .map(|i| i.id.as_str())
        .collect();
    let elapsed_ms = total_start.elapsed().as_millis() as u64;
    crate::telemetry::record_preflight_latency_ms(elapsed_ms);
    crate::telemetry::record_preflight_for_wake_window();
    let timings = PreflightTimings {
        total_ms: elapsed_ms,
        discover_endpoint_ms,
        mihomo_ipc_ms,
        probe_proxy_ms,
        probe_group_ms,
        parallel_phase_ms,
        tun_ms,
        dns_ms,
        exit_geo_ms,
        exit_geo_sub,
        ipv6_ms,
        sys_env_ms,
        location_ms,
        ban_log_ms,
        single_acct_ms,
        endpoint_ms,
        privacy_ms,
        startup_ms,
        ntp_ms,
        firewall_ms,
        webrtc_ms,
        browser_ext_ms,
        anthropic_status_ms,
        timezone_ms,
        live_flow_ms,
    };
    crate::logger::log_event(
        "INFO",
        "preflight",
        "preflight_done",
        Some(elapsed_ms),
        format!(
            "{} 项真实探针完成 ({elapsed_ms}ms) | ep={endpoint_kind} | claude={bg_claude_procs} | must={}/{} | opt={}/{} | node={} ({}) | ip={} | status={} | failed_must={:?}",
            report.items.len(),
            snapshot.must_passed,
            snapshot.must_total,
            snapshot.opt_passed,
            snapshot.opt_total,
            snapshot.current_node,
            snapshot.region_code,
            snapshot.exit_ip_masked,
            snapshot.anthropic_status_indicator,
            failed_ids
        ),
        Some(serde_json::json!({
            "endpointKind": endpoint_kind,
            "bgClaudeProcs": bg_claude_procs,
            "mustPassed": snapshot.must_passed,
            "mustTotal": snapshot.must_total,
            "optPassed": snapshot.opt_passed,
            "optTotal": snapshot.opt_total,
            "region": snapshot.region_code,
            "landingDrifted": landing_drifted,
            "cfBlocked": cf_blocked,
            "failedMust": failed_ids,
            "timingsMs": timings
        })),
    );

    if let Ok(mut guard) = latest_rule_audit_cache().write() {
        *guard = rule_audit.clone();
    }

    PreflightBundle {
        report,
        snapshot,
        detected_landing_sig: landing_sig,
        detected_org_id,
        rule_audit,
        timings,
    }
}

fn latest_rule_audit_cache() -> &'static std::sync::RwLock<ClaudeRuleAuditReport> {
    static CACHE: std::sync::OnceLock<std::sync::RwLock<ClaudeRuleAuditReport>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(ClaudeRuleAuditReport::default()))
}

/// 读取最近一轮启动前体检产出的规则深度审计报告（供账户审计槽位 12 等模块零延迟消费）
pub fn get_latest_rule_audit() -> ClaudeRuleAuditReport {
    latest_rule_audit_cache()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

async fn probe_proxy_and_ports(
    endpoint: Option<&MihomoEndpoint>,
    clash_version: &str,
    mixed_port: u16,
) -> (PreflightItem, bool) {
    // 并发探测本机 mixed_port 与 4 个常见冲突端口，消除 4×200ms 串行前置等待
    let port_open_fut = async move {
        tokio::time::timeout(
            Duration::from_millis(450),
            tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], mixed_port))),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    };
    let conflict_ports_fut = async move {
        let candidates = [12334u16, 10808, 10809, 7897];
        let mut set = tokio::task::JoinSet::new();
        for (idx, p) in candidates.into_iter().enumerate() {
            if p == mixed_port {
                continue;
            }
            set.spawn(async move {
                let open = tokio::time::timeout(
                    Duration::from_millis(200),
                    tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], p))),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
                (idx, p, open)
            });
        }
        let mut hits: Vec<(usize, u16)> = Vec::new();
        while let Some(res) = set.join_next().await {
            if let Ok((idx, p, true)) = res {
                hits.push((idx, p));
            }
        }
        hits.sort_by_key(|(idx, _)| *idx);
        hits.into_iter().map(|(_, p)| p).collect::<Vec<u16>>()
    };
    let (port_open, conflict_ports) = tokio::join!(port_open_fut, conflict_ports_fut);

    let ep_str = endpoint
        .map(|e| e.display_label())
        .unwrap_or_else(|| format!("[{FD_ERR_PROXY_OFFLINE}] 未检测到 Mihomo 管道或控制端口"));

    let online = endpoint.is_some() && port_open;
    let passed = online && conflict_ports.is_empty();

    let summary = if passed {
        format!("Clash Verge ({mixed_port}) 在线，未发现 12334 等冲突代理")
    } else if !online {
        format!("[{FD_ERR_PROXY_OFFLINE}] 未检测到 Clash Verge Mihomo 存活或本地混合代理端口未监听")
    } else {
        format!("检测到冲突代理端口监听：{conflict_ports:?}，可能与 {mixed_port} 争夺路由")
    };

    let evidence = format!(
        "Endpoint: {ep_str}\nKernel: {clash_version}\nPort {mixed_port}: {} | Conflict Ports: {}",
        if port_open { "Online" } else { "Offline" },
        if conflict_ports.is_empty() {
            "0".into()
        } else {
            format!("{conflict_ports:?}")
        }
    );

    let item = PreflightItem {
        id: "node_proxy".into(),
        part: CheckPart::Must,
        cat: "1. 代理与节点（改 Clash 配置）".into(),
        icon: "proxy".into(),
        mode: "自动一键".into(),
        title: "代理引擎在线与端口独占".into(),
        status: if passed {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        summary,
        evidence,
        guide: if passed {
            "探针已直连 Mihomo 命名管道并确认代理端口独占无冲突。".into()
        } else {
            "仅检测 Mihomo 命名管道存活与代理端口独占；请先启动 Clash Verge Rev 并关闭 12334 / 10808 / 7897 等冲突代理。".into()
        },
        fix_label: if passed {
            None
        } else {
            Some("安装 / 启动 Clash Verge 并探测端口状态".into())
        },
        is_kill_item: false,
        is_failover: false,
    };

    (item, online)
}

fn probe_group_and_rules(
    proxies: Option<&std::collections::HashMap<String, Value>>,
    rules: Option<&Vec<Value>>,
    mihomo_cfg: Option<&MihomoConfigs>,
    locked_baseline_node: Option<&str>,
    lock_cf_and_stripe: bool,
) -> (PreflightItem, String, bool, bool, ClaudeRuleAuditReport) {
    // 无论 rule 还是 global 模式，持久化 Script.js 都负责生成 Claude-Fixed（禁区过滤/运营商专线）与防 DNS 死锁，必须统一校验漂移
    let disk_script = clash_verge_config_dir()
        .map(|d| d.join("profiles").join("Script.js"))
        .and_then(|p| fs::read_to_string(p).ok());
    probe_group_and_rules_with_script(
        proxies,
        rules,
        mihomo_cfg,
        locked_baseline_node,
        lock_cf_and_stripe,
        disk_script.as_deref(),
    )
}

/// 纯逻辑版本：显式注入持久化 `Script.js` 内容，避免单元测试隐式耦合宿主机 Clash Verge 配置目录。
fn probe_group_and_rules_with_script(
    proxies: Option<&std::collections::HashMap<String, Value>>,
    rules: Option<&Vec<Value>>,
    mihomo_cfg: Option<&MihomoConfigs>,
    _locked_baseline_node: Option<&str>,
    lock_cf_and_stripe: bool,
    disk_script: Option<&str>,
) -> (PreflightItem, String, bool, bool, ClaudeRuleAuditReport) {
    let mihomo_ipv6_off = mihomo_cfg.map(|c| !c.ipv6).unwrap_or(false);
    let clash_mode = mihomo_cfg
        .map(|c| c.mode.to_ascii_lowercase())
        .unwrap_or_else(|| "rule".to_string());
    let Some(proxies_map) = proxies else {
        return (
            PreflightItem {
                id: "node_group".into(),
                part: CheckPart::Must,
                cat: "1. 代理与节点（改 Clash 配置）".into(),
                icon: "group".into(),
                mode: "向导 + 实测验收".into(),
                title: "策略组与全家桶规则锁死".into(),
                status: CheckStatus::Fail,
                summary: format!("[{FD_ERR_PROXY_OFFLINE}] 无法连接 Mihomo 查询策略组与规则表"),
                evidence: format!("Mihomo GET /proxies: Offline ({FD_ERR_PROXY_OFFLINE})"),
                guide: "仅操作 Clash 覆写配置；请先确保 Clash Verge 在线后再检查或写入 Claude-Fixed 覆写脚本。".into(),
                fix_label: Some("写入 Script.js 覆写脚本并实测验收".into()),
                is_kill_item: false,
                is_failover: false,
            },
            "未连接".into(),
            false,
            false,
            ClaudeRuleAuditReport::default(),
        );
    };

    let group = extract_proxy_group(proxies_map, "Claude-Fixed");
    let global_group = extract_proxy_group(proxies_map, "GLOBAL");
    let global_now = global_group
        .as_ref()
        .map(|g| g.now.as_str())
        .unwrap_or("");
    let mut audit = rules
        .map(|r| audit_claude_rules(r, Some(proxies_map), mihomo_cfg, lock_cf_and_stripe))
        .unwrap_or_default();
    audit.script_drift_reason = detect_script_js_drift(disk_script, lock_cf_and_stripe);
    let rule_count = audit.matched_claude_rule_count;

    match group {
        Some(mut g) => {
            // 后台深度核验逐个试测备选节点期间，UI 与快照一律固定显示用户的 original_node，绝不闪现临时被测节点名
            let audit_prog = crate::mihomo::get_deep_audit_progress();
            if audit_prog.running && !audit_prog.original_node.is_empty() {
                g.now = audit_prog.original_node;
            }
            let is_selector = g.group_type.eq_ignore_ascii_case("Selector");
            let blocked = is_blocked_node_name(&g.now)
                || g.now.eq_ignore_ascii_case("DIRECT")
                || g.now.eq_ignore_ascii_case("REJECT")
                || g.now.eq_ignore_ascii_case("REJECT-DROP")
                || g.now.eq_ignore_ascii_case("COMPATIBLE")
                || g.now.eq_ignore_ascii_case("PASS");

            // 严格策略组与全量规则门禁（根治旧脚本假绿灯）：
            // 1) Direct 模式直接禁行（全直连裸奔）；
            // 2) Global 模式强阻断红灯（GLOBAL 模式会绕过全部 14 条遥测拦截与 QUIC 禁用规则，必须一键切回 rule 规则模式）；
            // 3) Rule 模式下要求自上而下首命中覆盖核心全家桶/KYC、3 项出口监测、14 条遥测拦截、4 项桥接/服务进程、QUIC UDP 443 禁用、find-process-mode!=off、dns.ipv6:false，及开启开关时的 CF 盾/hCaptcha/Stripe 同源。
            let mode_direct_fail = clash_mode == "direct";
            let mode_global_fail = clash_mode == "global";
            let global_escaped = mode_global_fail && !global_now.eq_ignore_ascii_case("Claude-Fixed");
            let hard_rule_fail = !mode_global_fail && audit.has_hard_core_failure();
            let upgrade_rule_gap = !mode_global_fail && !hard_rule_fail && audit.has_required_upgrade_gap();
            let gap_msgs = audit.required_gap_messages();

            let passed = is_selector
                && !blocked
                && !g.now.is_empty()
                && mihomo_ipv6_off
                && !mode_direct_fail
                && !mode_global_fail
                && !hard_rule_fail
                && !upgrade_rule_gap;

            let status = if passed {
                CheckStatus::Ok
            } else if mode_direct_fail
                || mode_global_fail
                || blocked
                || !is_selector
                || !mihomo_ipv6_off
                || hard_rule_fail
            {
                CheckStatus::Fail
            } else {
                // 遥测逃逸 / 关联域或桥接进程缺口 / CF 盾跨组串线 / find-process-mode:off / dns.ipv6:true
                // 归入 Must 门禁标黄（同样阻断启动，点一下右侧一键升级 1 秒热修即绿）
                CheckStatus::Warn
            };

            let mode_label = match clash_mode.as_str() {
                "global" => format!("GLOBAL 全局模式（已旁路遥测/QUIC拦截 → {global_now}）"),
                "direct" => "DIRECT 全局直连模式（高危）".into(),
                _ => format!("Rule 规则模式（命中 {rule_count} 条规则）"),
            };

            let summary = if mode_direct_fail {
                format!("[{FD_ERR_RULE_DRIFT}] Clash 当前处于全局直连模式（DIRECT），所有流量将裸奔出网！")
            } else if global_escaped {
                format!(
                    "[{FD_ERR_RULE_DRIFT}] Clash 全局模式当前指向「{}」，已脱离 Claude-Fixed 且绕过全部遥测/QUIC 防护！请一键切回规则模式",
                    if global_now.is_empty() { "未选择" } else { global_now }
                )
            } else if mode_global_fail {
                format!(
                    "[{FD_ERR_RULE_DRIFT}] Clash 当前处于全局模式（GLOBAL），14 条遥测拦截与 QUIC 禁用规则全部失效！请一键切回规则 (Rule) 模式"
                )
            } else if blocked {
                format!("[{FD_ERR_RULE_DRIFT}] Claude-Fixed 当前落入禁区/直连节点：{}！请立即切换", g.now)
            } else if !is_selector {
                format!("[{FD_ERR_RULE_DRIFT}] Claude-Fixed 类型为 {}（必须为手动固定单节点策略组，防自动测速跳区）", g.group_type)
            } else if !mihomo_ipv6_off {
                format!("[{FD_ERR_IPV6_LEAK}] Mihomo 配置仍开启 ipv6: true（需关闭 Clash 内核代理隧道 IPv6）")
            } else if hard_rule_fail || upgrade_rule_gap {
                let first_reason = gap_msgs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "覆写规则存在待升级缺口".into());
                let more = if gap_msgs.len() > 1 {
                    format!(" 等 {} 项待升级", gap_msgs.len())
                } else {
                    String::new()
                };
                format!("[{FD_ERR_RULE_DRIFT}] {first_reason}{more}，请一键升级分流规则")
            } else {
                format!(
                    "手动固定单节点已锁定 {} · {} · ipv6:false",
                    g.now,
                    if lock_cf_and_stripe {
                        "全家桶/遥测/QUIC/CF盾同源已校验"
                    } else {
                        "全家桶与 14 项遥测/QUIC 拦截已校验"
                    }
                )
            };

            let telemetry_line = if mode_global_fail {
                "GLOBAL 模式已旁路失效 (FAIL)".to_string()
            } else if audit.telemetry_escape_items.is_empty() {
                "14/14 REJECT 已拦截 (OK)".to_string()
            } else {
                let items: Vec<String> = audit
                    .telemetry_escape_items
                    .iter()
                    .take(4)
                    .map(|(d, p)| format!("{d}→{p}"))
                    .collect();
                format!(
                    "逃逸 {} 项: {}",
                    audit.telemetry_escape_items.len(),
                    items.join(", ")
                )
            };

            let cf_stripe_line = if mode_global_fail {
                "GLOBAL 模式已旁路 (需切回 Rule)".to_string()
            } else if lock_cf_and_stripe {
                if audit.optional_cf_stripe_missing.is_empty()
                    && !audit.cross_group_conflicts.iter().any(|c| c.required)
                {
                    "已同步锁死至 Claude-Fixed (OK)".to_string()
                } else {
                    format!(
                        "待同步 ({})",
                        audit.optional_cf_stripe_missing.join(", ")
                    )
                }
            } else {
                "已在「系统设置 → 安全策略」关闭同步锁定".to_string()
            };

            let cross_conflict_line = if audit.cross_group_conflicts.is_empty() {
                "0 项跨组双 IP 冲突".to_string()
            } else {
                audit
                    .cross_group_conflicts
                    .iter()
                    .map(|c| {
                        format!(
                            "{}: {}({}) ≠ Claude-Fixed({})",
                            c.domain, c.matched_group, c.matched_node, c.claude_fixed_node
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ")
            };

            let evidence = format!(
                "Clash Mode: {mode_label}\nGroup: Claude-Fixed (手动固定单节点={is_selector}) → {}\nNode Safe: {} | Claude Rules: {rule_count} | Core/KYC: {} | Exit Probe: {}\nTelemetry REJECT: {telemetry_line}\nCF Shield & Stripe: {cf_stripe_line} | Cross-Group: {cross_conflict_line}\nProcesses: {} | find-process-mode: {} | ipv6: {} | dns.ipv6: {}",
                if g.now.is_empty() { "<empty>" } else { &g.now },
                if blocked { format!("BLOCKED ({FD_ERR_RULE_DRIFT})") } else { "Safe (合规范围)".into() },
                if mode_global_fail {
                    "GLOBAL 已旁路 (FAIL)".into()
                } else if audit.core_domains_missing.is_empty() && audit.core_domains_hijacked.is_empty() {
                    format!("{}/{} OK", CLAUDE_CORE_DOMAINS.len(), CLAUDE_CORE_DOMAINS.len())
                } else {
                    format!("缺 {} / 截胡 {}", audit.core_domains_missing.len(), audit.core_domains_hijacked.len())
                },
                if mode_global_fail {
                    "GLOBAL 已旁路".into()
                } else if audit.exit_probe_missing.is_empty() {
                    "3/3 同源 OK".into()
                } else {
                    format!("缺 {}", audit.exit_probe_missing.join(", "))
                },
                if mode_global_fail {
                    "GLOBAL 已旁路".into()
                } else if audit.missing_processes.is_empty() {
                    format!(
                        "{}/{} OK",
                        crate::mihomo::REQUIRED_CLAUDE_PROCESSES.len(),
                        crate::mihomo::REQUIRED_CLAUDE_PROCESSES.len()
                    )
                } else {
                    format!("缺 {}", audit.missing_processes.join(", "))
                },
                crate::mihomo::format_find_process_mode_audit_label(mihomo_cfg.and_then(|c| c.find_process_mode.as_deref())),
                if mihomo_ipv6_off { "false (OK)" } else { "true (FAIL)" },
                crate::mihomo::format_dns_ipv6_audit_label(mihomo_cfg.and_then(|c| c.dns_ipv6))
            );

            let fix_label = if passed {
                None
            } else if mode_direct_fail || mode_global_fail {
                Some("一键切回 Rule 规则模式并复测".into())
            } else if blocked {
                Some("一键切回安全节点并实测恢复".into())
            } else if !mihomo_ipv6_off && is_selector && !hard_rule_fail && !upgrade_rule_gap {
                Some("一键关闭 Mihomo IPv6 并复测".into())
            } else if upgrade_rule_gap || hard_rule_fail {
                Some("一键升级分流规则并立即生效".into())
            } else {
                Some("一键直接写入策略组与规则并立即生效".into())
            };

            let guide = if mode_direct_fail {
                "当前 Clash 为全局直连模式，Claude 流量未被策略组接管。点击下方按钮一键切回规则模式（同步更新内核与 config.yaml）并立即实测验收。".into()
            } else if mode_global_fail {
                "全局模式（GLOBAL）会直接绕过全部 14 条第三方遥测 REJECT 与 QUIC (UDP 443) 禁用规则，极易触发遥测回传或双出口分裂。点击下方一键切换为「规则 (Rule)」模式并同步校验全家桶规则；若手动切回全局模式，系统将再次红灯阻断保护。".into()
            } else if hard_rule_fail || upgrade_rule_gap {
                format!(
                    "检测到规则缺口：{}。点击下方将直接热注入最新版 Claude 分流、14 项第三方遥测防回传与进程兜底规则并立即生效；同时对全局 Script.js 执行标记块无损升级（完整保留你自定义的 AGY/Google 等其他扩展规则）。",
                    gap_msgs.join("；")
                )
            } else if passed {
                "手动固定单节点策略组、Claude 全家桶/KYC、14 项第三方遥测 REJECT、出口探针同源、进程匹配及 ipv6:false（dns.ipv6 未上报时以实测 DNS 为准）均已通过；仅锁 Claude 关联流量，不干扰其他软件分流。".into()
            } else {
                "点击下方直接向 Clash 生效配置注入 Claude-Fixed 策略组与规则并自动热重载内核（1 秒内立即生效，无需手动操作），同时无损更新全局 Script.js 确保重启/更新订阅后持久保留。".into()
            };

            (
                PreflightItem {
                    id: "node_group".into(),
                    part: CheckPart::Must,
                    cat: "1. 代理与节点（改 Clash 配置）".into(),
                    icon: "group".into(),
                    mode: "自动一键".into(),
                    title: "策略组与全家桶规则锁死".into(),
                    status,
                    summary,
                    evidence,
                    guide,
                    fix_label,
                    is_kill_item: blocked || mode_direct_fail || global_escaped,
                    is_failover: false,
                },
                if g.now.is_empty() {
                    "未选节点".into()
                } else {
                    g.now
                },
                passed,
                blocked || mode_direct_fail || global_escaped,
                audit,
            )
        }
        None => {
            let fallback_node = proxies_map
                .values()
                .find(|v| {
                    v.get("type").and_then(|t| t.as_str()) == Some("Selector")
                        && v.get("name").and_then(|n| n.as_str()) != Some("GLOBAL")
                })
                .and_then(|v| v.get("now").and_then(|n| n.as_str()))
                .unwrap_or("未配置 Claude-Fixed")
                .to_string();

            (
                PreflightItem {
                    id: "node_group".into(),
                    part: CheckPart::Must,
                    cat: "1. 代理与节点（改 Clash 配置）".into(),
                    icon: "group".into(),
                    mode: "自动一键".into(),
                    title: "策略组与全家桶规则锁死".into(),
                    status: CheckStatus::Fail,
                    summary: format!("[{FD_ERR_RULE_DRIFT}] 尚未创建 Claude-Fixed 策略组（点击右侧按钮直接写入并立即生效）"),
                    evidence: format!(
                        "Mihomo GET /proxies: 未找到 Claude-Fixed ({FD_ERR_RULE_DRIFT})\nClash Mode: {clash_mode}\nMatched Claude Rules: {rule_count}\nMihomo ipv6: {}\nReference Active Node: {fallback_node}",
                        if mihomo_ipv6_off { "false" } else { "true" }
                    ),
                    guide: "点击下方按钮即可直接向 Clash 生效配置写入 Claude-Fixed 策略组与 Claude 全家桶规则，并通过 Mihomo API 自动热重载立即生效（同时无损持久化到 profiles\\Script.js 并自动修复可能阻断全局脚本的空订阅脚本）。".into(),
                    fix_label: Some("一键直接写入策略组与规则并立即生效".into()),
                    is_kill_item: false,
                    is_failover: false,
                },
                fallback_node,
                false,
                false,
                audit,
            )
        }
    }
}

/// 拆分输出：
/// 1) 必须项 `node_geo`（「出口节点真实可达性」）：仅校硬底线（非禁区、非 CF 403 拉黑、非高危滥用/公共代理、`api.anthropic.com` 真实可达）；
/// 2) 建议项 `opt_exit_geo`（「出口节点合规性与属地一致性」，排在 `opt_tz` 时区正下方）：承接账号属地跨洲一致性、24h 落地 IP 漂移、网页 CF 弹盾与 IP 纯净度参考，不阻断启动。
#[allow(clippy::too_many_arguments)]
async fn probe_exit_geo(
    endpoint: Option<&MihomoEndpoint>,
    mixed_port: u16,
    clash_online: bool,
    group_ok: bool,
    current_node: &str,
    cfg: &AppConfig,
    advisory_conflicts: &[CrossGroupConflict],
    bound_geo_rx: tokio::sync::oneshot::Receiver<Option<String>>,
) -> (
    PreflightItem,
    PreflightItem,
    String,
    Option<u32>,
    String,
    String,
    bool,
    Option<String>,
    bool,
    bool,
    ExitGeoSubTimings,
) {
    let make_opt_placeholder = |status: CheckStatus, summary: String, evidence: String, guide: String| PreflightItem {
        id: "opt_exit_geo".into(),
        part: CheckPart::Opt,
        cat: "系统辅助优化".into(),
        icon: "geo".into(),
        mode: "只读风险监测".into(),
        title: "出口节点合规性与属地一致性".into(),
        status,
        summary,
        evidence,
        guide,
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };

    if !clash_online {
        return (
            PreflightItem {
                id: "node_geo".into(),
                part: CheckPart::Must,
                cat: "1. 代理与节点（改 Clash 配置）".into(),
                icon: "geo".into(),
                mode: "自动一键".into(),
                title: "出口节点真实可达性".into(),
                status: CheckStatus::Fail,
                summary: format!("[{FD_ERR_PROXY_OFFLINE}] 本地代理未就绪，无法经代理探测真实出口 IP 与 Anthropic 可达性"),
                evidence: format!("Proxy: http://127.0.0.1:{mixed_port} (Offline)"),
                guide: "请先确保 Clash Verge 在线后再重测出口可达性，或前往节点流量查看可用节点。".into(),
                fix_label: Some("前往「节点流量」查看与切换节点 →".into()),
                is_kill_item: false,
                is_failover: false,
            },
            make_opt_placeholder(
                CheckStatus::Warn,
                "代理离线，待联网后自动比对账号归属地、IP 稳定性与网页弹盾".into(),
                format!("Proxy: http://127.0.0.1:{mixed_port} (Offline)"),
                "该项仅作合规与风控参考，不阻断启动；待代理上线后自动实测。".into(),
            ),
            "代理离线".into(),
            None,
            "离线".into(),
            String::new(),
            false,
            None,
            false,
            false,
            ExitGeoSubTimings::default(),
        );
    }

    // 深度核验运行期间（后台正在逐个切 Claude-Fixed 核验节点）：严禁误把正在测的备选节点当成当前节点，也不允许此时放行启动
    let audit_prog = crate::mihomo::get_deep_audit_progress();
    if audit_prog.running {
        let target_node = if !audit_prog.original_node.is_empty() {
            audit_prog.original_node.as_str()
        } else {
            current_node
        };
        if let Some(rec) = crate::mihomo::get_fresh_verified_record(target_node) {
            let high_risk = matches!(rec.risk_level.as_str(), "abuser" | "proxy");
            let ok_base = !rec.blocked_country
                && !rec.cf_blocked
                && rec.claude_status != "offline"
                && !high_risk;
            let lat_label = rec
                .claude_delay_ms
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| "核验中".into());
            let summary = if !ok_base {
                format!(
                    "当前节点「{target_node}」可达性未通过（{} · {}），后台正在继续核验其余备选节点 ({}/{})",
                    rec.country_code, rec.claude_label, audit_prog.current_index, audit_prog.total
                )
            } else {
                format!(
                    "当前主节点真实可达（{} · {} · 后台静默评估其余备选节点 {}/{}）",
                    rec.country_code, rec.asn_purity, audit_prog.current_index, audit_prog.total
                )
            };
            return (
                PreflightItem {
                    id: "node_geo".into(),
                    part: CheckPart::Must,
                    cat: "1. 代理与节点（改 Clash 配置）".into(),
                    icon: "geo".into(),
                    mode: "深度核验中".into(),
                    title: "出口节点真实可达性".into(),
                    status: if ok_base {
                        CheckStatus::Ok
                    } else {
                        CheckStatus::Fail
                    },
                    summary,
                    evidence: format!(
                        "目标锁定节点: {target_node}\n已实测出口: {} ({}) | ASN: {} ({})\nAnthropic 状态: {} | AGY 参考: {}\n后台核验进度: {}/{}（当前探测：{}）",
                        rec.masked_ip,
                        rec.country_code,
                        rec.asn_purity,
                        rec.risk_detail,
                        rec.claude_label,
                        rec.gemini_label,
                        audit_prog.current_index,
                        audit_prog.total,
                        audit_prog.current_node
                    ),
                    guide: "后台正在逐个核验备选节点的真实 IP 类型与可达性，期间暂禁启动 Claude；全部完成并自动切回你的锁定节点后立刻恢复放行（也可点击停止核验）。".into(),
                    fix_label: None,
                    is_kill_item: rec.blocked_country || rec.cf_blocked || high_risk,
                    is_failover: false,
                },
                make_opt_placeholder(
                    CheckStatus::Ok,
                    format!("节点深度核验中 ({}/{})，完成后同步刷新属地与稳定性", audit_prog.current_index, audit_prog.total),
                    format!("Target Locked Node: {target_node} ({})", rec.country_code),
                    "深度核验完成后自动比对账号归属地与 24h IP 稳定性。".into(),
                ),
                rec.masked_ip,
                rec.claude_delay_ms,
                lat_label,
                rec.country_code,
                rec.blocked_country || high_risk,
                None,
                false,
                rec.cf_blocked,
                ExitGeoSubTimings::default(),
            );
        }

        return (
            PreflightItem {
                id: "node_geo".into(),
                part: CheckPart::Must,
                cat: "1. 代理与节点（改 Clash 配置）".into(),
                icon: "geo".into(),
                mode: "深度核验中".into(),
                title: "出口节点真实可达性".into(),
                status: CheckStatus::Fail,
                summary: format!(
                    "正在优先深度核验当前锁定节点（{}，进度 {}/{}），请稍候...",
                    target_node, audit_prog.current_index, audit_prog.total
                ),
                evidence: format!(
                    "Deep Audit Running: {}/{}\nCurrent Probing: {}\nTarget Locked Node: {}",
                    audit_prog.current_index, audit_prog.total, audit_prog.current_node, target_node
                ),
                guide: "正在优先核验你当前选中的节点真实出口 IP 与 Claude 可达性，核验完成前暂不放行启动 Claude。".into(),
                fix_label: None,
                is_kill_item: false,
                is_failover: false,
            },
            make_opt_placeholder(
                CheckStatus::Ok,
                "等待主节点核验完成后评估属地与稳定性".into(),
                format!("Target Locked Node: {target_node}"),
                "该项不阻断启动，主节点核验完毕后自动刷新。".into(),
            ),
            "核验中".into(),
            None,
            "核验中".into(),
            String::new(),
            false,
            None,
            false,
            false,
            ExitGeoSubTimings::default(),
        );
    }

    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let start = std::time::Instant::now();
    // 复用外层已发现的 Mihomo 端点，不再重复 discover_endpoint()，并加上单项硬超时
    let pure_rtt_fut = async {
        let t = std::time::Instant::now();
        let r = match endpoint {
            Some(ep) => tokio::time::timeout(
                Duration::from_millis(2600),
                crate::mihomo::probe_node_delay_via_mihomo(
                    ep,
                    current_node,
                    "http://cp.cloudflare.com/generate_204",
                    2400,
                    "204",
                ),
            )
            .await
            .ok()
            .flatten(),
            None => None,
        };
        (r, t.elapsed().as_millis() as u64)
    };
    let (
        (probe_res, geo_api_ms),
        (anthropic_probe, anthropic_api_ms),
        (web_cf_challenge, web_cf_ms),
        (pure_rtt, pure_rtt_ms),
        (claude_trace_samples, claude_trace_ms),
        bound_geo_shared,
    ) = tokio::join!(
        async {
            let t = std::time::Instant::now();
            let res = tokio::time::timeout(
                Duration::from_millis(4500),
                probe_geo_via_proxy(&proxy_url),
            )
            .await
            .unwrap_or_else(|_| Err("多源出口 IP 探测总超时（4.5s）".into()));
            (res, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let res = tokio::time::timeout(
                Duration::from_millis(4500),
                probe_anthropic_reachability(&proxy_url),
            )
            .await
            .unwrap_or_else(|_| (false, false, "探测 Anthropic API 超时 (4.5s)".into()));
            (res, t.elapsed().as_millis() as u64)
        },
        async {
            let t = std::time::Instant::now();
            let res = tokio::time::timeout(
                Duration::from_millis(3200),
                probe_claude_web_cf_challenge(&proxy_url),
            )
            .await
            .unwrap_or(false);
            (res, t.elapsed().as_millis() as u64)
        },
        pure_rtt_fut,
        async {
            let t = std::time::Instant::now();
            let res = tokio::time::timeout(
                Duration::from_millis(2800),
                crate::mihomo::collect_claude_trace_samples(&proxy_url, 2, 80),
            )
            .await
            .unwrap_or_default();
            (res, t.elapsed().as_millis() as u64)
        },
        async {
            // 与 probe_single_account_lock 共享本地 profile 扫描结果，彻底消灭后置串行 2.1s 重复扫盘
            tokio::time::timeout(Duration::from_secs(4), bound_geo_rx)
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten()
        },
    );
    let elapsed_ms = pure_rtt.unwrap_or_else(|| start.elapsed().as_millis() as u32);
    let sub_timings = ExitGeoSubTimings {
        geo_api_ms,
        geo_source: probe_res
            .as_ref()
            .map(|g| g.source.to_string())
            .unwrap_or_else(|_| "failed".into()),
        anthropic_api_ms,
        web_cf_ms,
        pure_rtt_ms,
        claude_trace_ms,
    };

    match probe_res {
        Ok(geo) => {
            let ip = geo.ip;
            let country = geo.country;
            let region_name = geo.region_name;
            let city = geo.city;
            let timezone = geo.timezone;
            let asn_org = geo.asn_org;
            let source = geo.source;
            if let Ok(mut guard) = latest_exit_geo_precision().write() {
                *guard = Some(ExitGeoPrecision {
                    country: country.clone(),
                    region_name: region_name.clone(),
                    city: city.clone(),
                    timezone: timezone.clone(),
                });
            }
            let loc_detail = match (region_name.is_empty(), city.is_empty()) {
                (false, false) => format!(" · {region_name} / {city}"),
                (false, true) => format!(" · {region_name}"),
                (true, false) => format!(" · {city}"),
                (true, true) => String::new(),
            };
            let masked = mask_ip_address(&ip);
            let ipv4_blocked = is_blocked_country(&country);
            let (known_pool, known_pool_cnt, known_split, known_split_detail) =
                if group_ok && !current_node.trim().is_empty() {
                    crate::mihomo::get_known_node_integrity_observation(current_node)
                } else {
                    (false, 0, false, String::new())
                };
            let trace_check =
                crate::mihomo::summarize_claude_trace_samples(&claude_trace_samples, &country);
            let trace_blocked = trace_check
                .as_ref()
                .map(|t| t.blocked_country)
                .unwrap_or(false);
            let trace_split = trace_check
                .as_ref()
                .map(|t| t.split_risk && !t.blocked_country)
                .unwrap_or(false);
            let dual_stack_split =
                !trace_blocked && (trace_split || (known_split && !known_split_detail.contains("禁区")));
            let trace_pool = trace_check
                .as_ref()
                .map(|t| t.multi_ip_pool)
                .unwrap_or(false);
            let multi_ip_pool = trace_pool || known_pool;
            let multi_ip_count = trace_check
                .as_ref()
                .map(|t| t.sample_count)
                .unwrap_or(0)
                .max(known_pool_cnt)
                .max(if multi_ip_pool { 2 } else { 0 });
            let blocked = ipv4_blocked || trace_blocked;
            let lat_label = format!("{elapsed_ms} ms");

            let (asn_purity, risk_level, risk_detail) = classify_ip_purity_and_risk(
                &asn_org,
                geo.is_datacenter,
                geo.is_vpn,
                geo.is_proxy,
                geo.is_abuser,
            );
            let drift_24h = crate::mihomo::record_verified_node_geo_guarded(
                current_node,
                &country,
                &masked,
                asn_purity,
                risk_level,
                risk_detail,
                blocked,
                group_ok,
            );
            // 必须在 record_verified_node_geo_guarded 之后写入本轮动态池/双栈分裂观测，防止 IPv4 变更触发的 invalidate 抹除刚写入的风险观测
            if group_ok && (multi_ip_pool || dual_stack_split || trace_blocked) {
                if let Some(ref t) = trace_check {
                    crate::mihomo::record_runtime_node_integrity_observation(
                        current_node,
                        t.multi_ip_pool,
                        t.sample_count,
                        t.split_risk,
                        &t.split_detail,
                    );
                }
            }

            let landing_sig = format!("{country}:{masked}");
            let baseline_changed = matches!(
                (&cfg.locked_node_for_ip, &cfg.locked_landing_ip),
                (Some(prev_node), Some(prev_sig))
                    if prev_node == current_node && prev_sig != &landing_sig
            );
            let ipv4_landing_drifted = drift_24h > 0 || baseline_changed;
            // 合规动态解锁池 / 跨区分流仅在建议项 opt_exit_geo 展示风险提示，不污染顶栏「守护正常」与 node_drift_warn
            let landing_drifted = ipv4_landing_drifted && !multi_ip_pool;
            if landing_drifted {
                crate::logger::log_event(
                    "WARN",
                    "preflight",
                    "landing_ip_drift",
                    Some(elapsed_ms as u64),
                    format!(
                        "检测到节点落地 IP 静默漂移: node={current_node} now={landing_sig} drift_24h={drift_24h}"
                    ),
                    Some(serde_json::json!({
                        "node": current_node,
                        "current": landing_sig,
                        "driftCount24h": drift_24h,
                    })),
                );
            }

            let (anthropic_ok, cf_blocked, anthropic_label) = anthropic_probe;
            let high_risk_ip = matches!(risk_level, "abuser" | "proxy");

            // 必须项 `node_geo`（出口节点真实可达性）仅校验 4 条硬底线：
            // 非禁区（含 claude.ai 双栈/分流出口非禁区）、非 CF 403 拉黑、非高危滥用/公共代理、api.anthropic.com 真实可达。
            let passed = !blocked && !cf_blocked && anthropic_ok && !high_risk_ip;

            if group_ok {
                crate::mihomo::record_verified_node_claude_probe(
                    current_node,
                    anthropic_ok,
                    cf_blocked,
                    web_cf_challenge,
                    blocked,
                    Some(elapsed_ms),
                );
            }

            let reach_summary = if !group_ok && (cf_blocked || blocked) {
                format!("策略组尚未锁死，当前走了默认/直连路由（{country} · {masked}），请先完成上方「策略组与全家桶规则锁死」后再复测")
            } else if cf_blocked {
                format!("当前出口被 Cloudflare 403 拉黑（{country} · {masked}），请立即前往节点流量更换纯净节点")
            } else if trace_blocked && !ipv4_blocked {
                let (t_loc, t_ip) = trace_check
                    .as_ref()
                    .map(|t| (t.trace_loc.as_str(), t.trace_masked_ip.as_str()))
                    .unwrap_or(("禁区", "*"));
                format!(
                    "[{FD_ERR_RULE_DRIFT}] claude.ai 实际双栈/分流出口落入禁区 {t_loc}（{t_ip}，常规 IPv4 为 {country}）！禁止启动 Claude"
                )
            } else if blocked {
                format!("[{FD_ERR_RULE_DRIFT}] 真实探测出口落入禁区 {country}（{masked}）！禁止启动 Claude")
            } else if high_risk_ip {
                format!("当前出口命中高危 IP 风险：{asn_purity}（{risk_detail} · {country} · {masked}），禁止启动")
            } else if !anthropic_ok {
                format!("当前节点无法连通 Anthropic API（{country} · {masked}），请切换可用节点")
            } else {
                format!(
                    "Anthropic API 真实可达 · {country} · {masked}（{elapsed_ms} ms · 非禁区无拉黑）"
                )
            };

            let trace_evidence_line = if let Some(ref t) = trace_check {
                format!(
                    "\nClaude Edge Trace (claude.ai): {} ({}) | Multi-IP Pool: {} | Split: {}",
                    t.trace_masked_ip,
                    t.trace_loc,
                    if t.multi_ip_pool {
                        format!("YES ({} distinct IPs in 2 probes)", t.sample_count)
                    } else {
                        "NO (Fixed single IP)".into()
                    },
                    if t.split_risk {
                        t.split_detail.as_str()
                    } else {
                        "Consistent"
                    }
                )
            } else {
                String::new()
            };

            let reach_evidence = format!(
                "Source: {source} (via {proxy_url}) | Latency: {elapsed_ms} ms\nExit IP: {masked} ({country}{loc_detail} · {})\nASN / Org: {} → {asn_purity} ({risk_detail})\nAnthropic API (api.anthropic.com): {anthropic_label}{trace_evidence_line}\n说明：账号属地一致性、双栈动态池预警与 24h IP 稳定性已独立移至下方「二、建议优化 → 出口节点合规性与属地一致性」（不阻断启动）。",
                if blocked { format!("BLOCKED ({FD_ERR_RULE_DRIFT})") } else { "Whitelisted".into() },
                if asn_org.is_empty() { "Unknown".into() } else { asn_org.clone() },
            );

            let item_reach = PreflightItem {
                id: "node_geo".into(),
                part: CheckPart::Must,
                cat: "1. 代理与节点（改 Clash 配置）".into(),
                icon: "geo".into(),
                mode: "自动一键 / 选节点".into(),
                title: "出口节点真实可达性".into(),
                status: if passed {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Fail
                },
                summary: reach_summary,
                evidence: reach_evidence,
                guide: if !group_ok && (cf_blocked || blocked) {
                    "当前检测到的是未建组/直连下的本机出口，不代表你的海外节点本身不可用；请先完成「策略组与全家桶规则锁死」后再重新实测。".into()
                } else if cf_blocked {
                    "当前节点出口 IP 已被 Cloudflare 403 拦截盾拉黑，请前往「节点流量」选择低风控 ISP/原生节点后重测。".into()
                } else if blocked {
                    "当前代理出口落入 Anthropic 不支持的禁区国家，请前往「节点流量」切回白名单安全节点后复测。".into()
                } else if high_risk_ip {
                    "当前出口 IP 命中高危公共代理或滥用标记，极易触发账号风控，请前往「节点流量」切换纯净节点。".into()
                } else if !anthropic_ok {
                    "当前节点无法连通 api.anthropic.com，请前往「节点流量」切换延迟稳定且可达的合规节点。".into()
                } else {
                    "已实测验证出口位于非禁区白名单、非高危代理/拉黑且 Anthropic API 真实可达（放行启动）。".into()
                },
                fix_label: if !passed {
                    Some("节点不可用，前往「节点流量」手动更换节点 →".into())
                } else {
                    None
                },
                is_kill_item: blocked || cf_blocked || high_risk_ip,
                is_failover: !passed,
            };

            // 建议项 `opt_exit_geo`（出口节点合规性与属地一致性，排在时区下方，不阻断启动）
            // 复用本轮并发 `probe_single_account_lock` 已扫描的归属地缓存，零重复扫盘
            let bound_geo = bound_geo_shared;
            let geo_cons = crate::account_audit::evaluate_geo_consistency(
                bound_geo.as_deref(),
                Some(&country),
            );
            let geo_cross_mismatch =
                geo_cons == crate::account_audit::GeoConsistency::CrossContinentMismatch;
            let has_advisory_cross_ip = !advisory_conflicts.is_empty();
            let node_advisory_acked = !current_node.trim().is_empty()
                && cfg
                    .acked_exit_advisory_nodes
                    .iter()
                    .any(|n| n.trim() == current_node.trim());
            let unacked_node_exit_advisory = !node_advisory_acked
                && (geo_cross_mismatch || dual_stack_split || multi_ip_pool);
            let opt_has_warn = blocked
                || high_risk_ip
                || unacked_node_exit_advisory
                || has_advisory_cross_ip
                || landing_drifted
                || web_cf_challenge;

            let bound_geo_line = match &bound_geo {
                Some(g) if geo_cross_mismatch => format!(
                    "属地与出口比对: 属地 {g} × 出口 {country}（跨洲错配）"
                ),
                Some(g)
                    if geo_cons
                        == crate::account_audit::GeoConsistency::SameContinentDiffCountry =>
                {
                    format!("属地与出口比对: 属地 {g} × 出口 {country}（同洲兼容）")
                }
                Some(g) => format!("属地与出口比对: 属地 {g} × 出口 {country}（同区一致）"),
                None => String::new(),
            };

            let advisory_summary_line = advisory_conflicts
                .first()
                .map(|c| {
                    format!(
                        "{} 走「{} → {}」与 Claude-Fixed「{}」跨节点双 IP（不阻断启动）",
                        c.domain, c.matched_group, c.matched_node, c.claude_fixed_node
                    )
                })
                .unwrap_or_default();

            let trace_loc_disp = trace_check
                .as_ref()
                .map(|t| t.trace_loc.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    known_split_detail
                        .split("出口(")
                        .nth(1)
                        .and_then(|rest| rest.split(')').next())
                        .filter(|cc| cc.len() == 2)
                        .map(|cc| cc.to_string())
                })
                .unwrap_or_else(|| country.clone());

            let opt_summary = if blocked {
                if trace_blocked && !ipv4_blocked {
                    format!("常规出口 {country}，但 Claude 实际出口落入禁区 {trace_loc_disp}（请先在上方必过项更换合规海外节点）")
                } else {
                    format!("当前出口 {country} 属于禁区（请先在上方必过项更换合规海外节点）")
                }
            } else if high_risk_ip {
                format!("{country} · {asn_purity} · 命中高危共享代理或滥用标记，请更换纯净节点")
            } else if landing_drifted {
                format!("{country} · {asn_purity} · 24h 落地 IP 漂移 {drift_24h} 次预警（{masked}）")
            } else if web_cf_challenge {
                format!("{country} · {asn_purity} · claude.ai 网页触发 CF 人机盾（API 畅通，不阻断启动）")
            } else if !node_advisory_acked && geo_cross_mismatch {
                format!(
                    "账号绑定属地 {} 与当前出口 {country} 跨洲错配（{masked}），建议前往节点流量切回同区节点",
                    bound_geo.as_deref().unwrap_or("?")
                )
            } else if !node_advisory_acked && dual_stack_split {
                let mode_tag = if multi_ip_pool { "机场动态解锁池" } else { "机场跨区分流" };
                format!(
                    "常规出口 {country}（{masked}）与 Claude 实际出口 {trace_loc_disp} 不一致（{mode_tag}）"
                )
            } else if !node_advisory_acked && multi_ip_pool {
                format!(
                    "{country} · {asn_purity} · 当前节点为同区多 IP 动态轮询池（每次连接轮换出口 IP）"
                )
            } else if has_advisory_cross_ip {
                advisory_summary_line.clone()
            } else if node_advisory_acked && (geo_cross_mismatch || dual_stack_split || multi_ip_pool) {
                format!("已确认继续使用当前节点（{country} · 已静默该节点动态换 IP 提醒）")
            } else if let Some(ref g) = bound_geo {
                format!("属地 {g} × 出口 {country} 一致 · {asn_purity} · 固定单 IP · 24h 0 漂移")
            } else {
                format!("{country} · {asn_purity} · 固定单 IP · 24h 0 漂移 · 无 CF 弹盾")
            };

            let cross_ip_evidence = if has_advisory_cross_ip {
                let details: Vec<String> = advisory_conflicts
                    .iter()
                    .map(|c| format!("{}: {}", c.domain, c.matched_group))
                    .collect();
                format!("\n跨组冲突提示: {}", details.join(" / "))
            } else {
                String::new()
            };

            let claude_exit_kv = if trace_blocked {
                format!("\nClaude 实际出口: {trace_loc_disp} · 落入禁区（禁止使用）")
            } else if dual_stack_split && multi_ip_pool {
                format!("\nClaude 实际出口: {trace_loc_disp} · 动态解锁池（跨区分流）")
            } else if dual_stack_split {
                format!("\nClaude 实际出口: {trace_loc_disp} · 跨区分流")
            } else if multi_ip_pool {
                format!("\n出口属性: 同区动态轮询池（{multi_ip_count} 个不同 IP）")
            } else {
                "\n出口属性: 固定单 IP（直出一致）".into()
            };

            let bound_prefix = if bound_geo_line.is_empty() {
                String::new()
            } else {
                format!("{bound_geo_line}\n")
            };

            let opt_evidence = format!(
                "{bound_prefix}真实出口地址: {country} · {masked}（{asn_purity}）{claude_exit_kv}\n24h 落地稳定性: {}\n网页端登录入口: {}{cross_ip_evidence}",
                if landing_drifted {
                    format!("DRIFT DETECTED（切换 {drift_24h} 次）")
                } else if multi_ip_pool {
                    if node_advisory_acked {
                        "动态轮换（已确认静默）".into()
                    } else {
                        "按连接动态轮换（无本机泄漏）".into()
                    }
                } else {
                    "稳定未漂移（0 次）".into()
                },
                if web_cf_challenge { "触发 CF 人机盾" } else { "无 CF 弹盾 (OK)" }
            );

            let opt_guide = if blocked || high_risk_ip {
                "当前节点出口已触发上方核心安全红线阻断，请前往「节点流量」切换至合规海外节点。".into()
            } else if landing_drifted {
                "同一节点 24 小时内落地 IP 发生静默变更。若确认新 IP 已稳定可点击下方重置漂移基准，或前往更换稳定节点。".into()
            } else if web_cf_challenge {
                "Anthropic API 畅通且不阻断启动，但 claude.ai 网页登录入口触发了 Cloudflare 人机盾；如频繁弹验证可前往更换无弹盾节点。".into()
            } else if !node_advisory_acked && geo_cross_mismatch {
                format!(
                    "你在「账户审计」已绑定注册属地 {}，但当前节点出口位于 {country}。本项不阻断启动，可按需切回同区节点，或确认继续使用当前节点。",
                    bound_geo.as_deref().unwrap_or("?")
                )
            } else if !node_advisory_acked && dual_stack_split {
                format!(
                    "机场在服务端将 Claude 分流至 {trace_loc_disp} 合规出口（无本机泄漏风险）。你可以确认继续使用当前节点，或前往更换出口属地一致的节点。"
                )
            } else if !node_advisory_acked && multi_ip_pool {
                "当前节点属地一致且无泄漏风险，但出口 IP 会在同区池内轮换。可确认继续使用，或按需切换固定单 IP 节点。".into()
            } else if has_advisory_cross_ip {
                "主代理组节点与 Claude-Fixed 不一致（本提示不阻断启动）。建议在 Clash 将主组选到同一节点。".into()
            } else if node_advisory_acked && (geo_cross_mismatch || dual_stack_split || multi_ip_pool) {
                "你已确认继续使用当前节点；运行期仅在出口落入禁区时执行熔断保护，不再重复弹出换 IP 提醒。".into()
            } else {
                "当前出口合规性、单 IP 固定度与网页端无弹盾状态均表现良好。".into()
            };

            let item_opt_compliance = PreflightItem {
                id: "opt_exit_geo".into(),
                part: CheckPart::Opt,
                cat: "系统辅助优化".into(),
                icon: "geo".into(),
                mode: "只读风险监测".into(),
                title: "出口节点合规性与属地一致性".into(),
                status: if opt_has_warn {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                },
                summary: opt_summary,
                evidence: opt_evidence,
                guide: opt_guide,
                fix_label: if blocked || high_risk_ip {
                    Some("前往「节点流量」更换合规海外节点 →".into())
                } else if landing_drifted || web_cf_challenge {
                    Some("前往「节点流量」更换稳定节点 →".into())
                } else if !node_advisory_acked && geo_cross_mismatch {
                    Some("前往「节点流量」切回同区节点 →".into())
                } else if !node_advisory_acked && dual_stack_split {
                    Some("前往「节点流量」更换属地一致节点 →".into())
                } else if !node_advisory_acked && multi_ip_pool {
                    Some("前往「节点流量」更换固定单 IP 节点 →".into())
                } else {
                    None
                },
                is_kill_item: false,
                is_failover: opt_has_warn,
            };

            (
                item_reach,
                item_opt_compliance,
                masked,
                Some(elapsed_ms),
                lat_label,
                country,
                blocked || high_risk_ip,
                Some(landing_sig),
                landing_drifted,
                cf_blocked,
                sub_timings,
            )
        }
        Err(err) => (
            PreflightItem {
                id: "node_geo".into(),
                part: CheckPart::Must,
                cat: "1. 代理与节点（改 Clash 配置）".into(),
                icon: "geo".into(),
                mode: "自动一键 / 选节点".into(),
                title: "出口节点真实可达性".into(),
                status: CheckStatus::Fail,
                summary: "经代理探测真实出口 IP 超时或失败，当前节点可能不可用".into(),
                evidence: format!("Proxy: {proxy_url}\nError: {err}"),
                guide: "当前节点外网探测失败，请检查节点连通性或切换同地区热备节点后重新实测。".into(),
                fix_label: Some("重新探测出口或切换安全节点".into()),
                is_kill_item: false,
                is_failover: true,
            },
            make_opt_placeholder(
                CheckStatus::Warn,
                "出口 IP 探测超时，暂无法比对注册属地与 24h 漂移".into(),
                format!("Proxy: {proxy_url}\nError: {err}"),
                "请先在上方恢复可用节点后再自动比对合规性。".into(),
            ),
            "探测失败".into(),
            None,
            "超时".into(),
            String::new(),
            false,
            None,
            false,
            false,
            sub_timings,
        ),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExitGeoPrecision {
    pub country: String,
    pub region_name: String,
    pub city: String,
    pub timezone: String,
}

fn latest_exit_geo_precision() -> &'static std::sync::RwLock<Option<ExitGeoPrecision>> {
    static CACHE: std::sync::OnceLock<std::sync::RwLock<Option<ExitGeoPrecision>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(None))
}

#[derive(Debug, Clone)]
pub struct GeoProbeInfo {
    pub ip: String,
    pub country: String,
    pub region_name: String,
    pub city: String,
    pub timezone: String,
    pub asn_org: String,
    pub source: &'static str,
    pub is_datacenter: Option<bool>,
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_abuser: Option<bool>,
}

/// 综合 ASN 机构名与 IP 情报标记输出 4 档纯净度：(展示名, risk_level, 紧凑说明)
/// SCORE-02 严格分级：封堵廉价 VPS / 伪原生空壳 LLC 冒充「ISP 住宅」，以及 `ipinfo.io` 缺失 `is_datacenter` 字段时的盲赠漏洞
pub fn classify_ip_purity_and_risk(
    org: &str,
    is_datacenter: Option<bool>,
    is_vpn: Option<bool>,
    is_proxy: Option<bool>,
    is_abuser: Option<bool>,
) -> (&'static str, &'static str, &'static str) {
    if is_abuser == Some(true) {
        return ("高危滥用", "abuser", "命中滥用黑名单");
    }
    if is_vpn == Some(true) || is_proxy == Some(true) {
        return ("共享代理", "proxy", "公共 VPN / 代理段");
    }
    if is_datacenter == Some(true) {
        return ("常规机房", "hosting", "0 滥用记录");
    }
    let l = org.to_lowercase();
    let hosting_kw = [
        "amazon",
        "aws",
        "google",
        "microsoft",
        "azure",
        "digitalocean",
        "linode",
        "akamai",
        "vultr",
        "hetzner",
        "ovh",
        "oracle",
        "alibaba",
        "tencent",
        "choopa",
        "m247",
        "datacamp",
        "hosting",
        "cloud",
        "vps",
        "server",
        "datacenter",
        "data center",
        "colocation",
        "dmit",
        "xtom",
        "misaka",
        "bandwagon",
        "it7 ",
        "racknerd",
        "spartan",
        "contabo",
        "leaseweb",
        "cogent",
        "zenlayer",
        "gcore",
        "bunny",
        "fastly",
        "cloudflare",
        "kamatera",
        "hostinger",
        "ionos",
        "interserver",
        "frantech",
        "buyvm",
        "wap.ac",
        "komi llc",
        "melbikomas",
        "sharktech",
        "psychz",
        "multacom",
        "quadranet",
        "colocrossing",
        "hivelocity",
        "equinix",
        "megaport",
        "worldstream",
        "hosthatch",
        "virtono",
        "clouvider",
        "hybula",
        "anexia",
    ];
    if hosting_kw.iter().any(|k| l.contains(k)) {
        return ("常规机房", "hosting", "0 滥用记录");
    }
    if is_datacenter == Some(false) {
        return ("ISP 住宅", "isp", "无代理标记");
    }
    let residential_isp_kw = [
        "residential",
        "telecom",
        "telekom",
        "broadband",
        "cable",
        "comcast",
        "verizon",
        "at&t",
        "charter",
        "spectrum",
        "t-mobile",
        "vodafone",
        "orange",
        "chunghwa",
        "hinet",
        "taiwan mobile",
        "far eastone",
        "kddi",
        "softbank",
        "ntt",
        "so-net",
        "kt corp",
        "sk broadband",
        "lg uplus",
        "singtel",
        "starhub",
        "telstra",
        "optus",
        "virgin media",
    ];
    if residential_isp_kw.iter().any(|k| l.contains(k)) {
        return ("ISP 住宅", "isp", "无代理标记");
    }
    if !l.is_empty() {
        return ("常规机房", "hosting", "0 滥用记录");
    }
    ("待验 IP", "unknown", "未识别 ASN")
}

/// 增量 12：极轻量无状态只读探针（绝不带账号 Cookie/Token），校验 api.anthropic.com 可达性并识别 CF 403 拉黑
/// 遇到单次网络抖动或刚切节点冷握手超时时自动重试 1 次（间隔 450ms），避免健康节点被瞬时毛刺误判不可用
async fn probe_anthropic_reachability(proxy_url: &str) -> (bool, bool, String) {
    let Ok(proxy) = reqwest::Proxy::all(proxy_url) else {
        return (false, false, "代理配置错误".into());
    };

    let mut last_err = String::new();
    for (attempt, timeout_ms) in [(0usize, 2400u64), (1usize, 2400u64)] {
        let Ok(client) = reqwest::Client::builder()
            .proxy(proxy.clone())
            .timeout(Duration::from_millis(timeout_ms))
            .user_agent(NEUTRAL_HTTP_PROBE_UA)
            .build()
        else {
            return (false, false, "客户端初始化失败".into());
        };

        match client.get("https://api.anthropic.com/v1/models").send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let cf_mitigated = resp
                    .headers()
                    .get("cf-mitigated")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let server_hdr = resp
                    .headers()
                    .get("server")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_lowercase();
                // 无认证头访问 /v1/models 正常返回 401 (authentication_error)，说明 TLS/CF 通道完全畅通；
                // 若返回 403 且含 Cloudflare 特征则为 IP 被拉黑拦截盾
                if code == 403 && (!cf_mitigated.is_empty() || server_hdr.contains("cloudflare")) {
                    return (false, true, format!("CF 403 已拉黑 (HTTP 403, server={server_hdr})"));
                }
                if code == 401 || code == 200 || code == 400 || code == 404 || code == 405 {
                    return (
                        true,
                        false,
                        format!("可达 (TLS 正常 · 无认证响应 HTTP {code} · 非 CF 403)"),
                    );
                }
                if code >= 500 && attempt == 0 {
                    last_err = format!("临时服务端错误 HTTP {code}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
                return (true, false, format!("响应 HTTP {code}"));
            }
            Err(e) => {
                last_err = format!("连接异常: {e}");
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    (false, false, last_err)
}

/// 无状态真实探测 claude.ai/login 是否触发 Cloudflare 人机弹盾（用于节点表标注黄色风险盾）
async fn probe_claude_web_cf_challenge(proxy_url: &str) -> bool {
    let Ok(proxy) = reqwest::Proxy::all(proxy_url) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(3000))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36")
        .build()
    else {
        return false;
    };

    match client.get("https://claude.ai/login").send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let cf_mitigated = resp
                .headers()
                .get("cf-mitigated")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = resp.text().await.unwrap_or_default();
            let snippet: String = body.chars().take(1200).collect();
            crate::mihomo::is_claude_web_cf_challenge(status, &cf_mitigated, &snippet)
        }
        Err(_) => false,
    }
}

async fn probe_geo_ipapi_is(client: reqwest::Client) -> Option<GeoProbeInfo> {
    let resp = client.get("https://api.ipapi.is/").send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let ip = val.get("ip").and_then(|v| v.as_str()).unwrap_or("");
    let country = val
        .get("location")
        .and_then(|l| l.get("country_code"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if ip.is_empty() || country.is_empty() {
        return None;
    }
    let asn_num = val
        .get("asn")
        .and_then(|a| a.get("asn"))
        .and_then(|v| v.as_u64())
        .map(|n| format!("AS{n}"))
        .unwrap_or_default();
    let asn_org_name = val
        .get("asn")
        .and_then(|a| a.get("org"))
        .and_then(|v| v.as_str())
        .or_else(|| val.get("company").and_then(|c| c.get("name")).and_then(|v| v.as_str()))
        .unwrap_or("");
    let org = format!("{asn_num} {asn_org_name}").trim().to_string();
    let region_name = val
        .get("location")
        .and_then(|l| l.get("state"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let city = val
        .get("location")
        .and_then(|l| l.get("city"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let timezone = val
        .get("location")
        .and_then(|l| l.get("timezone"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let asn_type_hosting = val
        .get("asn")
        .and_then(|a| a.get("type"))
        .and_then(|v| v.as_str())
        .map(|t| t.eq_ignore_ascii_case("hosting"))
        .unwrap_or(false);
    let company_type_hosting = val
        .get("company")
        .and_then(|c| c.get("type"))
        .and_then(|v| v.as_str())
        .map(|t| t.eq_ignore_ascii_case("hosting"))
        .unwrap_or(false);
    let is_dc = match val.get("is_datacenter").and_then(|v| v.as_bool()) {
        Some(true) => Some(true),
        Some(false) if asn_type_hosting || company_type_hosting => Some(true),
        other => other,
    };
    Some(GeoProbeInfo {
        ip: ip.to_string(),
        country: country.to_uppercase(),
        region_name,
        city,
        timezone,
        asn_org: org,
        source: "api.ipapi.is",
        is_datacenter: is_dc,
        is_vpn: val.get("is_vpn").and_then(|v| v.as_bool()),
        is_proxy: val.get("is_proxy").and_then(|v| v.as_bool()),
        is_abuser: val.get("is_abuser").and_then(|v| v.as_bool()),
    })
}

async fn probe_geo_ipinfo_io(client: reqwest::Client) -> Option<GeoProbeInfo> {
    let resp = client.get("https://ipinfo.io/json").send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let ip = val.get("ip").and_then(|v| v.as_str())?;
    let country = val.get("country").and_then(|v| v.as_str())?;
    if ip.is_empty() || country.is_empty() {
        return None;
    }
    Some(GeoProbeInfo {
        ip: ip.to_string(),
        country: country.to_uppercase(),
        region_name: val.get("region").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        city: val.get("city").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        timezone: val.get("timezone").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        asn_org: val.get("org").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        source: "ipinfo.io",
        is_datacenter: None,
        is_vpn: None,
        is_proxy: None,
        is_abuser: None,
    })
}

async fn probe_geo_ip_api_com(client: reqwest::Client) -> Option<GeoProbeInfo> {
    let resp = client
        .get("http://ip-api.com/json/?fields=status,countryCode,regionName,city,timezone,query,org,isp,as,proxy,hosting,mobile")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    if val.get("status").and_then(|v| v.as_str()) != Some("success") {
        return None;
    }
    let ip = val.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let country = val.get("countryCode").and_then(|v| v.as_str()).unwrap_or("");
    if ip.is_empty() || country.is_empty() {
        return None;
    }
    let as_str = val.get("as").and_then(|v| v.as_str()).unwrap_or("");
    let org_str = val.get("org").and_then(|v| v.as_str()).unwrap_or("");
    let asn_org = if !as_str.is_empty() {
        as_str.to_string()
    } else {
        org_str.to_string()
    };
    Some(GeoProbeInfo {
        ip: ip.to_string(),
        country: country.to_uppercase(),
        region_name: val.get("regionName").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        city: val.get("city").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        timezone: val.get("timezone").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        asn_org,
        source: "ip-api.com",
        is_datacenter: val.get("hosting").and_then(|v| v.as_bool()),
        is_vpn: None,
        is_proxy: val.get("proxy").and_then(|v| v.as_bool()),
        is_abuser: None,
    })
}

async fn probe_geo_country_is(client: reqwest::Client) -> Option<GeoProbeInfo> {
    let resp = client.get("https://api.country.is/").send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let ip = val.get("ip").and_then(|v| v.as_str())?;
    let country = val.get("country").and_then(|v| v.as_str())?;
    if ip.is_empty() || country.is_empty() {
        return None;
    }
    Some(GeoProbeInfo {
        ip: ip.to_string(),
        country: country.to_uppercase(),
        region_name: String::new(),
        city: String::new(),
        timezone: String::new(),
        asn_org: String::new(),
        source: "api.country.is",
        is_datacenter: None,
        is_vpn: None,
        is_proxy: None,
        is_abuser: None,
    })
}

/// 多源出口 IP 并发竞速探测（彻底消除主源超时 5000ms 串行空等）：
/// - 同时并发请求高完整度主源 `api.ipapi.is`（含 datacenter/vpn/proxy/abuser）、`ip-api.com`（含 hosting/proxy）与 `ipinfo.io`（各 2.6s 超时）；
/// - `api.ipapi.is` 返回即刻优先采用；若备选源先返回，则为主源保留 400ms 短优先窗口，窗口结束仍未返回则立即采用备选（优先保留风控字段更全的 `ip-api.com`）；
/// - 三源均失败才兜底 `api.country.is`（1.8s 超时）。
pub async fn probe_geo_via_proxy(proxy_url: &str) -> Result<GeoProbeInfo, String> {
    let proxy = reqwest::Proxy::all(proxy_url).map_err(|e| format!("构造代理配置失败: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(2600))
        .user_agent(NEUTRAL_HTTP_PROBE_UA)
        .build()
        .map_err(|e| format!("构造探测客户端失败: {e}"))?;

    // 0 = api.ipapi.is (最高完整度), 1 = ip-api.com (含 hosting/proxy), 2 = ipinfo.io
    let mut set = tokio::task::JoinSet::new();
    let c0 = client.clone();
    set.spawn(async move { (0u8, probe_geo_ipapi_is(c0).await) });
    let c1 = client.clone();
    set.spawn(async move { (1u8, probe_geo_ip_api_com(c1).await) });
    let c2 = client.clone();
    set.spawn(async move { (2u8, probe_geo_ipinfo_io(c2).await) });

    let mut primary_done = false;
    let mut best_fallback: Option<(u8, GeoProbeInfo)> = None;
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        let next_res = match grace_deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(item) => item,
                Err(_) => break,
            },
            None => set.join_next().await,
        };
        let Some(joined) = next_res else {
            break;
        };
        let Ok((rank, maybe_info)) = joined else {
            continue;
        };
        if rank == 0 {
            primary_done = true;
            if let Some(info) = maybe_info {
                set.abort_all();
                return Ok(info);
            }
            // 主源已失败：若已有备选，立即返回；否则继续等其余备选
            if let Some((_, fb)) = best_fallback.take() {
                set.abort_all();
                return Ok(fb);
            }
        } else if let Some(info) = maybe_info {
            let replace = best_fallback
                .as_ref()
                .map(|(cur_rank, _)| rank < *cur_rank)
                .unwrap_or(true);
            if replace {
                best_fallback = Some((rank, info));
            }
            if primary_done {
                if let Some((_, fb)) = best_fallback.take() {
                    set.abort_all();
                    return Ok(fb);
                }
            } else if grace_deadline.is_none() {
                // 备选已就绪：给主源 api.ipapi.is 最多 400ms 优先窗口，不拖慢整体延迟
                grace_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(400));
            }
        }
    }

    set.abort_all();
    if let Some((_, fb)) = best_fallback {
        return Ok(fb);
    }

    // 全部主/备源均失败，最后兜底 api.country.is
    if let Ok(Some(info)) = tokio::time::timeout(
        Duration::from_millis(1800),
        probe_geo_country_is(client),
    )
    .await
    {
        return Ok(info);
    }

    Err("多源出口 IP 探测均未成功响应（api.ipapi.is / ip-api.com / ipinfo.io / api.country.is）".into())
}

/// 增量 16 + R2-P1-13：检查并修复 Windows 物理网卡 IPv6 绑定、非 Clash 虚拟网卡全球单播 IPv6、Teredo 隧道与外网 IPv6 探针
/// 并发执行「原生 Win32+注册表网卡 IPv6 检查 (<5ms)」「OEM 安全解码 netsh Teredo 检测」「外网 IPv6 TCP 1200ms 探针」，
/// 彻底消除加载 3 个 PowerShell CIM 模块导致的 >6s 超时与 1.2s 串行累加。
async fn probe_ipv6_windows_only() -> PreflightItem {
    let adapters_fut = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::task::spawn_blocking(inspect_windows_ipv6_adapters_fast),
    );
    let teredo_fut = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::task::spawn_blocking(inspect_windows_teredo_oem_safe),
    );
    let tcp_probe_fut = async {
        let target: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        tokio::time::timeout(
            Duration::from_millis(1200),
            tokio::net::TcpStream::connect(target),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    };

    let (adapters_res, teredo_res, ipv6_reachable) =
        tokio::join!(adapters_fut, teredo_fut, tcp_probe_fut);

    let (
        enabled_adapters,
        ignored_tun_adapters,
        non_clash_global_v6_adapters,
        fallback_teredo,
        reg_disabled_components,
    ) = adapters_res
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_else(|| (Vec::new(), Vec::new(), Vec::new(), None, None));
    let teredo_enabled = teredo_res
        .ok()
        .and_then(|r| r.ok())
        .flatten()
        .or(fallback_teredo)
        .unwrap_or(false);

    let layer_adapter_ok = enabled_adapters.is_empty();
    let layer_probe_ok = !ipv6_reachable;
    // 物理网卡已禁 + 外网 IPv6 探针不可达 + Teredo 隧道未活跃，三者同时满足方判定通过
    let passed = layer_adapter_ok && layer_probe_ok && !teredo_enabled;

    let adapter_str = if enabled_adapters.is_empty() {
        "All Physical Adapters Disabled (OK)".into()
    } else {
        format!("Enabled on: {}", enabled_adapters.join(", "))
    };
    let tun_note = if ignored_tun_adapters.is_empty() {
        "无".into()
    } else {
        format!(
            "{}（Clash TUN 虚拟网卡受 ipv6:false 管控，已自动豁免）",
            ignored_tun_adapters.join(", ")
        )
    };
    let virtual_v6_note = if non_clash_global_v6_adapters.is_empty() {
        "未检出非 Clash 虚拟网卡全球单播 IPv6 (OK)".into()
    } else {
        format!(
            "警告：检测到非 Clash 虚拟网卡存在全球单播 IPv6 ({})，请确认其未旁路直连",
            non_clash_global_v6_adapters.join(", ")
        )
    };
    let teredo_note: &str = if teredo_enabled {
        "Enabled（建议点击一键修复将 DisabledComponents 升级为 0x21 并禁用 Teredo）"
    } else {
        "Disabled / Inactive (OK)"
    };
    let reg_str = match reg_disabled_components {
        Some(v) if (v & 0x21) == 0x21 || v == 0xff => format!("0x{v:02x} ({v}) (OK)"),
        Some(v) => format!("0x{v:02x} ({v})（未置 0x21 IPv4 优先+禁隧道掩码，实测无泄漏仅作记录）"),
        None => "Not Set".into(),
    };

    let summary = if passed {
        if !non_clash_global_v6_adapters.is_empty() {
            format!(
                "物理网卡 IPv6 已禁用且外网不可达（提醒：虚拟网卡 {} 含全球单播 IPv6）",
                non_clash_global_v6_adapters[0]
            )
        } else {
            "物理网卡 IPv6 已禁用且真实外网 IPv6 探测不可达".into()
        }
    } else if ipv6_reachable {
        format!("[{FD_ERR_IPV6_LEAK}] 严重：真实外网 IPv6 探针可直连出网，存在真实本地 IP 泄漏风险！")
    } else if teredo_enabled {
        format!("[{FD_ERR_IPV6_LEAK}] 检测到 Windows Teredo IPv6 隧道仍处于活跃状态，可能绕过物理网卡禁用发生 IPv6 旁路泄漏")
    } else {
        format!(
            "[{FD_ERR_IPV6_LEAK}] 检测到 {} 个物理网卡仍启用 ms_tcpip6（{}），存在 IPv6 直连风险",
            enabled_adapters.len(),
            enabled_adapters.first().cloned().unwrap_or_default()
        )
    };

    let evidence = format!(
        "1. 物理网卡 ms_tcpip6: {}\n2. 虚拟网卡豁免: {}\n3. 非 Clash 虚拟网卡全球单播 IPv6: {}\n4. Teredo 隧道状态: {}\n5. 注册表 Tcpip6 DisabledComponents: {}\n6. 外网 IPv6 连通探针 (2606:4700::1111): {}",
        adapter_str,
        tun_note,
        virtual_v6_note,
        teredo_note,
        reg_str,
        if layer_probe_ok { "Blocked / Unreachable (OK)" } else { "REACHABLE (LEAK!)" }
    );

    PreflightItem {
        id: "sys_ipv6".into(),
        part: CheckPart::Must,
        cat: "2. Windows 系统环境（改系统）".into(),
        icon: "ipv6".into(),
        mode: "管理员一键 + 实测".into(),
        title: "Windows 网卡 IPv6 禁用".into(),
        status: if passed {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        summary,
        evidence,
        guide: if passed {
            "Windows 物理网卡 ms_tcpip6 绑定与外网 IPv6 探针均已验证 0 泄漏（Mihomo 虚拟网卡由 Clash ipv6:false 独立管控，重载不会误报）。".into()
        } else {
            "仅对 Windows 物理网卡禁用 ms_tcpip6 绑定、禁用 Teredo/6to4/ISATAP 隧道并写入 DisabledComponents=0x21（IPv4 优先，不改 Clash 规则、不碰 Claude 目录），随后真实发起外网 IPv6 探测确认无法出网才变绿。".into()
        },
        fix_label: if passed {
            None
        } else {
            Some("管理员一键禁用网卡 IPv6 并实测验收".into())
        },
        is_kill_item: !passed && ipv6_reachable,
        is_failover: false,
    }
}

/// T-101 唯一端口真源：优先从在线 Mihomo GET /configs 读取真实 mixed-port（如 7897 / 7890），
/// 离线时回退解析 Clash Verge 的 verge.yaml，最后兜底 7890。严禁业务修复路径硬编码 7890。
pub async fn resolve_active_mixed_port() -> u16 {
    if let Some(ep) = discover_endpoint().await {
        if let Ok(cfg) = fetch_configs(&ep).await {
            if cfg.mixed_port > 0 {
                return cfg.mixed_port;
            }
        }
    }
    if let Some(dir) = clash_verge_config_dir() {
        if let Ok(raw) = fs::read_to_string(dir.join("verge.yaml")) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("verge_mixed_port:") {
                    if let Ok(p) = rest.trim().parse::<u16>() {
                        if p > 0 {
                            return p;
                        }
                    }
                }
            }
        }
    }
    7890
}

/// 纯函数：严格校验代理地址串是否全部指向本机回环地址且端口严格等于 `expected_port`（杜绝 `contains(":7897")` 子串绕过与远端代理漏检）
pub fn is_local_proxy_matching_port(raw: &str, expected_port: u16) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut seg_count = 0usize;
    for seg in trimmed.split(';') {
        let mut s = seg.trim();
        if s.is_empty() {
            continue;
        }
        seg_count += 1;
        if let Some((_, rhs)) = s.split_once('=') {
            s = rhs.trim();
        }
        if let Some((_, rhs)) = s.split_once("://") {
            s = rhs.trim();
        }
        if let Some((before_slash, _)) = s.split_once('/') {
            s = before_slash;
        }
        if let Some((_, after_at)) = s.rsplit_once('@') {
            s = after_at;
        }
        let Some((host_raw, port_raw)) = s.rsplit_once(':') else {
            return false;
        };
        let host = host_raw.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        let is_local = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
        if !is_local {
            return false;
        }
        match port_raw.trim().parse::<u16>() {
            Ok(p) if p == expected_port => {}
            _ => return false,
        }
    }
    seg_count > 0
}

/// 判断 NO_PROXY / WinINET ProxyOverride 列表是否包含通配 "*" 或 Claude/KYC/支付直连豁免
fn has_dangerous_no_proxy_bypass(raw: &str) -> bool {
    raw.split([',', ';', ' ', '\t'])
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            tok == "*"
                || tok == "*.*"
                || tok == ".*"
                || tok.contains("anthropic.com")
                || tok.contains("anthropic.ai")
                || tok.contains("claude.ai")
                || tok.contains("claude.com")
                || tok.contains("clau.de")
                || tok.contains("withpersona.com")
                || tok.contains("persona.co")
                || tok.contains("hcaptcha.com")
                || tok.contains("stripe.com")
        })
}

/// 纯函数：判定单个代理环境变量是否与 Clash 当前真实端口冲突而需要备份清理（供生产与单元测试共用）
pub fn should_clear_proxy_env_var(key: &str, val: &str, expected_port: u16) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }
    let upper_k = key.to_uppercase();
    if crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS
        .iter()
        .any(|k| *k == upper_k)
    {
        is_third_party_base_url(trimmed)
    } else if upper_k == "NO_PROXY" {
        has_dangerous_no_proxy_bypass(trimmed)
    } else if matches!(upper_k.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY") {
        !is_local_proxy_matching_port(trimmed, expected_port)
    } else {
        false
    }
}

/// 增量 14 & 16：独立拆出「系统代理与环境变量冲突排查」（仅修冲突环境变量与 WinINET，绝不碰 Claude 目录）
async fn probe_system_proxy_and_env(mixed_port: u16) -> (PreflightItem, bool) {
    let expected_port = mixed_port;
    let (conflicts, oauth_relay_found, wininet_summary) =
        tokio::task::spawn_blocking(move || inspect_system_proxy_and_env_sync(expected_port))
            .await
            .unwrap_or_else(|_| (Vec::new(), false, "WinINET 查询异常".into()));

    let passed = conflicts.is_empty();
    let summary = if passed {
        format!("CLI 代理环境变量 0 冲突 · WinINET 端口与 {mixed_port} 一致（三端同 IP）")
    } else if oauth_relay_found {
        format!("[{FD_ERR_LOG_POLLUTE}] 检测到第三方反代地址（{}），严禁喂入 Pro/Max OAuth！", conflicts[0])
    } else {
        format!("检测到 {} 处环境变量或系统代理冲突（{}），可能导致 CLI 与桌面端不同 IP", conflicts.len(), conflicts[0])
    };

    let evidence = if passed {
        format!(
            "ANTHROPIC_BASE_URL: Default Official\nCLI Env (HTTP/HTTPS/ALL_PROXY & NO_PROXY): 0 冲突 / 无直连豁免\nWinINET: {wininet_summary}"
        )
    } else {
        format!(
            "Detected Conflicts:\n{}\nWinINET: {wininet_summary}",
            conflicts.join("\n")
        )
    };

    (
        PreflightItem {
            id: "sys_env".into(),
            part: CheckPart::Must,
            cat: "2. Windows 系统环境（改系统）".into(),
            icon: "startup".into(),
            mode: "自动一键".into(),
            title: "系统代理与环境变量冲突排查".into(),
            status: if passed {
                CheckStatus::Ok
            } else {
                CheckStatus::Fail
            },
            summary,
            evidence,
            guide: if passed {
                "系统代理与终端环境变量零冲突，确保桌面端、CLI、网页版三端同 IP；使用网页版时建议关闭浏览器独立分流插件与 WebRTC 暴露。".into()
            } else {
                "仅备份并清理冲突的 Windows 环境变量（HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY / 非官方 ANTHROPIC_BASE_URL）或校准 WinINET 端口，绝不碰 Claude 账号目录。".into()
            },
            fix_label: if passed {
                None
            } else {
                Some("一键备份并清理冲突环境变量".into())
            },
            is_kill_item: false,
            is_failover: false,
        },
        oauth_relay_found,
    )
}

/// 原生 Win32 `GetAdaptersAddresses` 毫秒级快照（<3ms，零 PowerShell）：
/// 供 `inspect_wintun_adapter`、`detect_physical_adapters_with_loopback_dns` 与 `inspect_windows_ipv6_adapters_fast` 共享使用
#[cfg(windows)]
struct NativeWinAdapterSnapshot {
    if_index: u32,
    adapter_guid: String,
    friendly_name: String,
    description: String,
    is_up: bool,
    ipv4_dns_has_loopback: bool,
    has_global_unicast_v6: bool,
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 1024 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(windows)]
unsafe fn pstr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 256 && *ptr.add(len) != 0 {
        len += 1;
    }
    crate::startup_audit::decode_windows_bytes_with_code_page(
        std::slice::from_raw_parts(ptr, len),
        windows_sys::Win32::Globalization::CP_ACP,
    )
}

#[cfg(windows)]
fn query_windows_adapters_via_iphlpapi() -> Result<Vec<NativeWinAdapterSnapshot>, u32> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buf_len: u32 = 48 * 1024;
    let mut buf = vec![0u8; buf_len as usize];

    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW && buf_len > 0 && buf_len <= 8 * 1024 * 1024 {
        buf.resize(buf_len as usize, 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
    }
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }

    let mut result = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    let mut guard_steps = 0usize;
    while !cur.is_null() && guard_steps < 512 {
        guard_steps += 1;
        let adapter = unsafe { &*cur };
        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let adapter_guid = unsafe { pstr_to_string(adapter.AdapterName) };
        let friendly_name = unsafe { pwstr_to_string(adapter.FriendlyName) };
        let description = unsafe { pwstr_to_string(adapter.Description) };
        let is_up = adapter.OperStatus == IfOperStatusUp;

        let mut ipv4_dns_has_loopback = false;
        let mut dns = adapter.FirstDnsServerAddress;
        let mut dns_steps = 0usize;
        while !dns.is_null() && dns_steps < 32 {
            dns_steps += 1;
            let dns_entry = unsafe { &*dns };
            if !dns_entry.Address.lpSockaddr.is_null()
                && dns_entry.Address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>()
            {
                let sa = unsafe { &*dns_entry.Address.lpSockaddr };
                if sa.sa_family == AF_INET {
                    let sin = unsafe { &*(dns_entry.Address.lpSockaddr as *const SOCKADDR_IN) };
                    let bytes = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
                    if bytes == [127, 0, 0, 1] {
                        ipv4_dns_has_loopback = true;
                        break;
                    }
                }
            }
            dns = dns_entry.Next;
        }

        let mut has_global_unicast_v6 = false;
        let mut uni = adapter.FirstUnicastAddress;
        let mut uni_steps = 0usize;
        while !uni.is_null() && uni_steps < 64 {
            uni_steps += 1;
            let uni_entry = unsafe { &*uni };
            if !uni_entry.Address.lpSockaddr.is_null()
                && uni_entry.Address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN6>()
            {
                let sa = unsafe { &*uni_entry.Address.lpSockaddr };
                if sa.sa_family == AF_INET6 {
                    let sin6 = unsafe { &*(uni_entry.Address.lpSockaddr as *const SOCKADDR_IN6) };
                    let b = unsafe { sin6.sin6_addr.u.Byte };
                    // 2000::/3 全球单播 IPv6（即 2xxx: / 3xxx:）
                    if (b[0] & 0xe0) == 0x20 {
                        has_global_unicast_v6 = true;
                        break;
                    }
                }
            }
            uni = uni_entry.Next;
        }

        result.push(NativeWinAdapterSnapshot {
            if_index,
            adapter_guid,
            friendly_name,
            description,
            is_up,
            ipv4_dns_has_loopback,
            has_global_unicast_v6,
        });
        cur = adapter.Next;
    }

    Ok(result)
}

/// 检测是否存在非虚拟物理网卡（如 以太网/WLAN）的 IPv4 DNS 被异常残留写死为 127.0.0.1
/// 返回 `(InterfaceIndex, InterfaceAlias)`；优先通过 Win32 `GetAdaptersAddresses` 毫秒级原生检测（<3ms，零 PowerShell），
/// 仅在原生 API 异常时回退 PowerShell，100% 免疫中文网卡名 GBK 乱码且不降检测严格度。
#[cfg(windows)]
fn detect_physical_adapters_with_loopback_dns() -> Vec<(u32, String)> {
    if let Ok(adapters) = query_windows_adapters_via_iphlpapi() {
        return adapters
            .into_iter()
            .filter(|a| a.ipv4_dns_has_loopback && a.if_index > 0)
            .filter(|a| {
                let alias_low = a.friendly_name.to_ascii_lowercase();
                let desc_low = a.description.to_ascii_lowercase();
                let is_virtual = alias_low.contains("meta")
                    || alias_low.contains("mihomo")
                    || alias_low.contains("wintun")
                    || alias_low.contains("clash")
                    || alias_low.contains("loopback")
                    || alias_low.contains("vethernet")
                    || desc_low.contains("wintun")
                    || desc_low.contains("loopback");
                !is_virtual
            })
            .map(|a| (a.if_index, a.friendly_name))
            .collect();
    }

    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = crate::config::system_command("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -contains '127.0.0.1' -and $_.InterfaceAlias -notmatch 'Meta|Mihomo|Wintun|Clash|Loopback|vEthernet' } | ForEach-Object { \"$($_.InterfaceIndex)|$($_.InterfaceAlias)\" }",
        ])
        .output();
    let Ok(o) = out else {
        return Vec::new();
    };
    crate::startup_audit::decode_windows_cmd_output(&o.stdout)
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (idx_s, alias) = trimmed.split_once('|')?;
            let idx = idx_s.trim().parse::<u32>().ok()?;
            Some((idx, alias.trim().to_string()))
        })
        .collect()
}

#[cfg(not(windows))]
fn detect_physical_adapters_with_loopback_dns() -> Vec<(u32, String)> {
    Vec::new()
}

fn inspect_system_proxy_and_env_sync(expected_port: u16) -> (Vec<String>, bool, String) {
    let mut conflicts: Vec<String> = Vec::new();
    let mut oauth_relay = false;

    let mut check_pair = |scope: &str, key: &str, val: &str| {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return;
        }
        let upper_k = key.to_uppercase();
        if crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS
            .iter()
            .any(|k| *k == upper_k)
        {
            if is_third_party_base_url(trimmed) {
                oauth_relay = true;
                conflicts.push(format!("{scope} {key}={trimmed} (第三方反代高危)"));
            }
        } else if upper_k == "NO_PROXY" {
            if has_dangerous_no_proxy_bypass(trimmed) {
                conflicts.push(format!(
                    "{scope} NO_PROXY 包含通配 * 或 Anthropic/KYC 直连豁免: {trimmed}"
                ));
            }
        } else if matches!(upper_k.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY")
            && !is_local_proxy_matching_port(trimmed, expected_port) {
                conflicts.push(format!(
                    "{scope} {key}={trimmed} (与本机 Clash 端口 {expected_port} 冲突)"
                ));
            }
    };

    // 统一复用 ALL_ANTHROPIC_ENDPOINT_ENV_KEYS（含 ANTHROPIC_API_URL），彻底消灭巡检与清理键列表分裂
    let mut keys: Vec<&str> = crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS.to_vec();
    keys.extend_from_slice(&["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]);
    // 非 Windows 平台无注册表，退回检查当前进程环境；Windows 平台以持久化真源 HKCU/HKLM 为准，避免已清完注册表后自身进程旧快照永远卡红
    #[cfg(not(windows))]
    for &k in &keys {
        if let Ok(v) = std::env::var(k) {
            check_pair("Process ENV", k, &v);
        }
    }

    let mut wininet_summary = "未启用系统代理（TUN 模式接管）".to_string();

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        if let Ok(env_key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Environment") {
            for &k in &keys {
                if let Ok(v) = env_key.get_value::<String, _>(k) {
                    check_pair("HKCU\\Environment", k, &v);
                }
            }
        }
        // ENV-01：补扫 HKCU\Volatile Environment（及会话子键），防止域控登录脚本或沙盒启动器在此注入脏代理/反代变量
        if let Ok(vol_key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Volatile Environment") {
            for &k in &keys {
                if let Ok(v) = vol_key.get_value::<String, _>(k) {
                    check_pair("HKCU\\Volatile Environment", k, &v);
                }
            }
            for sub_name in vol_key.enum_keys().flatten() {
                if let Ok(sub_key) = vol_key.open_subkey(&sub_name) {
                    for &k in &keys {
                        if let Ok(v) = sub_key.get_value::<String, _>(k) {
                            check_pair(&format!("HKCU\\Volatile Environment\\{sub_name}"), k, &v);
                        }
                    }
                }
            }
        }
        if let Ok(sys_env_key) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
        {
            for &k in &keys {
                if let Ok(v) = sys_env_key.get_value::<String, _>(k) {
                    check_pair("HKLM\\Environment", k, &v);
                }
            }
        }
        if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        {
            let enabled: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
            let server: String = inet.get_value("ProxyServer").unwrap_or_default();
            let auto_cfg_url: String = inet.get_value("AutoConfigURL").unwrap_or_default();
            let proxy_override: String = inet.get_value("ProxyOverride").unwrap_or_default();
            if !auto_cfg_url.trim().is_empty() {
                conflicts.push(format!(
                    "WinINET AutoConfigURL (PAC 自动代理脚本)={auto_cfg_url}（可能劫持浏览器/系统流量绕过 Clash）"
                ));
            }
            if enabled == 1 && !server.trim().is_empty() {
                if is_local_proxy_matching_port(&server, expected_port) {
                    wininet_summary = format!("{server} (端口一致 · 三端同 IP)");
                } else {
                    wininet_summary = format!("{server} (与本机 Clash 端口 {expected_port} 不一致)");
                    conflicts.push(format!(
                        "WinINET ProxyServer={server} (与本机 Clash 端口 {expected_port} 冲突)"
                    ));
                }
                if has_dangerous_no_proxy_bypass(&proxy_override) {
                    conflicts.push(format!(
                        "WinINET ProxyOverride 包含通配或 Claude 直连例外: {proxy_override}"
                    ));
                }
            }
        }
        // 检测物理网卡是否残留 127.0.0.1 DNS（会导致关闭 TUN 后全网无法访问且无法导入订阅）
        for (_if_idx, adapter) in detect_physical_adapters_with_loopback_dns() {
            conflicts.push(format!(
                "物理网卡「{adapter}」DNS 残留为 127.0.0.1（关闭 TUN 后会导致断网且无法导入订阅，一键修复可自动恢复 DHCP）"
            ));
        }
    }

    // 检查 settings.json 中全部官方端点覆盖键（统一复用 ALL_ANTHROPIC_ENDPOINT_ENV_KEYS）
    if let Some(settings_path) = claude_settings_path() {
        if let Ok(raw) = fs::read_to_string(settings_path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(env_obj) = val.get("env").and_then(|e| e.as_object()) {
                    for ep_key in crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS {
                        if let Some(base_url) = env_obj.get(ep_key).and_then(|v| v.as_str()) {
                            if is_third_party_base_url(base_url) {
                                oauth_relay = true;
                                conflicts.push(format!("settings.json {ep_key}={base_url}"));
                            }
                        }
                    }
                }
            }
        }
    }

    conflicts.sort();
    conflicts.dedup();
    (conflicts, oauth_relay, wininet_summary)
}

fn fix_system_proxy_and_env(expected_port: u16) -> Result<String, String> {
    let mut backed_up = serde_json::Map::new();
    let keys = [
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_URL",
        "ANTHROPIC_API_BASE_URL",
        "CLAUDE_API_BASE_URL",
        "CLAUDE_CODE_API_BASE_URL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ];

    // 仅备份当前进程观测到的冲突变量（多线程异步进程内严禁调用 std::env::remove_var，注册表清理 + WM_SETTINGCHANGE 已负责持久化生效）
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            if should_clear_proxy_env_var(k, &v, expected_port) {
                backed_up.insert(format!("process:{k}"), Value::String(v));
            }
        }
    }

    let mut hkcu_orig_pairs: Vec<(String, String)> = Vec::new();
    let mut hklm_orig_pairs: Vec<(String, String)> = Vec::new();
    let mut wininet_orig_enable: Option<u32> = None;
    let mut wininet_orig_server: Option<String> = None;
    let mut wininet_orig_auto_config: Option<String> = None;
    let mut wininet_orig_proxy_override: Option<String> = None;
    let mut dns_fix_err: Option<String> = None;
    let mut hklm_perm_err: Option<String> = None;

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
        use winreg::RegKey;
        let mut reg_changed = false;
        if let Ok(env_key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
        {
            for k in keys {
                if let Ok(v) = env_key.get_value::<String, _>(k) {
                    if should_clear_proxy_env_var(k, &v, expected_port) {
                        hkcu_orig_pairs.push((k.to_string(), v.clone()));
                        backed_up.insert(format!("hkcu:{k}"), Value::String(v));
                        if env_key.delete_value(k).is_ok() {
                            reg_changed = true;
                        }
                    }
                }
            }
        }
        if let Ok(vol_key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Volatile Environment", KEY_READ | KEY_WRITE)
        {
            for k in keys {
                if let Ok(v) = vol_key.get_value::<String, _>(k) {
                    if should_clear_proxy_env_var(k, &v, expected_port) {
                        backed_up.insert(format!("hkcu_volatile:{k}"), Value::String(v));
                        if vol_key.delete_value(k).is_ok() {
                            reg_changed = true;
                        }
                    }
                }
            }
            let sub_names: Vec<String> = vol_key.enum_keys().flatten().collect();
            for sub_name in sub_names {
                if let Ok(sub_key) =
                    vol_key.open_subkey_with_flags(&sub_name, KEY_READ | KEY_WRITE)
                {
                    for k in keys {
                        if let Ok(v) = sub_key.get_value::<String, _>(k) {
                            if should_clear_proxy_env_var(k, &v, expected_port) {
                                backed_up.insert(
                                    format!("hkcu_volatile_{sub_name}:{k}"),
                                    Value::String(v),
                                );
                                if sub_key.delete_value(k).is_ok() {
                                    reg_changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        // T-101 + BUG-P1-13：同步清理 HKLM 系统级冲突环境变量；若存在 HKLM 冲突但无管理员写权限，走提权清理或明确报错绝不静默吞错
        match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(sys_env_key) => {
                for k in keys {
                    if let Ok(v) = sys_env_key.get_value::<String, _>(k) {
                        if should_clear_proxy_env_var(k, &v, expected_port) {
                            hklm_orig_pairs.push((k.to_string(), v.clone()));
                            backed_up.insert(format!("hklm:{k}"), Value::String(v));
                            if sys_env_key.delete_value(k).is_ok() {
                                reg_changed = true;
                            }
                        }
                    }
                }
            }
            Err(_) => {
                // 只读探测 HKLM 是否真有冲突，有冲突则提权删除，失败明确回传错误
                if let Ok(ro) = RegKey::predef(HKEY_LOCAL_MACHINE)
                    .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
                {
                    let mut hklm_del_cmds = Vec::new();
                    let mut hklm_pending_pairs: Vec<(String, String)> = Vec::new();
                    for k in keys {
                        if let Ok(v) = ro.get_value::<String, _>(k) {
                            if should_clear_proxy_env_var(k, &v, expected_port) {
                                hklm_pending_pairs.push((k.to_string(), v));
                                hklm_del_cmds.push(format!(
                                    "Remove-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment' -Name '{}' -ErrorAction Stop",
                                    k.replace('\'', "''")
                                ));
                            }
                        }
                    }
                    if !hklm_del_cmds.is_empty() {
                        match crate::rollback::run_ps_elevated_checked(
                            &hklm_del_cmds.join("; "),
                            "清理 HKLM 系统级冲突代理环境变量",
                        ) {
                            Ok(_) => {
                                reg_changed = true;
                                for (k, v) in hklm_pending_pairs {
                                    backed_up.insert(format!("hklm:{k}"), Value::String(v.clone()));
                                    hklm_orig_pairs.push((k, v));
                                }
                            }
                            Err(err) => hklm_perm_err = Some(err),
                        }
                    }
                }
            }
        }
        if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        ) {
            let enabled: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
            let server: String = inet.get_value("ProxyServer").unwrap_or_default();
            // 同步更新启用的冲突代理或残留的旧本地代理端口
            let stale_local = !crate::rollback::extract_local_proxy_ports(&server).is_empty()
                && !is_local_proxy_matching_port(&server, expected_port);
            if (enabled == 1 || stale_local)
                && !server.trim().is_empty()
                && !is_local_proxy_matching_port(&server, expected_port)
            {
                wininet_orig_enable = Some(enabled);
                wininet_orig_server = Some(server.clone());
                backed_up.insert("wininet:ProxyServer".into(), Value::String(server));
                if inet.set_value("ProxyServer", &format!("127.0.0.1:{expected_port}")).is_ok() {
                    reg_changed = true;
                }
            }
            let auto_cfg: String = inet.get_value("AutoConfigURL").unwrap_or_default();
            if !auto_cfg.trim().is_empty() {
                wininet_orig_auto_config = Some(auto_cfg.clone());
                backed_up.insert("wininet:AutoConfigURL".into(), Value::String(auto_cfg));
                if inet.delete_value("AutoConfigURL").is_ok() {
                    reg_changed = true;
                }
            }
            let proxy_override: String = inet.get_value("ProxyOverride").unwrap_or_default();
            if enabled == 1 && has_dangerous_no_proxy_bypass(&proxy_override) {
                wininet_orig_proxy_override = Some(proxy_override.clone());
                backed_up.insert("wininet:ProxyOverride".into(), Value::String(proxy_override.clone()));
                let cleaned: Vec<&str> = proxy_override
                    .split(';')
                    .map(str::trim)
                    .filter(|seg| !seg.is_empty() && !has_dangerous_no_proxy_bypass(seg))
                    .collect();
                let new_val = if cleaned.is_empty() {
                    "localhost;127.*;<local>".to_string()
                } else {
                    cleaned.join(";")
                };
                if inet.set_value("ProxyOverride", &new_val).is_ok() {
                    reg_changed = true;
                }
            }
        }
        // 自动恢复物理网卡被 Clash 卸载残留写死的 127.0.0.1 DNS 为 DHCP 自动获取，按纯数字 InterfaceIndex 执行 100% 免疫中文乱码
        let broken_dns_adapters = detect_physical_adapters_with_loopback_dns();
        if !broken_dns_adapters.is_empty() {
            let mut cmds = Vec::new();
            for (if_idx, adapter) in &broken_dns_adapters {
                backed_up.insert(format!("dns:{adapter}({if_idx})"), Value::String("127.0.0.1".into()));
                cmds.push(format!(
                    "Set-DnsClientServerAddress -InterfaceIndex {if_idx} -ResetServerAddresses -ErrorAction Stop"
                ));
            }
            cmds.push("ipconfig /flushdns | Out-Null".into());
            if let Err(err) = crate::rollback::run_ps_elevated_checked(
                &cmds.join("; "),
                "重置物理网卡 127.0.0.1 DNS 为自动获取",
            ) {
                dns_fix_err = Some(err);
            }
        }
        if reg_changed {
            crate::rollback::notify_windows_env_and_inet_refresh();
        }
    }

    // 同步移除 settings.json 中全部第三方端点覆盖键（统一复用 ALL_ANTHROPIC_ENDPOINT_ENV_KEYS，全 5 键均纳入 First-Write-Wins 基线且写盘失败绝不静默吞错）
    let mut settings_write_err: Option<String> = None;
    if let Some(settings_path) = claude_settings_path() {
        if let Ok(raw) = fs::read_to_string(&settings_path) {
            if let Ok(mut val) = serde_json::from_str::<Value>(&raw) {
                let mut modified = false;
                let mut removed_settings_env: std::collections::HashMap<String, Option<String>> =
                    std::collections::HashMap::new();
                if let Some(env_map) = val.get_mut("env").and_then(|e| e.as_object_mut()) {
                    for ep_key in crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS {
                        if let Some(base_url) = env_map
                            .get(ep_key)
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                        {
                            if is_third_party_base_url(&base_url) {
                                removed_settings_env
                                    .insert(ep_key.to_string(), Some(base_url.clone()));
                                env_map.remove(ep_key);
                                modified = true;
                            }
                        }
                    }
                }
                if modified {
                    match serde_json::to_string_pretty(&val) {
                        Ok(serialized) => {
                            if let Err(e) = atomic_write_text(&settings_path, &serialized) {
                                settings_write_err = Some(format!(
                                    "清理 ~/.claude/settings.json 第三方端点失败（未写基线）: {e}"
                                ));
                            } else {
                                // 仅当写盘真正成功后，才记录全部被移除的 5 个端点键到 First-Write-Wins 基线（与 rollback_claude_settings_inner 100% 对称）
                                crate::rollback::capture_claude_settings_env_baseline_if_needed(
                                    &settings_path,
                                    true,
                                    &removed_settings_env,
                                );
                                for (k, v) in &removed_settings_env {
                                    if let Some(orig) = v {
                                        backed_up.insert(
                                            format!("settings:{k}"),
                                            Value::String(orig.clone()),
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            settings_write_err =
                                Some(format!("序列化 ~/.claude/settings.json 失败: {e}"));
                        }
                    }
                }
            }
        }
    }

    // 写入 First-Write-Wins 系统基线快照（含 WinINET AutoConfigURL / ProxyOverride），供「撤回中心」100% 对称还原
    // 注意：settings.json 全部 5 个端点键已唯一收口至 `claude_settings` 基线，不再重复写入 `sys_env.claude_settings_base_url` 避免双基线冲突
    crate::rollback::capture_sys_env_baseline_with_wininet_extras(
        &hkcu_orig_pairs,
        &hklm_orig_pairs,
        wininet_orig_enable,
        wininet_orig_server,
        wininet_orig_auto_config,
        wininet_orig_proxy_override,
        None,
    );

    if !backed_up.is_empty() {
        if let Some(home) = dirs::home_dir() {
            let dir = home.join(".fd-claude-guard");
            let _ = fs::create_dir_all(&dir);
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let backup_json =
                serde_json::to_string_pretty(&Value::Object(backed_up)).unwrap_or_default();
            let _ = atomic_write_text(&dir.join(format!("env-backup-{ts}.json")), &backup_json);
        }
    }

    if let Some(err) = settings_write_err {
        return Err(err);
    }
    if let Some(err) = hklm_perm_err {
        return Err(err);
    }
    if let Some(err) = dns_fix_err {
        return Err(err);
    }

    Ok("已先备份并清理冲突代理环境变量 / 校准 WinINET 端口与物理网卡 DNS（可随时在「系统设置 → 清理恢复」撤回）。".into())
}

/// 纯函数判定 Windows 定位隐私隔离状态（供探针与单元测试共用）
pub fn evaluate_location_privacy(
    hklm_val: &str,
    hkcu_val: &str,
    non_packaged_val: &str,
    lfsvc_start: Option<u32>,
    lfsvc_running: bool,
) -> (bool, Vec<String>) {
    let mut issues = Vec::new();
    if hklm_val.eq_ignore_ascii_case("Allow") {
        issues.push("设备级定位开关（HKLM）处于 Allow 开启状态".to_string());
    }
    if hkcu_val.eq_ignore_ascii_case("Allow") {
        issues.push("当前用户定位权限（HKCU）处于 Allow 开启状态".to_string());
    }
    if non_packaged_val.eq_ignore_ascii_case("Allow") {
        issues.push("桌面应用（Claude / Electron NonPackaged）允许访问系统定位".to_string());
    }
    if lfsvc_running {
        issues.push("Windows 地理定位服务（lfsvc）仍在后台运行".to_string());
    } else if let Some(start) = lfsvc_start {
        if start != 4 {
            issues.push(format!(
                "Windows 地理定位服务（lfsvc）未禁用（Start={start}，可能被系统组件拉起）"
            ));
        }
    }
    (issues.is_empty(), issues)
}

#[derive(Debug, Clone)]
struct LocationPrivacyState {
    hklm_val: String,
    hkcu_val: String,
    non_packaged_val: String,
    lfsvc_start: Option<u32>,
    lfsvc_running: bool,
}

fn inspect_windows_location_privacy_sync() -> LocationPrivacyState {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CONSENT_SUBKEY: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        const NON_PACKAGED_SUBKEY: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged";

        let hklm_val = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(CONSENT_SUBKEY)
            .ok()
            .and_then(|k| k.get_value::<String, _>("Value").ok())
            .unwrap_or_else(|| "NotSet".into());
        let hkcu_val = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(CONSENT_SUBKEY)
            .ok()
            .and_then(|k| k.get_value::<String, _>("Value").ok())
            .unwrap_or_else(|| "NotSet".into());
        let non_packaged_val = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(NON_PACKAGED_SUBKEY)
            .ok()
            .and_then(|k| k.get_value::<String, _>("Value").ok())
            .unwrap_or_else(|| "NotSet".into());

        let lfsvc_start = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\lfsvc")
            .ok()
            .and_then(|k| k.get_value::<u32, _>("Start").ok());

        let lfsvc_running = crate::config::system_command("sc")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["query", "lfsvc"])
            .output()
            .ok()
            .map(|out| {
                let stdout =
                    crate::startup_audit::decode_windows_cmd_output(&out.stdout).to_uppercase();
                stdout.contains("RUNNING")
            })
            .unwrap_or(false);

        LocationPrivacyState {
            hklm_val,
            hkcu_val,
            non_packaged_val,
            lfsvc_start,
            lfsvc_running,
        }
    }

    #[cfg(not(windows))]
    {
        LocationPrivacyState {
            hklm_val: "Deny".into(),
            hkcu_val: "Deny".into(),
            non_packaged_val: "Deny".into(),
            lfsvc_start: Some(4),
            lfsvc_running: false,
        }
    }
}

/// 检查 Windows 系统定位权限与地理定位服务（lfsvc）是否已关闭，防止 Claude / Chromium 获取本地真实位置
async fn probe_windows_location_privacy() -> PreflightItem {
    let st = tokio::task::spawn_blocking(inspect_windows_location_privacy_sync)
        .await
        .unwrap_or(LocationPrivacyState {
            hklm_val: "Unknown".into(),
            hkcu_val: "Unknown".into(),
            non_packaged_val: "Unknown".into(),
            lfsvc_start: None,
            lfsvc_running: false,
        });

    let (passed, issues) = evaluate_location_privacy(
        &st.hklm_val,
        &st.hkcu_val,
        &st.non_packaged_val,
        st.lfsvc_start,
        st.lfsvc_running,
    );

    let start_label = match st.lfsvc_start {
        Some(4) => "Disabled (4 · 已禁用)".to_string(),
        Some(3) => "Manual (3 · 手动)".to_string(),
        Some(2) => "Automatic (2 · 自动)".to_string(),
        Some(other) => format!("Mode ({other})"),
        None => "NotFound".to_string(),
    };

    let summary = if passed {
        "Windows 系统/用户/桌面应用定位权限均已 Deny，且 lfsvc 地理定位服务已禁用停运".into()
    } else {
        format!(
            "存在 {} 项系统定位泄漏风险（{}），建议一键关闭防 Claude 获取本地位置",
            issues.len(),
            issues[0]
        )
    };

    let evidence = format!(
        "1. 设备级定位 (HKLM ConsentStore\\location): {}\n2. 当前用户定位 (HKCU ConsentStore\\location): {}\n3. 桌面应用定位 (HKCU ...\\NonPackaged): {}\n4. 地理定位服务 (lfsvc): {} | 状态: {}",
        st.hklm_val,
        st.hkcu_val,
        st.non_packaged_val,
        start_label,
        if st.lfsvc_running { "RUNNING (运行中!)" } else { "STOPPED (已停止)" }
    );

    PreflightItem {
        id: "sys_location".into(),
        part: CheckPart::Must,
        cat: "2. Windows 系统环境（改系统）".into(),
        icon: "location".into(),
        mode: "管理员一键 + 实测".into(),
        title: "Windows 系统定位服务关闭".into(),
        status: if passed {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        summary,
        evidence,
        guide: if passed {
            "Windows 设备级、用户级、桌面应用定位权限与地理定位服务（lfsvc）均已彻底关闭，可防止 Electron/Chromium 经系统 Wi-Fi 定位暴露真实位置。".into()
        } else {
            "仅关闭 Windows 定位权限（HKLM/HKCU/NonPackaged 置为 Deny）并停止/禁用地理定位服务 lfsvc，绝不改 Clash 配置、绝不碰 Claude 目录；完成后自动复测变绿。".into()
        },
        fix_label: if passed {
            None
        } else {
            Some("管理员一键关闭系统定位并禁用 lfsvc".into())
        },
        is_kill_item: false,
        is_failover: false,
    }
}

fn fix_windows_location_privacy() -> Result<String, String> {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        // 先锁定 First-Write-Wins 基线快照，供用户随时一键撤回（记录调用前状态，防取消 UAC 产生幽灵基线）
        let had_loc_baseline = crate::rollback::has_location_baseline();
        crate::rollback::capture_location_baseline_if_needed();

        const CONSENT_SUBKEY: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        const NON_PACKAGED_SUBKEY: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged";

        // 1. 先执行需管理员提权的 HKLM 设备定位与 lfsvc 停用；若用户取消 UAC，绝不留下脏 HKCU 修改与幽灵基线
        let ps_inner = concat!(
            "$p = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location'; ",
            "if (!(Test-Path $p)) { New-Item -Path $p -Force | Out-Null }; ",
            "Set-ItemProperty -Path $p -Name Value -Value 'Deny' -Force; ",
            "Stop-Service -Name lfsvc -Force -ErrorAction SilentlyContinue; ",
            "Set-Service -Name lfsvc -StartupType Disabled -ErrorAction SilentlyContinue"
        );
        if let Err(err) = crate::rollback::run_ps_elevated_checked(ps_inner, "关闭 Windows 设备定位权限与禁用 lfsvc") {
            if !had_loc_baseline {
                crate::rollback::clear_location_baseline();
            }
            return Err(err);
        }

        // 2. HKLM 提权成功后，再写入当前用户级与桌面应用级定位权限
        if let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(CONSENT_SUBKEY) {
            let _ = key.set_value("Value", &"Deny");
        }
        if let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(NON_PACKAGED_SUBKEY) {
            let _ = key.set_value("Value", &"Deny");
        }
    }
    Ok("已将系统/用户/桌面应用定位权限设为 Deny，并停止禁用 Windows 地理定位服务 lfsvc（可随时在「系统设置 → 清理恢复」一键撤回）。".into())
}

/// 判断网卡是否属于 Clash / Mihomo 动态创建的 TUN 虚拟网卡（每次开关 TUN/重载都会被系统重建并默认勾选 ms_tcpip6）
pub fn is_clash_tun_virtual_adapter(name: &str, description: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let d = description.trim().to_ascii_lowercase();
    n == "mihomo"
        || n == "clash"
        || n == "meta"
        || n.starts_with("mihomo")
        || n.starts_with("clash")
        || d.contains("wintun")
        || d.contains("mihomo")
        || d.contains("clash")
}

/// 统一根据 Teredo 的 `Type` 与 `State` 字段值判断隧道是否处于真实活跃态（兼容英文属性与本地化中文值）。
fn is_teredo_type_state_active(
    teredo_type: Option<&str>,
    teredo_state: Option<&str>,
) -> bool {
    if let Some(t) = teredo_type {
        let t_low = t.trim().to_ascii_lowercase();
        if t_low.contains("disabled") || t_low.contains("禁用") {
            return false;
        }
    }
    if let Some(s) = teredo_state {
        let s_low = s.trim().to_ascii_lowercase();
        if s_low.contains("offline")
            || s_low.contains("dormant")
            || s_low.contains("disabled")
            || s_low.contains("脱机")
            || s_low.contains("休眠")
            || s_low.contains("禁用")
        {
            return false;
        }
        if s_low.contains("qualified") || s_low.contains("probe") || s_low.contains("已限定") {
            return true;
        }
    }
    if let (Some(t), Some(s)) = (teredo_type, teredo_state) {
        let t_low = t.trim().to_ascii_lowercase();
        let s_low = s.trim();
        if !s_low.is_empty() {
            return t_low.contains("client") || t_low.contains("客户端");
        }
    }
    false
}

/// 解析 PowerShell `Get-NetTeredoConfiguration` + `Get-NetTeredoState` 输出的英文 `Type` / `State` 属性。
/// 返回 `Some(bool)` 表示已可权威判定；返回 `None` 表示状态字段缺失（如 `Get-NetTeredoState` 无输出或系统缺 NetTransition 模块），
/// 由调用方回退至经 OEM 代码页解码的 `netsh interface teredo show state` 二次确认。
fn parse_ps_teredo_active(type_raw: &str, state_raw: &str) -> Option<bool> {
    let t = type_raw.trim();
    let s = state_raw.trim();
    let t_opt = (!t.is_empty()).then_some(t);
    let s_opt = (!s.is_empty()).then_some(s);
    if let Some(tv) = t_opt {
        let t_low = tv.to_ascii_lowercase();
        if t_low.contains("disabled") || t_low.contains("禁用") {
            return Some(false);
        }
    }
    if s_opt.is_some() {
        return Some(is_teredo_type_state_active(t_opt, s_opt));
    }
    None
}

/// 按行解析 `netsh interface teredo show state` 文本输出，精准判断 Teredo 隧道是否处于真实活跃态。
/// 仅读取 `Type`/`类型` 与 `State`/`状态` 键值行，彻底免疫 `Client Refresh Interval` / `Client Port` 等标题行误判。
fn parse_netsh_teredo_active(output: &str) -> bool {
    let mut teredo_type: Option<String> = None;
    let mut teredo_state: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let split = line.split_once(':').or_else(|| line.split_once('：'));
        let Some((k, v)) = split else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_ascii_lowercase();
        if val.is_empty() {
            continue;
        }
        if key == "type" || key == "类型" {
            teredo_type = Some(val);
        } else if key == "state" || key == "状态" {
            teredo_state = Some(val);
        }
    }

    is_teredo_type_state_active(teredo_type.as_deref(), teredo_state.as_deref())
}

/// 按 Windows 系统 OEM 代码页无损解码 `netsh interface teredo show state` 原始字节并判定是否活跃，
/// 彻底根治中文 Windows（CP936/GBK）下 `from_utf8_lossy` 把“类型/状态”解成乱码导致的 fail-open 漏报。
#[cfg(any(windows, test))]
fn parse_netsh_teredo_active_bytes(raw: &[u8]) -> bool {
    let decoded = crate::startup_audit::decode_windows_cmd_output(raw);
    parse_netsh_teredo_active(&decoded)
}

/// 当单项自动修复脚本执行完毕但二次复测仍未通过时，将真实复测失败原因拼接至返回消息，
/// 避免界面仅提示“已执行成功”误导用户反复重试。
fn format_post_fix_recheck_failure_message(
    item_id: &str,
    action_message: &str,
    failed_item: Option<&PreflightItem>,
) -> String {
    let Some(item) = failed_item else {
        return action_message.to_string();
    };
    let summary = item.summary.trim();
    if summary.is_empty() || action_message.contains(summary) {
        return action_message.to_string();
    }
    let extra_hint = if item_id == "sys_ipv6"
        && (item.is_kill_item || summary.contains("外网 IPv6 探针可直连出网"))
    {
        "（物理网卡已处理，但外网 IPv6 仍可达：请检查 Clash 配置是否已设 ipv6: false，或关闭 Tailscale / WARP / WireGuard 等带 IPv6 的第三方 VPN 虚拟网卡后重试）"
    } else {
        ""
    };
    format!("{action_message} 但复测仍未通过：{summary}{extra_hint}")
}

/// 物理网卡 IPv6 绑定、TUN 忽略列表、非 Clash 虚拟网卡、Teredo 活跃态、`DisabledComponents` 注册表值
type Ipv6FastInspection = (Vec<String>, Vec<String>, Vec<String>, Option<bool>, Option<u32>);

/// 快速原生检测 Windows 物理网卡 `ms_tcpip6` 绑定、非 Clash 虚拟网卡全球单播 IPv6 与 `DisabledComponents`（<5ms，零 PowerShell）；
/// 仅在原生 Win32/注册表读取失败时自动回退至完整 PowerShell 路径 `inspect_windows_ipv6`，确保零降级。
#[cfg(windows)]
fn inspect_windows_ipv6_adapters_fast() -> Ipv6FastInspection {
    use std::collections::HashSet;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let reg_val = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters")
        .ok()
        .and_then(|k| k.get_value::<u32, _>("DisabledComponents").ok());

    let native_res = (|| -> Option<(Vec<String>, Vec<String>, Vec<String>)> {
        let adapters = query_windows_adapters_via_iphlpapi().ok()?;
        let bind_key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Linkage")
            .ok()?;
        let bound_raw: Vec<String> = bind_key.get_value("Bind").ok()?;
        let bound_guids: HashSet<String> = bound_raw
            .into_iter()
            .map(|s| {
                s.trim()
                    .strip_prefix(r"\Device\")
                    .or_else(|| s.trim().strip_prefix(r"\DEVICE\"))
                    .unwrap_or(s.trim())
                    .to_ascii_lowercase()
            })
            .collect();

        // 从 Windows 网络适配器类注册表识别 NCF_PHYSICAL (0x04) 真物理网卡（与 Get-NetAdapter -Physical 同源）
        let class_key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}")
            .ok()?;
        let mut physical_guids: HashSet<String> = HashSet::new();
        for sub_name in class_key.enum_keys().flatten() {
            if let Ok(sub) = class_key.open_subkey(&sub_name) {
                let chars: u32 = sub.get_value("Characteristics").unwrap_or(0);
                if (chars & 0x04) != 0 {
                    if let Ok(guid) = sub.get_value::<String, _>("NetCfgInstanceId") {
                        physical_guids.insert(guid.trim().to_ascii_lowercase());
                    }
                }
            }
        }

        let mut physical_enabled = Vec::new();
        let mut tun_ignored = Vec::new();
        let mut non_clash_global_v6 = Vec::new();
        for a in adapters {
            let guid_low = a.adapter_guid.trim().to_ascii_lowercase();
            let is_physical = physical_guids.contains(&guid_low);
            if is_physical && bound_guids.contains(&guid_low) {
                if is_clash_tun_virtual_adapter(&a.friendly_name, &a.description) {
                    tun_ignored.push(a.friendly_name.clone());
                } else {
                    physical_enabled.push(a.friendly_name.clone());
                }
            }
            if !is_physical
                && a.has_global_unicast_v6
                && !is_clash_tun_virtual_adapter(&a.friendly_name, &a.description)
                && !non_clash_global_v6.iter().any(|x| x == &a.friendly_name)
            {
                non_clash_global_v6.push(a.friendly_name);
            }
        }
        Some((physical_enabled, tun_ignored, non_clash_global_v6))
    })();

    if let Some((phys, tun, virt)) = native_res {
        return (phys, tun, virt, None, reg_val);
    }

    // 兜底回退完整 PowerShell 路径
    let (phys, tun, virt, teredo, reg) = inspect_windows_ipv6();
    (phys, tun, virt, Some(teredo), reg)
}

#[cfg(not(windows))]
fn inspect_windows_ipv6_adapters_fast() -> Ipv6FastInspection {
    (Vec::new(), Vec::new(), Vec::new(), Some(false), None)
}

/// 经 OEM 代码页安全解码的独立 `netsh interface teredo show state` 检测（零 PowerShell，与网卡/TCP 探针并发）
#[cfg(windows)]
fn inspect_windows_teredo_oem_safe() -> Option<bool> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = crate::config::system_command("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["interface", "teredo", "show", "state"])
        .output()
        .ok()?;
    Some(parse_netsh_teredo_active_bytes(&out.stdout))
}

#[cfg(not(windows))]
fn inspect_windows_teredo_oem_safe() -> Option<bool> {
    Some(false)
}

#[cfg(windows)]
fn inspect_windows_ipv6() -> (Vec<String>, Vec<String>, Vec<String>, bool, Option<u32>) {
    use std::os::windows::process::CommandExt;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let reg_val = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters")
        .ok()
        .and_then(|k| k.get_value::<u32, _>("DisabledComponents").ok());

    let output = crate::config::system_command("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' } | ForEach-Object { $a = $_; $b = ($a | Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true } | Select-Object -First 1); if ($b) { \"PHYS|$($a.Name)|$($a.InterfaceDescription)\" } }; Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -match '^[23][0-9a-fA-F]{3}:' } | ForEach-Object { $ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; if ($ad -and (-not $ad.HardwareInterface)) { \"VIRT|$($ad.Name)|$($ad.InterfaceDescription)\" } }; $tc = Get-NetTeredoConfiguration -ErrorAction SilentlyContinue; $ts = Get-NetTeredoState -ErrorAction SilentlyContinue; if ($tc -or $ts) { \"TEREDO|$($tc.Type)|$($ts.State)\" }",
        ])
        .output();

    let mut physical_enabled = Vec::new();
    let mut tun_ignored = Vec::new();
    let mut non_clash_global_v6 = Vec::new();
    let mut ps_teredo_decision: Option<bool> = None;
    if let Ok(out) = output {
        if out.status.success() {
            let stdout = crate::startup_audit::decode_windows_cmd_output(&out.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut parts = trimmed.splitn(3, '|');
                let kind = parts.next().unwrap_or("");
                let field1 = parts.next().unwrap_or("").trim();
                let field2 = parts.next().unwrap_or("").trim();
                if kind == "TEREDO" {
                    ps_teredo_decision = parse_ps_teredo_active(field1, field2);
                    continue;
                }
                if field1.is_empty() {
                    continue;
                }
                match kind {
                    "PHYS" => {
                        if is_clash_tun_virtual_adapter(field1, field2) {
                            tun_ignored.push(field1.to_string());
                        } else {
                            physical_enabled.push(field1.to_string());
                        }
                    }
                    "VIRT"
                        if !is_clash_tun_virtual_adapter(field1, field2)
                            && !non_clash_global_v6.iter().any(|x| x == field1) =>
                    {
                        non_clash_global_v6.push(field1.to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    // 主路径已通过 PowerShell Get-NetTeredoConfiguration / Get-NetTeredoState 英文属性判定；
    // 若精简系统缺 NetTransition 模块或 Get-NetTeredoState 未返回状态对象，再回退到经 OEM 代码页解码的 netsh 复核
    let teredo_enabled = ps_teredo_decision.unwrap_or_else(|| {
        crate::config::system_command("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["interface", "teredo", "show", "state"])
            .output()
            .ok()
            .map(|o| parse_netsh_teredo_active_bytes(&o.stdout))
            .unwrap_or(false)
    });

    (
        physical_enabled,
        tun_ignored,
        non_clash_global_v6,
        teredo_enabled,
        reg_val,
    )
}

#[cfg(not(windows))]
fn inspect_windows_ipv6() -> (Vec<String>, Vec<String>, Vec<String>, bool, Option<u32>) {
    (Vec::new(), Vec::new(), Vec::new(), false, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClashServiceState {
    Running,
    Stopped,
    NotInstalled,
}

#[cfg(windows)]
fn inspect_clash_verge_service_state() -> ClashServiceState {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = crate::config::system_command("sc")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["query", "clash_verge_service"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let txt = crate::startup_audit::decode_windows_cmd_output(&o.stdout).to_uppercase();
            if txt.contains("RUNNING") {
                ClashServiceState::Running
            } else {
                ClashServiceState::Stopped
            }
        }
        _ => ClashServiceState::NotInstalled,
    }
}

#[cfg(not(windows))]
fn inspect_clash_verge_service_state() -> ClashServiceState {
    ClashServiceState::Running
}

/// 查找 Clash Verge Rev 自带的官方系统服务安装程序（clash-verge-service-install.exe）
fn find_clash_verge_service_installer() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut bases: Vec<PathBuf> = Vec::new();
        if let Ok(pf) = std::env::var("ProgramFiles") {
            bases.push(PathBuf::from(pf).join("Clash Verge"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            bases.push(PathBuf::from(pf86).join("Clash Verge"));
        }
        if let Some(local_app) = dirs::data_local_dir() {
            bases.push(local_app.join(r"Programs\Clash Verge"));
            bases.push(local_app.join("Clash Verge"));
        }
        for base in bases {
            for rel in [
                r"resources\clash-verge-service-install.exe",
                "clash-verge-service-install.exe",
            ] {
                let p = base.join(rel);
                if p.exists() {
                    return Some(p);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 检测 Clash Verge 系统服务状态并仅在「已安装但停止」时尝试拉起；
/// 红线：若服务未安装 (`NotInstalled`)，严禁外部盲目硬调 `clash-verge-service-install.exe` 或提前改写 `verge.yaml` 强杀重启 Clash，
/// 必须明确引导用户先在 Clash Verge「设置 → 服务模式」完成官方安装，避免版本差异引发连续报错或破坏本机代理环境。
#[cfg(windows)]
fn ensure_clash_verge_service_ready() -> Result<bool, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    match inspect_clash_verge_service_state() {
        ClashServiceState::Running => Ok(false),
        ClashServiceState::Stopped => {
            // 进程本身在 Release 下已是管理员，先直接 sc start；若失败再走统一提权 helper 捕获真实拒绝/错误原因
            let direct_ok = crate::config::system_command("sc")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["start", "clash_verge_service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let mut launch_err: Option<String> = None;
            if !direct_ok {
                if let Err(err) = crate::rollback::run_ps_elevated_checked(
                    "sc.exe start clash_verge_service | Out-Null",
                    "启动 Clash Verge TUN 系统服务",
                ) {
                    launch_err = Some(err);
                }
            }
            for _ in 0..10 {
                if inspect_clash_verge_service_state() == ClashServiceState::Running {
                    return Ok(true);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(match launch_err {
                Some(err) => format!(
                    "检测到 Clash Verge TUN 系统服务已安装但未启动，尝试启动失败：{err}"
                ),
                None => "检测到 Clash Verge TUN 系统服务已安装但处于停止状态，且 2.5s 内未就绪；请打开 Clash Verge「设置 → 服务模式」重新启动服务后再开启 TUN。".into(),
            })
        }
        ClashServiceState::NotInstalled => Err(
            "检测到本机尚未安装 Clash Verge TUN 系统服务（clash_verge_service）。为避免版本不兼容导致反复报错，本工具不会强行盲装服务；请先打开 Clash Verge → 左侧「设置」→「服务模式」点击安装并等待生效，随后返回此处一键开启 TUN。"
                .into(),
        ),
    }
}

#[cfg(not(windows))]
fn ensure_clash_verge_service_ready() -> Result<bool, String> {
    Ok(false)
}

/// 增量 1：独立实测虚拟网卡接管（TUN 模式：Mihomo tun.enable + Wintun/Mihomo 网卡在线 + Clash 服务模式状态）
async fn probe_tun_adapter(
    mihomo_ep: Option<&crate::mihomo::MihomoEndpoint>,
    mihomo_cfg: Option<&MihomoConfigs>,
    allow_tun_route_exclude: bool,
) -> PreflightItem {
    let tun_enable = mihomo_cfg.map(|c| c.tun_enable).unwrap_or(false);
    let bypass_fut = async {
        if tun_enable {
            if let Some(ep) = mihomo_ep {
                return tokio::time::timeout(
                    Duration::from_secs(2),
                    crate::mihomo::fetch_tun_bypass_risks(ep, allow_tun_route_exclude),
                )
                .await
                .unwrap_or_default();
            }
        }
        Vec::new()
    };
    let wintun_fut = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(inspect_wintun_adapter),
    );
    let svc_fut = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(inspect_clash_verge_service_state),
    );
    let installer_fut = tokio::task::spawn_blocking(|| find_clash_verge_service_installer().is_some());
    let (tun_bypass_risks, wintun_res, svc_res, installer_res) =
        tokio::join!(bypass_fut, wintun_fut, svc_fut, installer_fut);
    let wintun_adapter = wintun_res.ok().and_then(|r| r.ok()).flatten();
    let svc_state = svc_res
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(ClashServiceState::NotInstalled);
    let has_svc_installer = installer_res.unwrap_or(false);

    let base_online = tun_enable && wintun_adapter.is_some();
    let passed = base_online && tun_bypass_risks.is_empty();
    let adapter_txt = wintun_adapter
        .as_deref()
        .unwrap_or("Inactive / Not Found");
    let svc_txt = match svc_state {
        ClashServiceState::Running => "Running (clash_verge_service)",
        ClashServiceState::Stopped => "Installed but Stopped (clash_verge_service)",
        ClashServiceState::NotInstalled => "Not Installed (请先安装 Clash Verge 服务模式)",
    };

    let summary = if passed {
        format!("TUN 已激活 · 虚拟网卡 {adapter_txt} 在线且 strict-route 无公网旁路")
    } else if base_online && !tun_bypass_risks.is_empty() {
        format!(
            "TUN 网卡在线，但检出路由旁路隐患：{}",
            tun_bypass_risks[0]
        )
    } else if svc_state == ClashServiceState::NotInstalled {
        "未安装 Clash Verge TUN 系统服务，无法接管虚拟网卡流量".into()
    } else if !tun_enable {
        "Mihomo TUN 虚拟网卡未开启，Electron 子进程与退出清理线程可能绕过代理".into()
    } else {
        "Mihomo 已设 tun.enable=true，但未检测到在线的 Wintun/Mihomo 虚拟网卡".into()
    };

    let bypass_line = if tun_bypass_risks.is_empty() {
        "TUN Route Hardening: OK (strict-route 激活 · 无公网 route-exclude-address)".to_string()
    } else {
        format!("TUN Route Bypass Risks: {}", tun_bypass_risks.join("；"))
    };
    let evidence = format!(
        "Clash Verge Service: {svc_txt}\nMihomo tun.enable: {tun_enable}\nWintun / Mihomo Adapter: {}\n{bypass_line}",
        if wintun_adapter.is_some() {
            format!("Online ({adapter_txt})")
        } else {
            "Inactive".into()
        }
    );

    let (guide, fix_label) = if passed {
        (
            "虚拟网卡已全面接管 Claude 子进程与退出清理线程流量，且无 route-exclude-address / strict-route:false 旁路风险。".into(),
            None,
        )
    } else if base_online && !tun_bypass_risks.is_empty() {
        (
            "原机场订阅在 tun 配置中携带了公网 route-exclude-address 或关闭了 strict-route，可能导致 WebRTC/DoH 流量直接从物理网卡旁路泄漏！请点击「策略组与全家桶规则锁死」或下方按钮写入覆写硬化规则并热重载（若你正在使用企业双 VPN 需排除公网内网段，可在「系统设置」开启兼容豁免）。".into(),
            Some("一键硬化 Clash TUN 路由并锁回策略组".into()),
        )
    } else if svc_state == ClashServiceState::NotInstalled {
        let _ = has_svc_installer;
        (
            "检测到尚未安装 Clash Verge TUN 系统服务（clash_verge_service）。为避免版本差异导致反复报错，本工具不会越权盲装；请先打开 Clash Verge → 左侧「设置 → 服务模式」完成官方服务安装，装完后返回点击即可一键开启虚拟网卡。".into(),
            Some("请先在 Clash Verge 安装 TUN 服务（点此唤起 Clash Verge）".into()),
        )
    } else {
        (
            "检测到 Clash Verge 系统服务已就绪。点击下方按钮将自动关闭系统代理（防双开）、写入 verge.yaml 开启虚拟网卡并平滑重启 Clash Verge 一次，重启上线后自动将 GLOBAL 与节点锁回 Claude-Fixed。".into(),
            Some("关闭系统代理并一键开启 Clash TUN（同步锁回策略组）".into()),
        )
    };

    PreflightItem {
        id: "node_tun".into(),
        part: CheckPart::Must,
        cat: "1. 代理与节点（改 Clash 配置）".into(),
        icon: "fw".into(),
        mode: "自动一键".into(),
        title: "虚拟网卡接管（Clash TUN）".into(),
        status: if passed {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        summary,
        evidence,
        guide,
        fix_label,
        is_kill_item: false,
        is_failover: false,
    }
}

#[cfg(windows)]
fn inspect_wintun_adapter() -> Option<String> {
    // 优先通过 Win32 `GetAdaptersAddresses` 毫秒级原生检测在线 Wintun/Mihomo 虚拟网卡（<3ms，零 PowerShell）
    if let Ok(adapters) = query_windows_adapters_via_iphlpapi() {
        for a in adapters {
            if !a.is_up {
                continue;
            }
            let name_low = a.friendly_name.to_ascii_lowercase();
            let desc_low = a.description.to_ascii_lowercase();
            let name_hit = name_low.contains("mihomo")
                || name_low.contains("clash")
                || name_low.contains("meta")
                || name_low.contains("wintun");
            let desc_hit = desc_low.contains("wintun")
                || desc_low.contains("mihomo")
                || desc_low.contains("clash");
            if (name_hit || desc_hit) && !a.friendly_name.trim().is_empty() {
                return Some(a.friendly_name);
            }
        }
        return None;
    }

    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = crate::config::system_command("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { ($_.Status -eq 'Up') -and ($_.Name -match 'Mihomo|Clash|Meta|Wintun' -or $_.InterfaceDescription -match 'Wintun|Mihomo|Clash') } | Select-Object -First 1 -ExpandProperty Name",
        ])
        .output()
        .ok()?;
    let name = crate::startup_audit::decode_windows_cmd_output(&output.stdout)
        .trim()
        .to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

#[cfg(not(windows))]
fn inspect_wintun_adapter() -> Option<String> {
    None
}

/// 解析 Chromium `Local State` 中的 DoH 配置模式：
/// 仅显式 `"off"` 表示已关闭；`"secure"` / `"automatic"` 以及缺省字段均视为开启 DoH
fn classify_chromium_doh_mode(doc: &Value) -> Option<&'static str> {
    let mode = doc
        .get("dns_over_https")
        .and_then(|v| v.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mode.as_str() {
        "off" => None,
        "secure" => Some("secure"),
        "automatic" => Some("automatic"),
        // Chromium 有效 Local State 缺失 dns_over_https.mode 时默认启用自动 DoH
        "" => Some("automatic-default"),
        _ => None,
    }
}

/// 只读检测常见 Chromium 浏览器是否开启了内置安全 DNS (DoH)，零写操作不改注册表
fn detect_browsers_with_doh_enabled() -> Vec<String> {
    let Some(local_app) = dirs::data_local_dir() else {
        return Vec::new();
    };
    let candidates = [
        ("Chrome", local_app.join(r"Google\Chrome\User Data\Local State")),
        ("Edge", local_app.join(r"Microsoft\Edge\User Data\Local State")),
        ("Brave", local_app.join(r"BraveSoftware\Brave-Browser\User Data\Local State")),
        ("Vivaldi", local_app.join(r"Vivaldi\User Data\Local State")),
    ];
    let mut hits = Vec::new();
    for (name, path) in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if let Some(mode) = classify_chromium_doh_mode(&doc) {
            hits.push(format!("{name}({mode})"));
        }
    }
    hits
}

/// 增量 1 + R2-P1-14：独立实测 DNS 防泄漏（Fake-IP：并行校验 claude.ai / api.anthropic.com / console.anthropic.com 全落入 198.18.0.0/15，并只读附带浏览器 DoH 温馨提醒）
async fn probe_dns_fake_ip(mihomo_cfg: Option<&MihomoConfigs>) -> PreflightItem {
    let enhanced_mode = mihomo_cfg
        .map(|c| c.dns_enhanced_mode.clone())
        .unwrap_or_else(|| "unknown".into());

    // P1-10：3 路 DNS 解析均套上 3s 硬超时，避免无响应 DNS 服务器拖死整轮预检
    let dns_timeout = Duration::from_secs(3);
    let (res_web, res_api, res_console, doh_browsers) = tokio::join!(
        async {
            tokio::time::timeout(dns_timeout, tokio::net::lookup_host("claude.ai:443"))
                .await
                .ok()
                .and_then(|r| r.ok())
        },
        async {
            tokio::time::timeout(dns_timeout, tokio::net::lookup_host("api.anthropic.com:443"))
                .await
                .ok()
                .and_then(|r| r.ok())
        },
        async {
            tokio::time::timeout(
                dns_timeout,
                tokio::net::lookup_host("console.anthropic.com:443"),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
        },
        async {
            tokio::task::spawn_blocking(detect_browsers_with_doh_enabled)
                .await
                .unwrap_or_default()
        }
    );

    let probe_results: [(&str, Vec<IpAddr>); 3] = [
        (
            "claude.ai",
            res_web
                .map(|it| it.map(|sa| sa.ip()).collect())
                .unwrap_or_default(),
        ),
        (
            "api.anthropic.com",
            res_api
                .map(|it| it.map(|sa| sa.ip()).collect())
                .unwrap_or_default(),
        ),
        (
            "console.anthropic.com",
            res_console
                .map(|it| it.map(|sa| sa.ip()).collect())
                .unwrap_or_default(),
        ),
    ];

    let mut fake_hits: Vec<(&str, Option<Ipv4Addr>, bool, String)> = Vec::with_capacity(3);
    for (host, ips) in &probe_results {
        let hit = ips.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) if is_fake_ip_v4(*v4) => Some(*v4),
            _ => None,
        });
        // P1-A5：若同时解析出真实公网 IPv6 AAAA 记录，说明仍存在双栈 IPv6 逃逸风险，绝不假绿
        let has_real_v6 = ips.iter().any(|ip| match ip {
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
            _ => false,
        });
        let preview = if ips.is_empty() {
            "解析失败".into()
        } else {
            ips.iter()
                .take(2)
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        fake_hits.push((host, hit, has_real_v6, preview));
    }

    let passed = fake_hits
        .iter()
        .all(|(_, hit, has_v6, _)| hit.is_some() && !*has_v6);
    let first_hit_ip = fake_hits[0].1;
    let failed_hosts: Vec<String> = fake_hits
        .iter()
        .filter(|(_, hit, has_v6, _)| hit.is_none() || *has_v6)
        .map(|(host, _, _, preview)| format!("{host} -> {preview}"))
        .collect();

    let summary = if passed {
        if doh_browsers.is_empty() {
            format!(
                "Fake-IP 生效 · 实测 3 组核心域全落 Fake-IP（claude.ai = {}）",
                first_hit_ip.unwrap()
            )
        } else {
            format!(
                "Fake-IP 生效 ({}) · 提醒：{} 开启了安全 DNS（建议网页版在浏览器设置里关闭）",
                first_hit_ip.unwrap(),
                doh_browsers.join(" / ")
            )
        }
    } else {
        format!(
            "核心域未全部落入 198.18.0.0/15 Fake-IP 网段（{}）",
            failed_hosts.join("；")
        )
    };

    let doh_line = if doh_browsers.is_empty() {
        "未检出强制 DoH 绕过".to_string()
    } else {
        format!(
            "检测到 {} 开启安全 DNS（已启用 Clash 域名嗅探兜底；使用网页版 Claude 建议 2 步关闭：浏览器设置 → 隐私和安全 → 安全 → 关闭「使用安全 DNS」）",
            doh_browsers.join(", ")
        )
    };
    let probe_lines: Vec<String> = fake_hits
        .iter()
        .map(|(host, hit, has_v6, preview)| {
            format!(
                "Real DNS Probe ({host}): {preview} [{}]",
                if hit.is_some() && !*has_v6 {
                    "Fake-IP OK"
                } else if *has_v6 {
                    "IPv6 AAAA LEAK"
                } else {
                    "NOT MATCHED"
                }
            )
        })
        .collect();
    let evidence = format!(
        "Mihomo dns.enhanced-mode: {enhanced_mode}\n{}\nFake-IP (198.18.0.0/15): {}\nBrowser DoH Audit (Read-Only): {doh_line}",
        probe_lines.join("\n"),
        if passed { "ALL 3 MATCHED (OK)" } else { "PARTIAL / NOT MATCHED" }
    );

    PreflightItem {
        id: "node_dns".into(),
        part: CheckPart::Must,
        cat: "1. 代理与节点（改 Clash 配置）".into(),
        icon: "dns".into(),
        mode: "向导 + 实测验收".into(),
        title: "DNS 防泄漏（Clash Fake-IP）".into(),
        status: if passed {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        summary,
        evidence,
        guide: if passed {
            if doh_browsers.is_empty() {
                "已通过 claude.ai / api.anthropic.com / console.anthropic.com 三域真实 Fake-IP 探针验收，无本地宽带 DNS 泄漏。".into()
            } else {
                format!(
                    "系统级 Fake-IP 与 Mihomo 域名嗅探已就绪。检测到 {} 开启了浏览器内置安全 DNS (DoH)，使用网页版 Claude 时建议手动 2 步关闭（浏览器设置 → 隐私和安全 → 安全 → 关闭「使用安全 DNS」），可彻底避免 ECH 绕过代理且不触发「由组织管理」提示。",
                    doh_browsers.join(" / ")
                )
            }
        } else {
            "仅将 Fake-IP DNS 与安全域名嗅探段写入 Clash 覆写配置，重载后工具真实解析 3 组核心域全返回 198.18.x.x 才变绿。".into()
        },
        fix_label: if passed {
            None
        } else {
            Some("写入 Fake-IP 配置并实测验收 DNS".into())
        },
        is_kill_item: false,
        is_failover: false,
    }
}

/// 评估「本地封号与身份验证残留审查（claude_ban）」纯逻辑（仅凭实锤拦截；模糊 len=164 不拦截，仅在说明提示）
pub fn evaluate_local_ban_contamination(
    scanned_files: usize,
    ban_hits: &[String],
    verify_hits: &[String],
    has_kyc_notice: bool,
    current_node: &str,
    contaminated_node: Option<&str>,
) -> (PreflightItem, bool) {
    let mut all_fail_hits: Vec<String> = Vec::new();
    for h in ban_hits {
        if !all_fail_hits.contains(h) {
            all_fail_hits.push(h.clone());
        }
    }
    for h in verify_hits {
        if !all_fail_hits.contains(h) {
            all_fail_hits.push(h.clone());
        }
    }

    let has_ban_or_verify_fail = !all_fail_hits.is_empty();
    let has_portal = verify_hits.iter().any(|h| h.contains("portal"));
    let has_persona = verify_hits.iter().any(|h| h.contains("persona"));
    let verify_tag = match (has_persona, has_portal) {
        (true, true) => "Persona / Portal",
        (false, true) => "Portal",
        (true, false) => "Persona",
        (false, false) => "身份认证",
    };

    let trimmed_node = current_node.trim();
    let node_still_contaminated = match contaminated_node {
        Some(cn) if !cn.trim().is_empty() && !trimmed_node.is_empty() => cn.trim() == trimmed_node,
        _ => false,
    };

    let (status, summary, guide, fix_label, evidence) = if has_ban_or_verify_fail {
        let sum = if !verify_hits.is_empty() && ban_hits.is_empty() {
            format!("检出身份认证遗留（{verify_tag}），需清理账户记录并更换节点")
        } else if !verify_hits.is_empty() {
            format!("检出封号与身份认证（{verify_tag}）遗留，需清理账户记录并更换节点")
        } else {
            "检出本地封号/禁区污染残留，需清理账户记录并更换节点".to_string()
        };
        let gd = if !verify_hits.is_empty() {
            "存在 Persona / Portal 身份认证遗留，仅重登无法消除关联。请先清理账户记录，再前往「节点流量」更换干净节点。".to_string()
        } else {
            "存在确认封号或禁区污染残留。请先清理账户记录（清理前强制 ZIP 备份），再前往「节点流量」更换干净节点。".to_string()
        };
        let ev = format!(
            "日志扫描: {scanned_files} 份\n封号 / 禁区: {}\n身份认证: {}\n处置要求: 清记录 + 换节点",
            if ban_hits.is_empty() {
                "0 命中".to_string()
            } else {
                ban_hits.join(", ")
            },
            if verify_hits.is_empty() {
                "无".to_string()
            } else {
                format!("{verify_tag} 实锤")
            }
        );
        (
            CheckStatus::Fail,
            sum,
            gd,
            Some("清理账户记录（备份）".to_string()),
            ev,
        )
    } else if node_still_contaminated {
        // 换节点仅为建议项，绝不阻断 12/12 启动：清理干净本地封号/验证记录后即判定通过（Ok）
        (
            CheckStatus::Ok,
            "本地记录已清理通过（建议前往「节点流量」更换节点）".to_string(),
            "本地封号与身份认证记录已清理干净，本项已放行通过。当前仍处于触发验证时的旧节点，更换节点为非强制建议项，可按需前往「节点流量」切换其他干净节点。".to_string(),
            Some("前往「节点流量」更换节点".to_string()),
            format!(
                "日志扫描: {scanned_files} 份\n封号 / 禁区: 0 命中\n身份认证: 无\n节点建议: 与上次一致（建议更换，不阻断）"
            ),
        )
    } else {
        // 模糊权限提示（如 len=164 / fresh exchange failed）绝不拦截启动，仅在说明里客观提示
        let gd = if has_kyc_notice {
            "本地目录无确认封号、禁区或 Persona / Portal 身份认证实锤。日志中另见 OAuth 权限提示（非封号与验证实锤，不拦截启动，可按需前往「账户审计 → 实时日志」查看）。".to_string()
        } else {
            "本地目录纯净，未检出封号、禁区或身份认证遗留。".to_string()
        };
        (
            CheckStatus::Ok,
            if scanned_files == 0 {
                "未发现本地封号或身份认证残留".to_string()
            } else {
                format!("已扫描 {scanned_files} 份本地日志，0 封号与身份认证残留")
            },
            gd,
            None,
            format!("日志扫描: {scanned_files} 份\n封号 / 禁区: 0 命中\n身份认证: 无"),
        )
    };

    (
        PreflightItem {
            id: "claude_ban".into(),
            part: CheckPart::Must,
            cat: "3. Claude 本机卫生（改 Claude）".into(),
            icon: "ban".into(),
            mode: if has_ban_or_verify_fail || status == CheckStatus::Warn {
                "清理与换点".into()
            } else {
                "自动一键".into()
            },
            title: "本地封号污染残留审查".into(),
            status,
            summary,
            evidence,
            guide,
            fix_label,
            is_kill_item: false,
            is_failover: false,
        },
        has_ban_or_verify_fail,
    )
}

async fn probe_local_ban_contamination(current_node: &str) -> (PreflightItem, bool) {
    let (scanned_files, ban_hits, verify_hits, has_kyc_notice) =
        tokio::task::spawn_blocking(scan_claude_logs_for_ban)
            .await
            .unwrap_or_else(|_| (0, Vec::new(), Vec::new(), false));

    if !ban_hits.is_empty() || !verify_hits.is_empty() {
        record_contaminated_node_in_session(current_node);
    } else {
        clear_contaminated_node_if_switched(current_node);
    }

    let contaminated_node = console_guard_session()
        .read()
        .ok()
        .and_then(|st| st.contaminated_node_name.clone());

    evaluate_local_ban_contamination(
        scanned_files,
        &ban_hits,
        &verify_hits,
        has_kyc_notice,
        current_node,
        contaminated_node.as_deref(),
    )
}

fn read_file_tail_bytes(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len > max_bytes {
        f.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn scan_claude_logs_for_ban() -> (usize, Vec<String>, Vec<String>, bool) {
    // 统一复用 watchdog 的目录发现（已覆盖 Classic + MSIX + Claude-Data），消除多套路径口径不一致
    let log_files = crate::watchdog::discover_claude_log_files();
    let mut scanned = 0usize;
    let mut ban_hits: Vec<String> = Vec::new();
    let mut verify_hits: Vec<String> = Vec::new();
    let mut has_kyc_notice = false;

    for path in log_files {
        scanned += 1;
        // P2-4：按文件尾部流式 seek 最多读取 2MB，杜绝大日志整文件 fs::read 造成内存尖峰
        if let Ok(bytes) = read_file_tail_bytes(&path, 2 * 1024 * 1024) {
            let text = String::from_utf8_lossy(&bytes);
            if scan_text_for_kyc_or_perm_notice(&text) {
                has_kyc_notice = true;
            }
            for hit in scan_text_for_ban_contamination(&text) {
                if !ban_hits.iter().any(|x| x == hit) {
                    ban_hits.push(hit.to_string());
                }
            }
            for hit in scan_text_for_identity_verify_confirmed(&text) {
                if !verify_hits.iter().any(|x| x == hit) {
                    verify_hits.push(hit.to_string());
                }
            }
        }
    }

    // 仅当本机仍存在活跃登录态时，联合检查当前账号云端核验缓存中的 Persona / Portal 实锤状态
    let ctx = crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
    let local_audit = crate::account_audit::local_scan::scan_local_profile(&ctx);
    let has_active_local_account = !local_audit.desktop.org_id_prefixes.is_empty()
        || local_audit.claude_json.org_uuid_prefix8.is_some();
    if has_active_local_account {
        if let Some(cache) = crate::account_audit::load_profile_cloud_cache_for_local(
            &crate::account_audit::default_audit_cache_path(),
            "default",
            &local_audit,
        ) {
            if let Some(ref snap) = cache.last_snapshot {
                // 与账户审计 100% 同源：命中云端实锤封号同样必须阻断启动，绝不亮绿灯放行
                if snap.is_banned
                    && !ban_hits.iter().any(|x| x == "cloud_confirmed_ban")
                {
                    ban_hits.push("cloud_confirmed_ban".to_string());
                }
                if (snap.portal_hold
                    || matches!(
                        snap.portal_state.trim().to_ascii_lowercase().as_str(),
                        "hold" | "verify" | "required" | "blocked"
                    ))
                    && !verify_hits.iter().any(|x| x == "portal_verification")
                {
                    verify_hits.push("portal_verification".to_string());
                }
                // 与 disambiguate::is_kyc_blocked_status 100% 同源（完整覆盖全部 11 种受限/拒签 KYC 状态）
                if crate::account_audit::disambiguate::is_kyc_blocked_status(
                    snap.persona_kyc_status.as_deref(),
                ) && !verify_hits.iter().any(|x| x == "persona_kyc_verification")
                {
                    verify_hits.push("persona_kyc_verification".to_string());
                }
            }
        }
    }

    (scanned, ban_hits, verify_hits, has_kyc_notice)
}

fn split_console_account_label(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some((head, tail)) = trimmed.split_once('（') {
        let short_id = head.trim().to_string();
        let meta = tail.trim_end_matches('）').trim();
        let normalized_meta = if let Some((plan, src)) = meta.split_once(" · ") {
            format!("{} · {}", src.trim(), plan.trim())
        } else {
            meta.to_string()
        };
        (
            if short_id.is_empty() {
                "当前已登录账号".into()
            } else {
                short_id
            },
            if normalized_meta.is_empty() {
                "本机".into()
            } else {
                normalized_meta
            },
        )
    } else if trimmed == "桌面端已登录账号" {
        (trimmed.to_string(), "桌面端".to_string())
    } else if trimmed == "CLI 已登录账号" {
        (trimmed.to_string(), "CLI".to_string())
    } else {
        (trimmed.to_string(), "本机".to_string())
    }
}

/// 评估「单号卫生锁（claude_acct）」纯逻辑（严格三态：0 号绿 / 1 号未确认黄 / 确认后绿 / ≥2 号红；全量禁止出现组织号与「主号」）
pub fn evaluate_single_account_lock(
    audit: &crate::watchdog::AccountLogAudit,
    local_audit: &crate::account_audit::local_scan::LocalAccountAudit,
    known_accounts: &HashMap<String, crate::account_audit::KnownAccountMeta>,
    confirmed_account_key: Option<&str>,
) -> (PreflightItem, bool, Option<String>) {
    let fmt_console = |o: &str| -> String {
        crate::account_audit::format_org_account_label_for_console(o, local_audit, known_accounts)
    };

    let topology = crate::account_audit::evaluate_account_topology(
        local_audit,
        &audit.restricted_org_ids,
        audit.cross_account_hits.len(),
        known_accounts,
    );

    let mut merged_orgs: Vec<String> = audit.unique_org_ids.clone();
    if let Some(ref cli_org) = local_audit.claude_json.org_uuid_prefix8 {
        if !merged_orgs.iter().any(|x| x.eq_ignore_ascii_case(cli_org)) {
            merged_orgs.push(cli_org.clone());
        }
    }
    for d_org in &local_audit.desktop.org_id_prefixes {
        if !merged_orgs.iter().any(|x| x.eq_ignore_ascii_case(d_org)) {
            merged_orgs.push(d_org.clone());
        }
    }

    let cli_org = local_audit.claude_json.org_uuid_prefix8.clone();
    let latest_org = local_audit
        .desktop
        .latest_active_org_prefix
        .clone()
        .or_else(|| local_audit.desktop.org_id_prefixes.first().cloned())
        .or_else(|| cli_org.clone())
        .or_else(|| merged_orgs.last().cloned());

    let has_cross_race =
        !audit.cross_account_hits.is_empty() || local_audit.desktop.cross_org_404_hits > 0;
    let multi_account_detected = merged_orgs.len() > 1
        || audit.unique_account_ids.len() > 1
        || has_cross_race
        || local_audit.cross_client_org_mismatch
        || local_audit.claude_json.internal_account_mismatch
        || matches!(
            topology.hygiene_state,
            crate::account_audit::AccountHygieneState::CrossSurfaceMix
                | crate::account_audit::AccountHygieneState::HighRiskBanContamination
        );

    let detected_count = merged_orgs
        .len()
        .max(audit.unique_account_ids.len())
        .max(if latest_org.is_some() { 1 } else { 0 });

    let desktop_short_labels: Vec<String> = local_audit
        .desktop
        .org_id_prefixes
        .iter()
        .map(|o| split_console_account_label(&fmt_console(o)).0)
        .collect();
    let cli_short_label: Option<String> = cli_org
        .as_deref()
        .map(|o| split_console_account_label(&fmt_console(o)).0);

    let mut merged_short_labels: Vec<String> = Vec::new();
    for o in &merged_orgs {
        let short_id = split_console_account_label(&fmt_console(o)).0;
        if !merged_short_labels.contains(&short_id) {
            merged_short_labels.push(short_id);
        }
    }

    let current_confirmed = match (confirmed_account_key, latest_org.as_deref()) {
        (Some(conf), Some(cur)) => !conf.is_empty() && conf.eq_ignore_ascii_case(cur),
        _ => false,
    };

    // 仅真正未清干净的 CLI 失效凭据/交叉残留判为 Warn；
    // Claude-Data 下的历史工作会话目录默认受防误删保护不勾选清理，绝不能因此把默认清理死锁在 Warn！
    let has_orphan_residue = !topology.cli_stale_reasons.is_empty();
    let has_protected_session_dirs = !local_audit.desktop.session_dir_org_prefixes.is_empty();
    let cli_status_text = cli_short_label
        .as_deref()
        .unwrap_or("未登录");
    let race_count = audit.cross_account_hits.len() + local_audit.desktop.cross_org_404_hits;

    let (status, summary, guide, fix_label, ev_lines) = if multi_account_detected {
        let desc_list = if merged_short_labels.is_empty() {
            "多个账号记录".to_string()
        } else {
            merged_short_labels.join(" / ")
        };
        let has_restricted = !audit.restricted_org_ids.is_empty()
            || topology.hygiene_state
                == crate::account_audit::AccountHygieneState::HighRiskBanContamination;
        let sum = if has_restricted {
            format!(
                "[{FD_ERR_LOG_POLLUTE}] 检出多账号遗留且含受限账号（{desc_list}），请清理登录状态"
            )
        } else if has_cross_race {
            format!(
                "[{FD_ERR_LOG_POLLUTE}] 检出跨账号混合请求（{desc_list}），请清理登录状态"
            )
        } else {
            format!(
                "[{FD_ERR_LOG_POLLUTE}] 检出 {detected_count} 个账号遗留或混登（{desc_list}），请清理登录状态"
            )
        };
        let mut lines = vec![
            "状态: 检出多账号遗留（需清理）".to_string(),
            format!("检出账号数: {detected_count} 个"),
            format!(
                "桌面端: {}",
                if desktop_short_labels.is_empty() {
                    "未登录".to_string()
                } else {
                    desktop_short_labels.join(" / ")
                }
            ),
            format!("CLI: {cli_status_text}"),
        ];
        if race_count > 0 {
            lines.push(format!("跨号冲突: {race_count} 项"));
        } else if local_audit.claude_json.internal_account_mismatch {
            lines.push("终端交叉残留: 是".to_string());
        }
        (
            CheckStatus::Fail,
            sum,
            "当前仅支持单账号安全登录。本机检出多个账号遗留或混登记录，必须清理登录状态后再仅登录单一健康账号。".to_string(),
            Some("清理登录状态（先备份）".to_string()),
            lines,
        )
    } else if let Some(ref cur_org) = latest_org {
        let (short_id, surface_plan) = split_console_account_label(&fmt_console(cur_org));
        if current_confirmed {
            (
                CheckStatus::Ok,
                format!("已确认继续使用当前号（{short_id}），单号环境纯净"),
                "你已确认继续使用当前号，未检出其他账号遗留或混登风险。".to_string(),
                None,
                vec![
                    "状态: 已确认继续使用当前号".to_string(),
                    format!("当前号: {short_id}"),
                    format!("登录端: {surface_plan}"),
                    format!("CLI: {cli_status_text}"),
                ],
            )
        } else {
            (
                CheckStatus::Warn,
                format!("已检出当前号（{short_id}），请确认是否继续使用"),
                "若即将登录的仍是该当前号，点「确认继续使用当前号」即可通过；若准备换号，请先清理登录状态。".to_string(),
                Some("确认继续使用当前号".to_string()),
                vec![
                    "状态: 待确认当前号".to_string(),
                    format!("当前号: {short_id}"),
                    format!("登录端: {surface_plan}"),
                    format!("CLI: {cli_status_text}"),
                ],
            )
        }
    } else if has_orphan_residue {
        (
            CheckStatus::Warn,
            "存在旧 CLI 凭据或历史备份残留，请清理后继续".to_string(),
            "未检出活跃登录号，但本机仍有失效 CLI 凭据或旧备份残留，建议先清理后再使用。".to_string(),
            Some("清理登录状态（先备份）".to_string()),
            vec![
                "状态: 存在旧凭据残留".to_string(),
                "桌面端: 未登录".to_string(),
                format!("CLI: {cli_status_text}"),
            ],
        )
    } else {
        let clean_guide = if has_protected_session_dirs {
            "桌面端与终端登录态及旧凭据已清空通过。按防误删保护策略，Claude-Data 历史工作会话目录未默认删除（不阻断启动；换新号如需彻底洗白，可在清理弹窗中额外勾选「个人 MCP 配置与本地工作会话」）。".to_string()
        } else {
            "桌面端与终端均无登录态与旧号残留，可放心登录单个健康账号。".to_string()
        };
        (
            CheckStatus::Ok,
            "本机暂无已登录账号，单号环境纯净".to_string(),
            clean_guide,
            None,
            vec![
                "状态: 未登录（环境纯净）".to_string(),
                "桌面端: 未登录".to_string(),
                "CLI: 未登录".to_string(),
            ],
        )
    };

    (
        PreflightItem {
            id: "claude_acct".into(),
            part: CheckPart::Must,
            cat: "3. Claude 本机卫生（改 Claude）".into(),
            icon: "userLock".into(),
            mode: "引导确认".into(),
            title: "单号卫生锁（防多号混登）".into(),
            status,
            summary,
            evidence: ev_lines.join("\n"),
            guide,
            fix_label,
            is_kill_item: false,
            is_failover: false,
        },
        multi_account_detected,
        latest_org,
    )
}

/// 扫描当前唯一活跃账号内部键，供控制台点击「确认继续使用当前号」校验、写入会话确认并返回 `(org_key, display_message)` 持久化
pub fn confirm_single_current_account_from_disk() -> Result<(String, String), String> {
    let audit = crate::watchdog::audit_claude_logs_for_accounts();
    let ctx = crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
    let local_audit = crate::account_audit::local_scan::scan_local_profile(&ctx);
    let known = crate::account_audit::load_known_accounts_map(
        &crate::account_audit::default_audit_cache_path(),
    );
    let (item, multi_conflict, latest_org) =
        evaluate_single_account_lock(&audit, &local_audit, &known, None);
    if multi_conflict {
        return Err("检测到多个账号遗留或混登记录，无法直接确认放行，请先清理登录状态。".into());
    }
    let Some(org_key) = latest_org else {
        return Err("当前未检测到已登录账号，无需确认。".into());
    };
    confirm_current_account_in_session(&org_key);
    let label = crate::account_audit::format_org_account_label_for_console(
        &org_key,
        &local_audit,
        &known,
    );
    let _ = item;
    Ok((
        org_key.trim().to_ascii_lowercase(),
        format!("已确认继续使用当前号（{label}）。"),
    ))
}

/// 增量 16：单号卫生锁（防多号混登；0 号绿 / 1 号未确认黄需确认 / ≥2 号红需清理）
/// 单账号纯净锁（并发执行日志账号审计与本地 profile 扫描，并将 `bound_workspace_geo` 零重复扫盘同步发给 `probe_exit_geo`）
async fn probe_single_account_lock(
    bound_geo_tx: Option<tokio::sync::oneshot::Sender<Option<String>>>,
) -> (PreflightItem, bool, Option<String>) {
    let log_audit_fut = tokio::task::spawn_blocking(crate::watchdog::audit_claude_logs_for_accounts);
    let profile_fut = tokio::task::spawn_blocking(|| {
        let ctx = crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
        let acc_audit = crate::account_audit::local_scan::scan_local_profile(&ctx);
        let cache_path = crate::account_audit::default_audit_cache_path();
        let known = crate::account_audit::load_known_accounts_map(&cache_path);
        let bound_geo = crate::account_audit::load_profile_cloud_cache_for_local(
            &cache_path,
            "default",
            &acc_audit,
        )
        .and_then(|c| c.bound_workspace_geo);
        (acc_audit, known, bound_geo)
    });

    let (log_res, profile_res) = tokio::join!(log_audit_fut, profile_fut);
    let audit = log_res.unwrap_or_default();
    let (local_audit, known_accounts, bound_geo) = profile_res.unwrap_or_default();
    if let Some(tx) = bound_geo_tx {
        let _ = tx.send(bound_geo);
    }

    let (confirmed_key, launched_clean_empty) = console_guard_session()
        .read()
        .ok()
        .map(|st| {
            (
                st.confirmed_current_account_key.clone(),
                st.launched_clean_empty_in_session,
            )
        })
        .unwrap_or((None, false));

    let (item, multi_conflict, latest_org) = evaluate_single_account_lock(
        &audit,
        &local_audit,
        &known_accounts,
        confirmed_key.as_deref(),
    );

    // 若本会话系从纯净 0 号状态经本工具安全启动拉起，且现在仅检出唯一 1 个健康无冲突账号，
    // 自动视为用户已确认当前号并写入会话确认，避免安全启动登录后几分钟突然变成 11/12 误导用户清退。
    if launched_clean_empty
        && !multi_conflict
        && item.status == CheckStatus::Warn
        && audit.restricted_org_ids.is_empty()
    {
        if let Some(ref cur_org) = latest_org {
            confirm_current_account_in_session(cur_org);
            return evaluate_single_account_lock(
                &audit,
                &local_audit,
                &known_accounts,
                Some(cur_org.as_str()),
            );
        }
    }

    (item, multi_conflict, latest_org)
}

/// 控制台新增高权重红线：官方 API 端点防反代校验（与账户审计第 5 项 100% 同源）
async fn probe_claude_official_endpoint() -> (PreflightItem, bool) {
    let hygiene = tokio::task::spawn_blocking(|| {
        let cli_dir = crate::config::resolve_claude_cli_dir();
        crate::account_audit::local_scan::scan_settings_and_hygiene(cli_dir.as_deref(), true)
    })
    .await
    .unwrap_or_default();

    let has_settings_override = hygiene.settings_non_official_endpoint.is_some();
    let has_env_override = !hygiene.system_env_endpoint_conflicts.is_empty();
    let has_risk = has_settings_override || has_env_override;

    let summary = if !has_risk {
        "未检出非官方 ANTHROPIC_BASE_URL / API_URL 改写，消费级订阅直连原生官方端点".into()
    } else if let Some(ref s) = hygiene.settings_non_official_endpoint {
        format!("检测到 settings.json 改写非官方端点（{s}），消费级订阅易引发连坐")
    } else {
        format!(
            "检测到系统环境变量改写非官方端点（{}），建议一键还原官方端点",
            hygiene.system_env_endpoint_conflicts.join(" / ")
        )
    };

    let evidence = format!(
        "settings.json ANTHROPIC_BASE_URL / API_URL: {}\nSystem ENV (HKCU/HKLM) API Endpoints: {}",
        hygiene
            .settings_non_official_endpoint
            .as_deref()
            .unwrap_or("默认官方（未改写）"),
        if hygiene.system_env_endpoint_conflicts.is_empty() {
            "0 冲突 · 原生直连".into()
        } else {
            hygiene.system_env_endpoint_conflicts.join("; ")
        }
    );

    (
        PreflightItem {
            id: "claude_endpoint".into(),
            part: CheckPart::Must,
            cat: "3. Claude 本机卫生（改 Claude）".into(),
            icon: "endpoint".into(),
            mode: "自动一键".into(),
            title: "官方 API 端点防反代校验".into(),
            status: if has_risk {
                CheckStatus::Fail
            } else {
                CheckStatus::Ok
            },
            summary,
            evidence,
            guide: if has_risk {
                "个人 Pro / Max 消费级订阅叠加第三方共享反代中转池极易引发批量连坐；点击一键还原将在锁定首次基线后移除非官方端点，随时可撤回。".into()
            } else {
                "settings.json 与系统环境变量均未指向第三方反代，已直连官方原生端点。".into()
            },
            fix_label: if has_risk {
                Some("一键备份并还原官方原生端点".into())
            } else {
                None
            },
            is_kill_item: false,
            is_failover: false,
        },
        has_risk,
    )
}

fn claude_settings_path() -> Option<PathBuf> {
    crate::config::resolve_claude_cli_dir().map(|d| d.join("settings.json"))
}

async fn probe_claude_privacy_settings() -> PreflightItem {
    // 与账户审计第 7 项 100% 同源：校验 Claude Code CLI 的 4/4 隐私降噪环境变量 + telemetry/ 待传目录
    // 若本机未安装 Claude Code CLI 且无遥测残留，自动豁免通过（绝不要求纯桌面端用户强写无用配置文件）
    let hygiene = tokio::task::spawn_blocking(|| {
        let cli_dir = crate::config::resolve_claude_cli_dir();
        crate::account_audit::local_scan::scan_settings_and_hygiene(cli_dir.as_deref(), true)
    })
    .await
    .unwrap_or_default();

    let enabled = hygiene.privacy_enabled_count;
    let total = crate::account_audit::local_scan::PRIVACY_ENV_KEYS.len();
    let missing = &hygiene.privacy_missing_keys;
    let telemetry_bytes = hygiene.telemetry_total_bytes;
    let cli_exempt = !hygiene.cli_installed && telemetry_bytes == 0;

    let passed = cli_exempt || (missing.is_empty() && telemetry_bytes == 0);

    let summary = if cli_exempt {
        "本机未检测到 Claude Code CLI 且无遥测缓存（自动豁免通过 · 仅作用于 CLI）".into()
    } else if passed {
        format!("已开启 {enabled}/{total} 官方 CLI 隐私降噪变量并清空 ~/.claude/telemetry/ 缓存")
    } else if !missing.is_empty() {
        format!(
            "~/.claude/settings.json 仅开启 {enabled}/{total}（缺 {} · 仅作用于 CLI）",
            missing.join(" & ")
        )
    } else {
        format!("4/4 隐私开关已全，但 ~/.claude/telemetry/ 仍有 {telemetry_bytes} B 离线待传遥测缓存")
    };

    let mut ev_lines = vec![
        format!(
            "Claude Code CLI Installed: {}",
            if hygiene.cli_installed { "Yes" } else { "No (Auto-Exempt)" }
        ),
        "File: ~/.claude/settings.json (仅作用于 Claude Code CLI)".to_string(),
    ];
    for k in crate::account_audit::local_scan::PRIVACY_ENV_KEYS {
        let ok = hygiene.privacy_env_flags.get(k).copied().unwrap_or(false);
        ev_lines.push(format!(
            "{k}: {}",
            if ok {
                "\"1\" (已开启降噪)"
            } else if cli_exempt {
                "Exempt (未安装 CLI)"
            } else {
                "Missing"
            }
        ));
    }
    ev_lines.push(format!(
        "Telemetry Cache (~/.claude/telemetry): {} files ({telemetry_bytes} B)",
        hygiene.telemetry_file_count
    ));

    PreflightItem {
        id: "claude_tel".into(),
        part: CheckPart::Must,
        cat: "3. Claude 本机卫生（改 Claude）".into(),
        icon: "privacy".into(),
        mode: "自动一键".into(),
        title: "官方隐私降噪开关 & 遥测缓存".into(),
        status: if passed {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        summary,
        evidence: ev_lines.join("\n"),
        guide: if cli_exempt {
            "【什么是遥测与降噪】「遥测（Telemetry）」是 Claude Code CLI 在后台自动向官方上报使用习惯、崩溃堆栈、版本检查等非对话数据，断网失败时会暂存在 ~/.claude/telemetry/ 等联网后重试；开启「4 项官方降噪开关」即通知 CLI 关闭这些非必要后台上报（不影响任何对话、登录或代码功能）。本机未检测到 Claude Code CLI 且无缓存，已自动豁免通过；若日后安装 CLI 将自动切回严格校验。".into()
        } else if passed {
            "【已生效说明】已开启全部 4 项官方 CLI 隐私降噪开关（关闭非必要统计上报、错误堆栈上报、/bug 上报与非必要后台请求）并保持 ~/.claude/telemetry/ 待传队列为 0 B；仅作用于 Claude Code CLI，不影响对话质量，安全退出或热熔断时也会自动清空残留缓存。".into()
        } else {
            "【什么是遥测与降噪】「遥测」是 Claude Code CLI 后台自动发送的统计/崩溃/非对话请求，断网时会囤积在 ~/.claude/telemetry/；开启 4 项官方降噪开关即关闭这些非必要上报以减少无关指纹与噪音（不影响正常对话，仅作用于 CLI）。点击下方按钮将无损合并写入 ~/.claude/settings.json（自动存首次基线随时可撤回）并清空待传缓存。".into()
        },
        fix_label: if passed {
            None
        } else {
            Some("一键补齐 4/4 CLI 隐私降噪并清空缓存".into())
        },
        is_kill_item: false,
        is_failover: false,
    }
}

fn build_startup_item(audit: &crate::state::StartupAuditReport) -> PreflightItem {
    let lines: Vec<String> = audit
        .entries
        .iter()
        .map(|e| format!("{}: {}", e.app, if e.enabled { "已开启自启" } else { "未开启" }))
        .collect();

    let risk = audit.claude_autostart_risk;
    PreflightItem {
        id: "opt_boot".into(),
        part: CheckPart::Opt,
        cat: "系统辅助优化".into(),
        icon: "startup".into(),
        mode: "只读风险监测".into(),
        title: "开机启动项顺序风险检查（Clash / Claude）".into(),
        status: if risk {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        summary: if risk {
            "检测到 Claude 已设开机自启（我们不删除启动项，仅提示早于代理启动的裸奔风险）".into()
        } else {
            "已只读审计 Windows 启动项，未发现 Claude 抢跑开机自启风险".into()
        },
        evidence: lines.join("\n"),
        guide: "我们绝不擅自修改或删除你的开机启动项；若需调整，可点击下方打开 Windows「启动应用」管理页手动关闭 Claude 自启。".into(),
        fix_label: if risk {
            Some("打开 Windows 启动应用管理页".into())
        } else {
            None
        },
        is_kill_item: false,
        is_failover: false,
    }
}

async fn probe_ntp_drift() -> PreflightItem {
    let res = query_sntp_drift_async().await;

    match res {
        Ok((drift, server)) => {
            let passed = drift.abs() <= 30.0;
            PreflightItem {
                id: "opt_ntp".into(),
                part: CheckPart::Opt,
                cat: "系统辅助优化".into(),
                icon: "clock".into(),
                mode: "管理员一键".into(),
                title: "系统时钟 NTP 同步偏差".into(),
                status: if passed {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                summary: format!("实测 UTC 偏差 {:+.2}s（正常范围 ±30s）", drift),
                evidence: format!("NTP Server: {server}\nUTC Drift: {:+.2} s", drift),
                guide: if passed {
                    "本机系统时钟与国际标准时间同步精准，无 OAuth/JWT 时间漂移风险。".into()
                } else {
                    "系统时钟偏差超过 ±30 秒，可能导致 Anthropic OAuth 令牌校验失败，请在 Windows 设置中立即同步时间。".into()
                },
                fix_label: if passed {
                    None
                } else {
                    Some("管理员一键 NTP 校准对时".into())
                },
                is_kill_item: false,
                is_failover: false,
            }
        }
        Err(err) => PreflightItem {
            id: "opt_ntp".into(),
            part: CheckPart::Opt,
            cat: "系统辅助优化".into(),
            icon: "clock".into(),
            mode: "管理员一键".into(),
            title: "系统时钟 NTP 同步偏差".into(),
            status: CheckStatus::Warn,
            summary: "NTP UDP 123 探测未响应（可点下方触发 Windows 自动对时）".into(),
            evidence: format!("SNTP Probe Error: {err}"),
            guide: "若网络拦截 UDP 123 端口，可点击下方调用 Windows w32tm /resync /force 执行系统对时。".into(),
            fix_label: Some("管理员一键 NTP 校准对时".into()),
            is_kill_item: false,
            is_failover: false,
        },
    }
}

/// Windows 管理员一键 NTP 校准脚本：
/// 1. 绝不使用 `net start w32time 2>$null`，避免 PowerShell 5.1 在 `$ErrorActionPreference = 'Stop'`
///    下因服务已启动触发 `NativeCommandError` 导致中断且跳过 `w32tm`；
/// 2. 服务处于 Disabled 时先切为 Manual，再仅在非 Running 时调用幂等 `Start-Service`；
/// 3. 在局部 `Continue` + 系统默认 OEM 编码下捕获 `w32tm /resync /force`（防中文 Windows 乱码与 ErrorRecord 噪音），
///    再恢复 UTF-8 输出并显式校验 `$LASTEXITCODE`。
#[cfg(any(windows, test))]
const NTP_RESYNC_PS_SCRIPT: &str = "$svc = Get-Service -Name w32time -ErrorAction Stop; if ($svc.StartType -eq 'Disabled') { Set-Service -Name w32time -StartupType Manual -ErrorAction Stop }; if ($svc.Status -ne 'Running') { Start-Service -Name w32time -ErrorAction Stop }; $oldEap = $ErrorActionPreference; $oldEnc = [Console]::OutputEncoding; $ErrorActionPreference = 'Continue'; [Console]::OutputEncoding = [System.Text.Encoding]::Default; $lines = @(& w32tm /resync /force 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { \"$_\" } }); $code = $LASTEXITCODE; [Console]::OutputEncoding = $oldEnc; $ErrorActionPreference = $oldEap; if ($code -ne 0) { $msg = ($lines -join ' ').Trim(); [Console]::Error.WriteLine($(if ($msg) { $msg } else { \"w32tm exit code $code\" })); exit $code }";

/// 并发向 3 组国际 NTP 服务器发起 SNTP UDP 123 竞速探测（单项硬超时 1500ms），任意一路先返回有效响应即刻返回
async fn query_sntp_drift_async() -> Result<(f64, &'static str), String> {
    let servers = ["time.cloudflare.com:123", "pool.ntp.org:123", "time.windows.com:123"];
    let mut set = tokio::task::JoinSet::new();

    for server in servers {
        set.spawn(async move {
            let mut packet = [0u8; 48];
            packet[0] = 0x1b;
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
            tokio::time::timeout(Duration::from_millis(800), sock.send_to(&packet, server))
                .await
                .ok()?
                .ok()?;
            let mut buf = [0u8; 48];
            let (len, _) = tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut buf))
                .await
                .ok()?
                .ok()?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let drift = parse_ntp_drift_seconds(&buf[..len], now).ok()?;
            Some((drift, server))
        });
    }

    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            set.abort_all();
            return Ok(hit);
        }
    }

    Err("所有 NTP 服务器均超时未响应".into())
}

/// 增量 16 & 问题 10：防火墙 Kill Switch 权限就绪（并发检测免 UAC 守护计划任务能力与残留阻断规则，单路设超时兜底）
async fn probe_firewall_ready() -> PreflightItem {
    let helper_fut = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::task::spawn_blocking(crate::killswitch::check_firewall_helper_ready),
    );
    let active_fut = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::task::spawn_blocking(crate::killswitch::has_active_guard_firewall_rules),
    );
    let (helper_res, active_res) = tokio::join!(helper_fut, active_fut);
    let (task_installed, probe_writable, detail) = helper_res
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_else(|| (false, false, "Probe timeout or error".into()));
    let active_block_rules = active_res.ok().and_then(|r| r.ok()).unwrap_or(false);

    // 必须实测当前进程真能写入 Defender 防火墙规则且不存在未解除的阻断规则才报绿，杜绝升级重启后残留 BlockOut 规则假绿死锁
    let ready = probe_writable && !active_block_rules;

    PreflightItem {
        id: "opt_fw".into(),
        part: CheckPart::Opt,
        cat: "系统辅助优化".into(),
        icon: "fw".into(),
        mode: "管理员一键".into(),
        title: "防火墙 Kill Switch 权限就绪".into(),
        status: if ready {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        summary: if active_block_rules {
            "检测到 Windows 防火墙仍生效本工具 Claude 阻断规则，请先点击「解除熔断并放行出站」".into()
        } else if ready {
            "全系路径已追踪 · 实测可无感读写 FDClaudeGuard_KillSwitch_* 规则".into()
        } else if task_installed {
            "当前为普通权限无法直写防火墙（紧急熔断仅强杀+掐流）；建议以管理员身份运行启用防火墙锁".into()
        } else {
            "尚未获取管理员防火墙写权限，紧急熔断将仅执行强杀+掐流".into()
        },
        evidence: if active_block_rules {
            format!("防火墙阻断态: 检测到活跃 FDClaudeGuard_KillSwitch_BlockOut* 出站阻断规则\n{detail}")
        } else {
            detail
        },
        guide: if active_block_rules {
            "上次熔断或升级重启前写入的防火墙出站阻断规则仍在生效，已自动同步为熔断态；确认网络健康后点击控制台顶部「解除熔断并放行出站」即可立即清空放行。".into()
        } else if ready {
            "防火墙无感守护权限已就绪；卸载本工具或点击「防自锁救援」时会自动清空全部 FDClaudeGuard_KillSwitch_* 规则。".into()
        } else {
            "点击下方安装本地免 UAC 守护计划任务并实测读写一条探针规则，确保紧急断流可毫秒级无感封死出站；卸载软件时自动清空全部规则。".into()
        },
        fix_label: if ready || active_block_rules {
            None
        } else {
            Some("安装免 UAC 守护权限并实测".into())
        },
        is_kill_item: false,
        is_failover: false,
    }
}

/// 检查本机已安装的 Chrome / Edge / Brave / Vivaldi 是否已锁定 WebRTC 防泄露官方策略（disable_non_proxied_udp），
/// 并只读提醒 Firefox / Arc / Opera / Zen 等非受 Chromium 组策略管控的浏览器
async fn probe_browser_webrtc_policy() -> PreflightItem {
    let report = tokio::task::spawn_blocking(inspect_browser_webrtc_sync)
        .await
        .unwrap_or_else(|_| (true, vec!["浏览器策略探测线程异常".into()], 0, Vec::new()));
    let (all_locked, lines, unlocked_count, unmanaged_browsers) = report;

    let unmanaged_tip = if unmanaged_browsers.is_empty() {
        String::new()
    } else {
        format!(
            "（另检测到未受 Chromium 组策略管控的 {}，若用其打开网页版 Claude 请手动禁用 WebRTC 或改用 Chrome/Edge）",
            unmanaged_browsers.join(" / ")
        )
    };

    PreflightItem {
        id: "opt_webrtc".into(),
        part: CheckPart::Opt,
        cat: "系统辅助优化".into(),
        icon: "privacy".into(),
        mode: "管理员一键".into(),
        title: "浏览器 WebRTC 防泄露策略".into(),
        status: if all_locked {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        summary: if all_locked {
            if unmanaged_browsers.is_empty() {
                "本机已安装的 Chromium 浏览器均已锁定 WebRTC 防直连 UDP 泄露策略".into()
            } else {
                format!(
                    "Chromium 浏览器已锁定 WebRTC 防泄露；提醒：检测到 {}",
                    unmanaged_browsers.join(" / ")
                )
            }
        } else {
            format!(
                "检测到 {unlocked_count} 款浏览器未锁定 disable_non_proxied_udp，网页登录存在 IP 泄露风险"
            )
        },
        evidence: lines.join("\n"),
        guide: if all_locked {
            format!(
                "已锁定 WebRtcIPHandling = disable_non_proxied_udp，OAuth 回调与网页版访问 claude.ai 不会经直连 UDP 暴露真实本地或公网 IP。{unmanaged_tip}"
            )
        } else {
            format!(
                "写入 Chrome / Edge / Brave / Vivaldi 官方策略 WebRtcIPHandling = disable_non_proxied_udp（如 HKCU 受系统权限限制将自动提权写入 HKLM，重启浏览器即生效并自动复测变绿）。{unmanaged_tip}"
            )
        },
        fix_label: if all_locked {
            None
        } else {
            Some("一键锁死浏览器 WebRTC 防泄露".into())
        },
        is_kill_item: false,
        is_failover: false,
    }
}

#[cfg(windows)]
fn detect_unmanaged_browsers_for_webrtc() -> Vec<&'static str> {
    let mut found = Vec::new();
    let local_app = dirs::data_local_dir().unwrap_or_default();
    let roaming_app = dirs::config_dir().unwrap_or_default();
    let prog_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let prog_x86 =
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());

    if roaming_app.join(r"Mozilla\Firefox\Profiles").exists()
        || Path::new(&prog_files).join(r"Mozilla Firefox\firefox.exe").exists()
        || Path::new(&prog_x86).join(r"Mozilla Firefox\firefox.exe").exists()
    {
        found.push("Firefox");
    }
    if local_app.join(r"Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4").exists()
        || local_app.join(r"Arc\User Data").exists()
    {
        found.push("Arc");
    }
    if roaming_app.join(r"Opera Software\Opera Stable").exists()
        || local_app.join(r"Programs\Opera\opera.exe").exists()
    {
        found.push("Opera");
    }
    if roaming_app.join(r"zen\Profiles").exists()
        || Path::new(&prog_files).join(r"Zen Browser\zen.exe").exists()
    {
        found.push("Zen Browser");
    }
    if roaming_app.join(r"Waterfox\Profiles").exists()
        || Path::new(&prog_files).join(r"Waterfox\waterfox.exe").exists()
    {
        found.push("Waterfox");
    }
    if roaming_app.join(r"Floorp\Profiles").exists()
        || Path::new(&prog_files).join(r"Ablaze Floorp\floorp.exe").exists()
    {
        found.push("Floorp");
    }
    if local_app.join(r"TheBrowserCompany\Dia\User Data").exists()
        || local_app.join(r"Dia\User Data").exists()
    {
        found.push("Dia");
    }
    if local_app.join(r"Perplexity\Comet\User Data").exists()
        || local_app.join(r"Comet\User Data").exists()
    {
        found.push("Comet");
    }
    if local_app.join(r"CentBrowser\User Data").exists() {
        found.push("CentBrowser");
    }
    if local_app.join(r"Yandex\YandexBrowser\User Data").exists() {
        found.push("Yandex");
    }
    found
}

#[cfg(windows)]
fn detect_installed_chromium_browsers() -> Vec<(&'static str, &'static str)> {
    let mut found = Vec::new();
    let local_app = dirs::data_local_dir().unwrap_or_default();
    let prog_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let prog_x86 =
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());

    let chrome_installed = local_app.join(r"Google\Chrome\User Data").exists()
        || Path::new(&prog_files).join(r"Google\Chrome\Application\chrome.exe").exists()
        || Path::new(&prog_x86).join(r"Google\Chrome\Application\chrome.exe").exists();
    if chrome_installed {
        found.push(("Google Chrome", r"Software\Policies\Google\Chrome"));
    }

    let edge_installed = local_app.join(r"Microsoft\Edge\User Data").exists()
        || Path::new(&prog_files).join(r"Microsoft\Edge\Application\msedge.exe").exists()
        || Path::new(&prog_x86).join(r"Microsoft\Edge\Application\msedge.exe").exists();
    if edge_installed {
        found.push(("Microsoft Edge", r"Software\Policies\Microsoft\Edge"));
    }

    let brave_installed = local_app.join(r"BraveSoftware\Brave-Browser\User Data").exists()
        || Path::new(&prog_files).join(r"BraveSoftware\Brave-Browser\Application\brave.exe").exists();
    if brave_installed {
        found.push(("Brave Browser", r"Software\Policies\BraveSoftware\Brave"));
    }

    let vivaldi_installed = local_app.join(r"Vivaldi\User Data").exists()
        || local_app.join(r"Vivaldi\Application\vivaldi.exe").exists()
        || Path::new(&prog_files).join(r"Vivaldi\Application\vivaldi.exe").exists();
    if vivaldi_installed {
        found.push(("Vivaldi", r"Software\Policies\Vivaldi"));
    }

    let thorium_installed = local_app.join(r"Thorium\User Data").exists()
        || local_app.join(r"Thorium\Application\thorium.exe").exists();
    if thorium_installed {
        found.push(("Thorium", r"Software\Policies\Thorium"));
    }

    let chromium_installed = local_app.join(r"Chromium\User Data").exists()
        || local_app.join(r"Chromium\Application\chrome.exe").exists();
    if chromium_installed {
        found.push(("Chromium", r"Software\Policies\Chromium"));
    }
    found
}

#[cfg(windows)]
fn inspect_browser_webrtc_sync() -> (bool, Vec<String>, usize, Vec<&'static str>) {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let browsers = detect_installed_chromium_browsers();
    let unmanaged = detect_unmanaged_browsers_for_webrtc();
    if browsers.is_empty() {
        let mut lines = vec!["未检测到本机安装受控 Chromium 浏览器，无需配置注册表 WebRTC 策略。".into()];
        if !unmanaged.is_empty() {
            lines.push(format!(
                "非受控浏览器提醒: {}（需在浏览器内手动关闭 WebRTC 防泄露，如 Firefox about:config -> media.peerconnection.enabled = false）",
                unmanaged.join(", ")
            ));
        }
        return (true, lines, 0, unmanaged);
    }

    let mut lines = Vec::new();
    let mut unlocked = 0usize;
    for (idx, (label, subkey)) in browsers.iter().enumerate() {
        let hkcu_val = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(subkey)
            .ok()
            .and_then(|k| k.get_value::<String, _>("WebRtcIPHandling").ok());
        let hklm_val = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(subkey)
            .ok()
            .and_then(|k| k.get_value::<String, _>("WebRtcIPHandling").ok());
        // BUG-P1-14：Chromium 策略优先级为机器策略 (HKLM) 高于用户策略 (HKCU)，按真实优先级求有效值避免假绿
        let effective = hklm_val.or(hkcu_val);
        let ok = effective
            .as_deref()
            .map(|v| v.eq_ignore_ascii_case("disable_non_proxied_udp"))
            .unwrap_or(false);
        if !ok {
            unlocked += 1;
        }
        lines.push(format!(
            "{}. {label} (已安装): WebRtcIPHandling = {}",
            idx + 1,
            effective.unwrap_or_else(|| "Not Set (未锁定)".into())
        ));
    }
    if !unmanaged.is_empty() {
        lines.push(format!(
            "非受控浏览器提醒: {}（不支持 Chromium 组策略，如使用网页版请手动关闭 WebRTC）",
            unmanaged.join(", ")
        ));
    }
    lines.push(r"策略路径: HKLM / HKCU\Software\Policies\{Google\Chrome, Microsoft\Edge, BraveSoftware\Brave, Vivaldi}".into());
    (unlocked == 0, lines, unlocked, unmanaged)
}

#[cfg(not(windows))]
fn inspect_browser_webrtc_sync() -> (bool, Vec<String>, usize, Vec<&'static str>) {
    (true, vec!["Non-Windows host".into()], 0, Vec::new())
}

fn fix_browser_webrtc_policy() -> Result<String, String> {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let browsers = detect_installed_chromium_browsers();
        if browsers.is_empty() {
            return Ok("未检测到需要配置的 Chromium 浏览器。".into());
        }

        // 先锁定 First-Write-Wins 基线快照，供用户随时一键清除组策略恢复浏览器原貌
        let had_webrtc_baseline = crate::rollback::has_webrtc_baseline();
        crate::rollback::capture_webrtc_baseline_if_needed(&browsers);

        // 1. 若 HKLM 已有不合规策略（HKLM 优先于 HKCU），必须写 HKLM 覆盖；否则先尝试写 HKCU，受 ACL 拒绝再提权写 HKLM
        let mut hkcu_ok = Vec::new();
        let mut need_elevated: Vec<(&'static str, &'static str)> = Vec::new();
        for (label, subkey) in &browsers {
            let hklm_existing = RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
                .open_subkey(subkey)
                .ok()
                .and_then(|k| k.get_value::<String, _>("WebRtcIPHandling").ok());
            if let Some(ref cur_lm) = hklm_existing {
                if !cur_lm.eq_ignore_ascii_case("disable_non_proxied_udp") {
                    need_elevated.push((*label, *subkey));
                    continue;
                }
            }
            let res = RegKey::predef(HKEY_CURRENT_USER)
                .create_subkey(subkey)
                .and_then(|(key, _)| key.set_value("WebRtcIPHandling", &"disable_non_proxied_udp"));
            if res.is_ok() {
                hkcu_ok.push(*label);
            } else {
                need_elevated.push((*label, *subkey));
            }
        }

        if need_elevated.is_empty() {
            return Ok(format!(
                "已为 {} 写入官方防泄露策略 WebRtcIPHandling=disable_non_proxied_udp（重启浏览器即生效）。",
                hkcu_ok.join(" / ")
            ));
        }

        // 2. 通过编码安全提权写入 HKLM\Software\Policies（兼容 HKLM 策略覆盖与 Windows 10/11 ACL 锁定场景）
        let mut ps_cmds = Vec::new();
        for (_, subkey) in &need_elevated {
            let reg_path = format!(r"HKLM:\{subkey}");
            ps_cmds.push(format!(
                "New-Item -Path '{reg_path}' -Force | Out-Null; Set-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -Value 'disable_non_proxied_udp' -Type String"
            ));
        }
        if let Err(err) = crate::rollback::run_ps_elevated_checked(
            &ps_cmds.join("; "),
            "写入浏览器 WebRTC 防泄露组策略 (HKLM)",
        ) {
            if !had_webrtc_baseline && hkcu_ok.is_empty() {
                crate::rollback::clear_webrtc_baseline();
            }
            return Err(err);
        }

        // 3. 写入后立刻真实回读验证（若用户点取消 UAC 绝不报假成功）
        let (all_locked, _, remaining, _) = inspect_browser_webrtc_sync();
        if !all_locked {
            return Err(format!(
                "未能写入浏览器 WebRTC 策略（仍有 {remaining} 款浏览器未锁定，请确认已同意 UAC 管理员授权）。"
            ));
        }

        let names: Vec<&str> = browsers.iter().map(|(l, _)| *l).collect();
        Ok(format!(
            "已通过管理员权限为 {} 写入系统级策略 WebRtcIPHandling=disable_non_proxied_udp 并实测生效（重启浏览器生效）。",
            names.join(" / ")
        ))
    }
    #[cfg(not(windows))]
    {
        Ok("非 Windows 环境跳过注册表写入。".into())
    }
}

/// 返回指定国家常见的 UTC 偏移小时区间（用于评估系统时区与出口地区时差）
pub fn country_utc_offset_range(country_code: &str) -> Option<(i32, i32, &'static str)> {
    match country_code.trim().to_uppercase().as_str() {
        "JP" | "KR" => Some((9, 9, "UTC+9")),
        "SG" | "TW" | "MY" | "PH" => Some((8, 8, "UTC+8")),
        "AU" => Some((8, 11, "UTC+8 ~ UTC+11")),
        "NZ" => Some((12, 13, "UTC+12 ~ UTC+13")),
        "TH" | "VN" | "ID" => Some((7, 8, "UTC+7 ~ UTC+8")),
        "IN" => Some((5, 6, "UTC+5:30")),
        "GB" | "IE" | "PT" => Some((0, 1, "UTC+0 ~ UTC+1")),
        "DE" | "FR" | "NL" | "IT" | "ES" | "SE" | "CH" | "PL" | "NO" => Some((1, 2, "UTC+1 ~ UTC+2")),
        "US" | "CA" => Some((-8, -4, "UTC-8 ~ UTC-4")),
        "BR" | "AR" => Some((-4, -3, "UTC-4 ~ UTC-3")),
        _ => None,
    }
}

/// 计算本机 UTC 偏移小时与目标国家时区范围的最小绝对时差（纯函数，供单测复用）
pub fn compute_timezone_hour_gap(local_utc_hours: i32, country_code: &str) -> Option<(i32, &'static str)> {
    let (min_h, max_h, range_label) = country_utc_offset_range(country_code)?;
    let gap = if local_utc_hours < min_h {
        min_h - local_utc_hours
    } else if local_utc_hours > max_h {
        local_utc_hours - max_h
    } else {
        0
    };
    Some((gap, range_label))
}

/// 将常见 IANA 时区映射为标准 UTC 偏移小时与对应的 Windows 时区建议名（供用户精细对齐到具体州/城市）
pub fn iana_timezone_to_utc_and_windows(iana: &str) -> Option<(i32, &'static str)> {
    match iana.trim() {
        "America/Los_Angeles" | "America/Vancouver" | "America/Tijuana" => {
            Some((-8, "Pacific Standard Time (太平洋时间 · 美西)"))
        }
        "America/Denver" | "America/Phoenix" | "America/Salt_Lake_City" | "America/Edmonton" => {
            Some((-7, "Mountain Standard Time (山地时间 · 美中西部)"))
        }
        "America/Chicago" | "America/Dallas" | "America/Houston" | "America/Winnipeg" => {
            Some((-6, "Central Standard Time (中部时间 · 美中)"))
        }
        "America/New_York" | "America/Toronto" | "America/Detroit" | "America/Miami" => {
            Some((-5, "Eastern Standard Time (东部时间 · 美东)"))
        }
        "America/Halifax" => Some((-4, "Atlantic Standard Time (大西洋时间)")),
        "America/Anchorage" => Some((-9, "Alaskan Standard Time (阿拉斯加时间)")),
        "Pacific/Honolulu" => Some((-10, "Hawaiian Standard Time (夏威夷时间)")),
        "Asia/Tokyo" => Some((9, "Tokyo Standard Time (日本标准时间)")),
        "Asia/Seoul" => Some((9, "Korea Standard Time (韩国标准时间)")),
        "Asia/Singapore" => Some((8, "Singapore Standard Time (新加坡标准时间)")),
        "Asia/Taipei" => Some((8, "Taipei Standard Time (台北标准时间)")),
        "Australia/Sydney" | "Australia/Melbourne" | "Australia/Canberra" => {
            Some((10, "AUS Eastern Standard Time (澳东标准时间)"))
        }
        "Australia/Brisbane" => Some((10, "E. Australia Standard Time (布里斯班时间)")),
        "Australia/Perth" => Some((8, "W. Australia Standard Time (澳西标准时间)")),
        "Europe/London" | "Europe/Dublin" => Some((0, "GMT Standard Time (英国/爱尔兰时间)")),
        "Europe/Berlin" | "Europe/Frankfurt" | "Europe/Paris" | "Europe/Amsterdam"
        | "Europe/Zurich" | "Europe/Stockholm" => {
            Some((1, "W. Europe Standard Time (中欧/西欧时间)"))
        }
        _ => None,
    }
}

/// 判断 Windows 当前 TimeZoneKeyName 是否已精确匹配推荐的 Windows 时区（避免夏令时 DST 期间产生 ±1h 误报）
fn windows_tz_key_matches_recommendation(local_win_tz: &str, recommended_label: &str) -> bool {
    let expected_key = recommended_label
        .split('(')
        .next()
        .unwrap_or(recommended_label)
        .trim();
    !expected_key.is_empty() && local_win_tz.trim().eq_ignore_ascii_case(expected_key)
}

/// 计算本机与精准州/城市时区的有效小时差（优先按 Windows TimeZoneKeyName 匹配以免疫夏令时 ±1h 漂移）
pub fn compute_precise_state_hour_gap(
    local_hours: i32,
    local_win_tz: &str,
    state_std_utc: i32,
    recommended_win_tz: &str,
) -> i32 {
    if windows_tz_key_matches_recommendation(local_win_tz, recommended_win_tz) {
        return 0;
    }
    (local_hours - state_std_utc).abs()
}

/// 建议优化：只读检查 Windows 系统时区与当前出口国家/州时区一致性（同国/同区即通过，同时展示精确落地州与建议时区）
fn probe_system_timezone_consistency(region_code: &str) -> PreflightItem {
    let local_offset_secs = chrono::Local::now().offset().local_minus_utc();
    let local_hours = (local_offset_secs as f64 / 3600.0).round() as i32;
    let local_utc_str = if local_hours >= 0 {
        format!("UTC+{local_hours}")
    } else {
        format!("UTC{local_hours}")
    };

    #[cfg(windows)]
    let tz_name = {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation")
            .ok()
            .and_then(|k| k.get_value::<String, _>("TimeZoneKeyName").ok())
            .unwrap_or_else(|| local_utc_str.clone())
    };
    #[cfg(not(windows))]
    let tz_name = local_utc_str.clone();

    let cc = region_code.trim().to_uppercase();
    let precision = latest_exit_geo_precision()
        .read()
        .ok()
        .and_then(|g| g.clone())
        .filter(|p| p.country.eq_ignore_ascii_case(&cc));

    let precise_loc = precision.as_ref().and_then(|p| {
        match (p.region_name.is_empty(), p.city.is_empty()) {
            (false, false) => Some(format!("{} / {}", p.region_name, p.city)),
            (false, true) => Some(p.region_name.clone()),
            (true, false) => Some(p.city.clone()),
            (true, true) => None,
        }
    });
    let precise_iana = precision
        .as_ref()
        .map(|p| p.timezone.trim().to_string())
        .filter(|s| !s.is_empty());
    let precise_tz_info = precise_iana
        .as_deref()
        .and_then(iana_timezone_to_utc_and_windows);

    match compute_timezone_hour_gap(local_hours, &cc) {
        Some((gap, range_label)) => {
            // 判定口径：只要落入同一国家时区范围（gap == 0）即直接通过；跨国近时区（<=4h）亦兼容放行；
            // 具体落地州/城市时区仅作精准展示，供追求 100% 州级一致的用户按需手动微调。
            let same_country = gap == 0;
            let matched = gap <= 4;
            let state_tag = precise_loc
                .as_deref()
                .map(|l| format!(" · {l}"))
                .unwrap_or_default();
            let iana_line = match (&precise_iana, precise_tz_info) {
                (Some(iana), Some((state_utc, win_tz))) => {
                    let s_utc = if state_utc >= 0 {
                        format!("UTC+{state_utc}")
                    } else {
                        format!("UTC{state_utc}")
                    };
                    let state_gap =
                        compute_precise_state_hour_gap(local_hours, &tz_name, state_utc, win_tz);
                    format!(
                        "\n落地州/城市: {}\n节点精准时区: {iana} ({s_utc}) → 建议 Windows 时区：{win_tz}（{}）",
                        precise_loc.as_deref().unwrap_or("未提供"),
                        if state_gap == 0 {
                            "与本机时区精确一致".to_string()
                        } else {
                            format!("与本机差 {state_gap} 小时，仅作精细微调参考")
                        }
                    )
                }
                (Some(iana), None) => format!(
                    "\n落地州/城市: {}\n节点精准时区: {iana}",
                    precise_loc.as_deref().unwrap_or("未提供")
                ),
                (None, _) => {
                    if let Some(ref loc) = precise_loc {
                        format!("\n落地州/城市: {loc}")
                    } else {
                        String::new()
                    }
                }
            };

            let exposes_china_iana = tz_name.eq_ignore_ascii_case("China Standard Time")
                || tz_name.to_ascii_lowercase().contains("beijing")
                || tz_name.to_ascii_lowercase().contains("shanghai");
            let china_iana_tip = if exposes_china_iana && !same_country {
                "（诚实提示：UTC 时差虽接近，但浏览器/桌面端 JS 仍会读到 IANA 时区 Asia/Shanghai；新号首周注册或 Stripe 绑卡建议在指纹浏览器对齐目标国时区，日常办公保持固定勿频繁横跳）"
            } else {
                ""
            };

            let state_hint_guide = match (same_country, matched, &precise_loc, precise_tz_info) {
                (true, _, Some(loc), Some((state_utc, win_tz))) => {
                    let state_gap =
                        compute_precise_state_hour_gap(local_hours, &tz_name, state_utc, win_tz);
                    if state_gap == 0 {
                        format!(
                            "判定规则：同国时区即显示通过。当前本机时区与节点落地州（{loc}）完全一致，无需调整。"
                        )
                    } else {
                        format!(
                            "判定规则：只要本机时区与出口处于同一国家（{cc} · {range_label}）即显示通过，无需强改。上方已为你精确识别节点落地州为 {loc}（与本机差 {state_gap}h），若想精准对齐到该州，可手动调整至 {win_tz}（调好后请保持固定，切勿频繁来回改时区）。"
                        )
                    }
                }
                (true, _, _, _) => {
                    "判定规则：同国时区即显示通过；当前系统时区已落入出口国家合法时区范围内，特征自然一致。".into()
                }
                (false, true, _, _) => {
                    format!(
                        "当前与出口国虽非同一国家，但属于近时区兼容范围（时差 ≤ 4h），已放行通过；若长期固定使用该节点，可参考上方节点精准时区微调。{china_iana_tip}"
                    )
                }
                (false, false, _, _) => {
                    format!(
                        "仅做风险提示，强烈建议保持 Windows 系统时区固定、优先切换近时区合规节点（如新加坡 / 澳洲 / 台湾等）；若长期固定使用当前节点，也可对照上方「节点精准时区」一次对齐后保持不变，切勿频繁来回修改系统时区。{china_iana_tip}"
                    )
                }
            };

            PreflightItem {
                id: "opt_tz".into(),
                part: CheckPart::Opt,
                cat: "系统辅助优化".into(),
                icon: "clock".into(),
                mode: "只读风险监测".into(),
                title: "系统时区与出口地区一致性".into(),
                status: if matched {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                summary: if same_country {
                    format!(
                        "本机 {local_utc_str} 与出口 {cc}{state_tag}（{range_label}）同国匹配，已通过（具体州时区见详情）"
                    )
                } else if matched {
                    if exposes_china_iana {
                        format!(
                            "本机 {local_utc_str} 与出口 {cc}{state_tag} 近时区兼容（差 {gap}h，注意 JS 暴露 Asia/Shanghai）"
                        )
                    } else {
                        format!(
                            "本机 {local_utc_str} 与出口 {cc}{state_tag}（{range_label}）近时区兼容（时差 {gap}h），已通过"
                        )
                    }
                } else {
                    format!(
                        "本机 {local_utc_str} 与出口 {cc}{state_tag}（{range_label}）相差 {gap} 小时，新号敏感期建议选近时区节点"
                    )
                },
                evidence: format!(
                    "本机系统时区: {tz_name} ({local_utc_str})\n当前锁定出口: {cc} ({range_label}){iana_line}\n判定规则: 同国时区即显示通过（当前最小时差 {gap} 小时；上方州/城市时区仅供精细调整参考）"
                ),
                guide: state_hint_guide,
                fix_label: if matched {
                    None
                } else {
                    Some("打开 Windows 日期与时间设置".into())
                },
                is_kill_item: false,
                is_failover: false,
            }
        }
        None => PreflightItem {
            id: "opt_tz".into(),
            part: CheckPart::Opt,
            cat: "系统辅助优化".into(),
            icon: "clock".into(),
            mode: "只读风险监测".into(),
            title: "系统时区与出口地区一致性".into(),
            status: CheckStatus::Ok,
            summary: format!("本机时区 {local_utc_str}（出口地区待进一步识别，不影响使用）"),
            evidence: format!("本机系统时区: {tz_name} ({local_utc_str})\n当前出口地区码: {cc}"),
            guide: "待出口地区识别完成后将自动比对系统时区与出口时差。".into(),
            fix_label: None,
            is_kill_item: false,
            is_failover: false,
        },
    }
}

/// 已知可能与 Clash 抢夺代理流量或造成网页端/桌面端不同 IP 的浏览器扩展白/黑特征库
pub fn match_proxy_extension_label(ext_id: &str, manifest_name: &str) -> Option<String> {
    let id_lower = ext_id.trim().to_ascii_lowercase();
    let known = match id_lower.as_str() {
        "padekgcemlokbadohgkifijomclgjgif" => Some("Proxy SwitchyOmega"),
        "pfnededegaaopdmhkdmcofjmoldfiped" => Some("Proxy SwitchyOmega (ZeroOmega)"),
        "dpplabbmogkhghncfbfdeeokoefdjegm" => Some("Proxy SwitchySharp"),
        "gcknhkkoolaabfmlnjonogaaifnjlfnp" => Some("FoxyProxy"),
        "eppiocemhmnlbhjplcgkofciiegomcon" => Some("Urban VPN Proxy"),
        "hnmpcagpplmpfojmgmnngilcnanddlhb" => Some("Windscribe VPN"),
        "majdfhpaihoncoakbjgbdhglocklcgno" => Some("VeePN Proxy"),
        "omghfjlpggmjjaagoclmmobgdodcjboh" => Some("Browsec VPN"),
        _ => None,
    };
    if let Some(label) = known {
        return Some(label.to_string());
    }
    let name_lower = manifest_name.to_ascii_lowercase();
    let keywords = [
        "switchyomega",
        "zeroomega",
        "switchysharp",
        "foxyproxy",
        "proxy switcher",
        "smartproxy",
        "vpn proxy",
    ];
    if keywords.iter().any(|k| name_lower.contains(k)) {
        return Some(manifest_name.trim().to_string());
    }
    None
}

/// 建议优化：只读扫描 Chrome / Edge 已安装扩展，检出独立代理/VPN 插件（绝不擅自删除用户插件）
async fn probe_browser_proxy_extensions() -> PreflightItem {
    let (hits, scanned_profiles) = tokio::task::spawn_blocking(scan_browser_proxy_extensions_sync)
        .await
        .unwrap_or_else(|_| (Vec::new(), 0));

    let clean = hits.is_empty();
    PreflightItem {
        id: "opt_browser_ext".into(),
        part: CheckPart::Opt,
        cat: "系统辅助优化".into(),
        icon: "group".into(),
        mode: "只读风险监测".into(),
        title: "浏览器独立代理插件冲突审计".into(),
        status: if clean {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        summary: if clean {
            format!("已只读审计 {scanned_profiles} 个 Chrome / Edge 配置档，未发现独立代理分流插件")
        } else {
            format!(
                "检出 {} 个浏览器代理插件（{}），请确认未对 claude.ai 单独分流",
                hits.len(),
                hits[0]
            )
        },
        evidence: if clean {
            format!("Scanned Browser Profiles: {scanned_profiles}\nProxy / VPN Extensions Found: 0")
        } else {
            format!(
                "Scanned Browser Profiles: {scanned_profiles}\nDetected Proxy Extensions:\n{}",
                hits.iter().map(|h| format!("• {h}")).collect::<Vec<_>>().join("\n")
            )
        },
        guide: if clean {
            "浏览器未安装独立代理/VPN 扩展，网页版与桌面端可保持统一走 Clash 出口（三端同 IP）。".into()
        } else {
            "我们绝不擅自删除你的浏览器扩展；请打开对应插件设置，确认未将 claude.ai / anthropic.com 指向与当前 Clash 本地代理不同的端口或独立 VPN。".into()
        },
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    }
}

fn scan_browser_proxy_extensions_sync() -> (Vec<String>, usize) {
    let mut hits = Vec::new();
    let mut profile_count = 0usize;
    let Some(local_app) = dirs::data_local_dir() else {
        return (hits, 0);
    };

    let roots = [
        ("Chrome", local_app.join(r"Google\Chrome\User Data")),
        ("Edge", local_app.join(r"Microsoft\Edge\User Data")),
    ];

    for (browser_name, user_data) in roots {
        if !user_data.exists() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&user_data) else {
            continue;
        };
        for entry in entries.flatten() {
            let p_name = entry.file_name().to_string_lossy().to_string();
            if p_name != "Default" && !p_name.starts_with("Profile ") {
                continue;
            }
            let ext_dir = entry.path().join("Extensions");
            if !ext_dir.is_dir() {
                continue;
            }
            profile_count += 1;

            // 尝试读取 Preferences 排除已停用的扩展（state == 0）
            let disabled_ids: std::collections::HashSet<String> =
                fs::read_to_string(entry.path().join("Preferences"))
                    .ok()
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| {
                        v.get("extensions")
                            .and_then(|e| e.get("settings"))
                            .and_then(|s| s.as_object())
                            .map(|obj| {
                                obj.iter()
                                    .filter_map(|(id, cfg)| {
                                        let st = cfg.get("state").and_then(|x| x.as_u64());
                                        if st == Some(0) {
                                            Some(id.to_ascii_lowercase())
                                        } else {
                                            None
                                        }
                                    })
                                    .collect()
                            })
                    })
                    .unwrap_or_default();

            let Ok(exts) = fs::read_dir(&ext_dir) else {
                continue;
            };
            for ext_entry in exts.flatten() {
                let ext_id = ext_entry.file_name().to_string_lossy().to_string();
                if disabled_ids.contains(&ext_id.to_ascii_lowercase()) {
                    continue;
                }
                let mut manifest_name = String::new();
                if let Ok(vers) = fs::read_dir(ext_entry.path()) {
                    for ver in vers.flatten() {
                        let mf = ver.path().join("manifest.json");
                        if let Ok(raw) = fs::read_to_string(mf) {
                            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                                if let Some(n) = v.get("name").and_then(|x| x.as_str()) {
                                    manifest_name = n.to_string();
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some(label) = match_proxy_extension_label(&ext_id, &manifest_name) {
                    hits.push(format!("{browser_name} ({p_name}): {label} [{ext_id}]"));
                }
            }
        }
    }

    hits.sort();
    hits.dedup();
    (hits, profile_count)
}

/// 执行单项修复并立刻重跑真实探针验证（严格遵守三大纯粹操作边界，互不误伤）
pub async fn execute_fix_item(
    item_id: &str,
    cfg: &AppConfig,
    bg_claude_procs: u32,
) -> Result<FixResult, String> {
    let started = std::time::Instant::now();
    let mut requires_manual_step = false;
    let message: String;

    match item_id {
        "claude_tel" => {
            tokio::task::spawn_blocking(fix_claude_privacy_and_telemetry)
                .await
                .map_err(|e| format!("隐私变量修复调度异常: {e}"))??;
            message = "已无损补齐 4/4 官方隐私降噪变量（已保存首次基线可撤回）并清空 ~/.claude/telemetry/ 缓存。".into();
        }
        "claude_endpoint" => {
            message = tokio::task::spawn_blocking(|| {
                let cli_dir = crate::config::resolve_claude_cli_dir();
                crate::account_audit::restore_claude_official_endpoint(cli_dir.as_deref(), true)
            })
            .await
            .map_err(|e| format!("端点恢复调度异常: {e}"))??;
        }
        "claude_ban" => {
            let info = tokio::task::spawn_blocking(backup_and_clean_claude_dirs)
                .await
                .map_err(|e| format!("目录备份清理调度异常: {e}"))??;
            reset_console_session_on_cleanup();
            message = format!(
                "已先原子备份至 {}（{}）并清理本地污染目录，请同时前往节点流量更换节点。",
                info.file_name, info.size_label
            );
        }
        "sys_env" => {
            let port = resolve_active_mixed_port().await;
            message = tokio::task::spawn_blocking(move || fix_system_proxy_and_env(port))
                .await
                .map_err(|e| format!("系统代理修复调度异常: {e}"))??;
        }
        "claude_acct" => {
            // 绝不擅自乱删：交由前端引导确认当前号或清理登录状态
            requires_manual_step = true;
            message = "请在控制台确认继续使用当前号，或点击清理全部登录状态。".into();
        }
        "node_group" => {
            let mut quick_actions: Vec<String> = Vec::new();
            let mut need_full_inject = false;
            let mut quick_switched_node: Option<String> = None;
            let ep_opt = discover_endpoint().await;
            if let Some(ep) = ep_opt.as_ref() {
                let m_cfg = fetch_configs(ep).await.ok();
                let clash_mode = m_cfg
                    .as_ref()
                    .map(|c| c.mode.to_ascii_lowercase())
                    .unwrap_or_else(|| "rule".to_string());
                if m_cfg.as_ref().map(|c| c.ipv6).unwrap_or(false) {
                    let _ = patch_ipv6_disabled(ep).await;
                    let _ = sync_clash_ipv6_to_disk(false);
                    quick_actions.push("已关闭 Clash ipv6:false 并持久化至 config.yaml".into());
                }
                if clash_mode == "direct" || clash_mode == "global" {
                    // 无论直连还是全局模式，均强制切回 Rule 规则模式（防全局绕过 14 条遥测 REJECT 与 QUIC 禁用），并继续检查规则表
                    patch_clash_mode_rule(ep).await?;
                    let _ = sync_clash_mode_to_disk("rule");
                    let prev_label = if clash_mode == "global" { "全局 (GLOBAL)" } else { "直连 (DIRECT)" };
                    quick_actions.push(format!("已将 Clash 从「{prev_label}」切回「规则 (Rule)」模式"));
                }
                if let Ok(proxies) = fetch_proxies_raw(ep).await {
                    let rules = fetch_rules_raw(ep).await.ok();
                    let mut audit = rules
                        .as_deref()
                        .map(|r| {
                            audit_claude_rules(
                                r,
                                Some(&proxies),
                                m_cfg.as_ref(),
                                cfg.lock_cf_and_stripe_to_claude,
                            )
                        })
                        .unwrap_or_default();
                    let disk_script = clash_verge_config_dir()
                        .map(|d| d.join("profiles").join("Script.js"))
                        .and_then(|p| fs::read_to_string(p).ok());
                    audit.script_drift_reason = detect_script_js_drift(
                        disk_script.as_deref(),
                        cfg.lock_cf_and_stripe_to_claude,
                    );

                    if let Some(g) = extract_proxy_group(&proxies, "Claude-Fixed") {
                        // 1) 若 Claude-Fixed 当前误选禁区或 DIRECT/REJECT，自动切回最优安全白名单节点并掐断旧连接
                        if is_blocked_node_name(&g.now)
                            || g.now.eq_ignore_ascii_case("DIRECT")
                            || g.now.eq_ignore_ascii_case("REJECT")
                            || g.now.eq_ignore_ascii_case("REJECT-DROP")
                        {
                            let safe_candidates = crate::engines::node_lock::filter_adoptable_nodes(&g.all);
                            if let Some(safe) = pick_best_compliant_node(&safe_candidates) {
                                let _ = crate::killswitch::close_all_live_claude_connections_on(ep).await;
                                crate::engines::node_lock::record_intentional_node_switch(&safe);
                                select_proxy_in_group(ep, "Claude-Fixed", &safe).await?;
                                let _ = crate::killswitch::close_all_live_claude_connections_except_node_on(ep, Some(&safe)).await;
                                quick_actions.push(format!("已将 Claude-Fixed 自动切回合规节点「{safe}」"));
                                quick_switched_node = Some(safe);
                            } else {
                                need_full_inject = true;
                            }
                        }

                        // 2) 若策略组不是 Selector 或存在任何规则/遥测/QUIC/进程/CF盾/dns.ipv6/Script.js 缺口，均走完整无损注入热重载
                        if !g.group_type.eq_ignore_ascii_case("Selector")
                            || audit.has_required_upgrade_gap()
                        {
                            need_full_inject = true;
                        }
                    } else {
                        need_full_inject = true;
                    }
                } else {
                    need_full_inject = true;
                }
            }
            if !need_full_inject && !quick_actions.is_empty() {
                message = quick_actions.join("；") + "，正在复测验收。";
            } else if let Some(ep) = ep_opt.as_ref() {
                // 无损更新全局 Script.js + 自动排雷损坏的订阅空脚本 + 直接注入生效配置 clash-verge.yaml 并热重载 Mihomo（0 手动步骤立即生效！）
                match apply_clash_rules_directly_and_reload_with_custom(
                    ep,
                    cfg.lock_cf_and_stripe_to_claude,
                    &cfg.custom_claude_domains,
                    &cfg.custom_reject_domains,
                    &[],
                    quick_switched_node.as_deref().or(cfg.locked_node_for_ip.as_deref()),
                )
                .await
                {
                    Ok(ok_msg) => {
                        message = if quick_actions.is_empty() {
                            ok_msg
                        } else {
                            format!("{}；{}", quick_actions.join("；"), ok_msg)
                        };
                    }
                    Err(err) => {
                        let script_path = clash_verge_config_dir()
                            .map(|d| d.join("profiles").join("Script.js").to_string_lossy().to_string())
                            .unwrap_or_else(|| "%APPDATA%\\io.github.clash-verge-rev.clash-verge-rev\\profiles\\Script.js".into());
                        let _ = write_clash_override_script_with_custom(
                            cfg.lock_cf_and_stripe_to_claude,
                            &cfg.custom_claude_domains,
                            &cfg.custom_reject_domains,
                        );
                        let _ = bring_clash_verge_to_front();
                        requires_manual_step = true;
                        message = format!(
                            "已写入全局覆写脚本（{script_path}），但自动热重载失败（{err}）。手动生效步骤：① 打开 Clash Verge → 左侧「订阅」；② 点击当前订阅右侧刷新/重载按钮（或右键当前订阅 → 编辑脚本确认有 return config;）；③ 返回此处点「重新实测」。"
                        );
                    }
                }
            } else {
                let backup_note = write_clash_override_script_with_custom(
                    cfg.lock_cf_and_stripe_to_claude,
                    &cfg.custom_claude_domains,
                    &cfg.custom_reject_domains,
                )?;
                let _ = bring_clash_verge_to_front();
                requires_manual_step = true;
                message = format!(
                    "{backup_note}。Clash Verge 当前未在线，请先启动 Clash Verge 后点击「重新实测」完成自动验收。"
                );
            }
        }
        "node_geo" => {
            if let Some(ep) = discover_endpoint().await {
                if let Ok(proxies) = fetch_proxies_raw(&ep).await {
                    if let Some(g) = extract_proxy_group(&proxies, "Claude-Fixed") {
                        // BUG-P1-15：排除当前已失败的 g.now，并优先按 pick_best_compliant_node 挑选最优合规备选节点
                        let others: Vec<String> = g
                            .all
                            .iter()
                            .filter(|n| {
                                n.as_str() != g.now.as_str()
                                    && !is_blocked_node_name(n)
                                    && !n.eq_ignore_ascii_case("DIRECT")
                                    && !n.eq_ignore_ascii_case("REJECT")
                            })
                            .cloned()
                            .collect();
                        if let Some(safe) = pick_best_compliant_node(&others) {
                            let _ = crate::killswitch::close_all_live_claude_connections_on(&ep).await;
                            sync_clash_selection_everywhere(&ep, &safe).await?;
                            let _ = crate::killswitch::close_all_live_claude_connections_except_node_on(&ep, Some(&safe)).await;
                            #[cfg(windows)]
                            {
                                let _ = tokio::task::spawn_blocking(|| {
                                    use std::os::windows::process::CommandExt;
                                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                                    let _ = crate::config::system_command("ipconfig")
                                        .creation_flags(CREATE_NO_WINDOW)
                                        .arg("/flushdns")
                                        .status();
                                })
                                .await;
                            }
                            crate::mihomo::reset_node_drift_history(&safe);
                            message = format!("已从「{}」切换至最优合规备选节点「{safe}」，并已掐断旧连接与刷新 DNS 缓存，正在重测出口 IP 与 Anthropic 可达性。", g.now);
                        } else {
                            requires_manual_step = true;
                            message = "Claude-Fixed 中未找到其他可用的非禁区备选节点，请在 Clash 订阅中补充白名单节点。".into();
                        }
                    } else {
                        requires_manual_step = true;
                        message = "请先完成「策略组与全家桶规则锁死」后再切换安全节点。".into();
                    }
                } else {
                    requires_manual_step = true;
                    message = "无法读取 Mihomo 节点列表，请确认 Clash Verge 已启动。".into();
                }
            } else {
                requires_manual_step = true;
                message = "未检测到 Clash Verge 运行，请先启动代理客户端。".into();
            }
        }
        "opt_exit_geo" => {
            // BUG-P1-15：补齐出口合规建议项处理分支（若存在 24h 漂移提醒则校准当前节点基线，否则引导切换更优节点）
            if let Some(ep) = discover_endpoint().await {
                let cur_node = crate::mihomo::fetch_proxy_group_now(&ep, "Claude-Fixed")
                    .await
                    .unwrap_or_default();
                if !cur_node.is_empty() && !is_blocked_node_name(&cur_node) {
                    crate::mihomo::reset_node_drift_history(&cur_node);
                    message = format!("已校准节点「{cur_node}」的 24h 出口漂移基线并完成复测；如需更换为 ISP 原生住宅节点请前往「节点流量」挑选。");
                } else {
                    requires_manual_step = true;
                    message = "请先前往「节点流量」页选择一个非禁区的 ISP 原生或稳定合规节点。".into();
                }
            } else {
                requires_manual_step = true;
                message = "未检测到 Clash Verge 在线，请先启动代理客户端。".into();
            }
        }
        "sys_ipv6" => {
            // P1-10：UAC 提权与 PowerShell 脚本移入 spawn_blocking，不阻塞 Tokio 异步调度线程
            let ipv6_res = tokio::task::spawn_blocking(|| {
                let had_ipv6_baseline = crate::rollback::has_ipv6_baseline();
                crate::rollback::capture_ipv6_baseline_if_needed();
                // 仅操作未停用的 Windows 物理网卡 IPv6 绑定（按 InterfaceIndex 逐卡容错，免疫中文名/特殊字符与单卡中断）+ DisabledComponents=0x21 + 禁 Teredo/6to4/ISATAP 隧道，不误伤虚拟网卡
                let res = crate::rollback::run_ps_elevated_checked(
                    "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' } | ForEach-Object { $idx = $_.InterfaceIndex; $b = (Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue | Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Select-Object -First 1); if ($b -and $b.Enabled) { Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue | Disable-NetAdapterBinding -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction SilentlyContinue } }; New-Item -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Force -ErrorAction SilentlyContinue | Out-Null; Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -Value 33 -Type DWord -Force -ErrorAction SilentlyContinue; & { $ErrorActionPreference = 'Continue'; netsh interface teredo set state disabled 2>&1 | Out-Null; netsh interface 6to4 set state disabled 2>&1 | Out-Null; netsh interface isatap set state disabled 2>&1 | Out-Null; $global:LASTEXITCODE = 0 }; Start-Sleep -Milliseconds 300",
                    "禁用物理网卡 IPv6 绑定与 Teredo/6to4/ISATAP 隧道",
                );
                if res.is_err() && !had_ipv6_baseline {
                    crate::rollback::clear_ipv6_baseline();
                }
                res
            })
            .await
            .map_err(|e| format!("IPv6 禁用调度异常: {e}"))?;
            match ipv6_res {
                Ok(_) => {
                    message = "已禁用 Windows 物理网卡 ms_tcpip6 绑定与 Teredo/6to4/ISATAP 隧道，并写入 DisabledComponents=0x21（可随时在「系统设置 → 清理恢复」一键撤回）。".into();
                }
                Err(err) => {
                    requires_manual_step = true;
                    message = err;
                }
            }
        }
        "sys_location" => {
            // 仅关闭 Windows 定位权限与 lfsvc 服务，绝不碰 Clash 与 Claude 目录
            message = tokio::task::spawn_blocking(fix_windows_location_privacy)
                .await
                .map_err(|e| format!("定位隐私修复调度异常: {e}"))??;
        }
        "opt_boot" => {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = crate::config::system_command("cmd")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args(["/C", "start", "", "ms-settings:startupapps"])
                    .spawn();
            }
            requires_manual_step = true;
            message = "已打开 Windows「启动应用」管理页，请手动关闭 Claude 自启（我们绝不擅自删除你的启动项），关闭后点「重新实测」即复扫变绿。".into();
        }
        "opt_ntp" => {
            #[cfg(windows)]
            let ntp_res = tokio::task::spawn_blocking(|| {
                crate::rollback::run_ps_elevated_checked(
                    NTP_RESYNC_PS_SCRIPT,
                    "同步 Windows 系统时间",
                )
            })
            .await
            .map_err(|e| format!("时间同步调度异常: {e}"))?;
            #[cfg(not(windows))]
            let ntp_res: Result<(), String> = Ok(());
            match ntp_res {
                Ok(_) => {
                    message =
                        "已触发 Windows 时间服务 w32tm /resync /force 同步，正在重测 UTC 偏差。"
                            .into();
                }
                Err(err) => {
                    requires_manual_step = true;
                    message = format!(
                        "时间同步未完成（{err}），请在 Windows「日期和时间」手动点击「立即同步」。"
                    );
                }
            }
        }
        "opt_fw" => {
            let res = tokio::task::spawn_blocking(crate::killswitch::install_firewall_helper_task)
                .await
                .map_err(|e| format!("防火墙守护安装线程异常: {e}"))?;
            match res {
                Ok(ok_msg) => {
                    if !crate::rollback::is_current_process_elevated() {
                        requires_manual_step = true;
                    }
                    message = ok_msg;
                }
                Err(err) => {
                    requires_manual_step = true;
                    message = err;
                }
            }
        }
        "opt_webrtc" => {
            message = tokio::task::spawn_blocking(fix_browser_webrtc_policy)
                .await
                .map_err(|e| format!("WebRTC 策略修复调度异常: {e}"))??;
        }
        "opt_tz" => {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = crate::config::system_command("cmd")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args(["/C", "start", "", "ms-settings:dateandtime"])
                    .spawn();
            }
            requires_manual_step = true;
            message = "已打开 Windows「日期和时间」设置页，我们绝不擅自改动你的系统时钟，请按需调整后点「重新实测」。".into();
        }
        "opt_browser_ext" => {
            requires_manual_step = true;
            message = "我们绝不擅自删除你的浏览器插件，请在浏览器扩展管理中确认未对 claude.ai 单独配置与当前 Clash 本地代理冲突的分流端口。".into();
        }
        "node_tun" => {
            // TUN-01 零重启快路径：若当前 Mihomo TUN 与虚拟网卡已在线，仅因原订阅携带公网 route-exclude-address 或 strict-route:false 未过检，
            // 直接写入覆写硬化规则并热重载 Mihomo（无需重启 Clash Verge，不打断现有正常代理会话）！
            let already_tun_online = match discover_endpoint().await {
                Some(ep) => fetch_configs(&ep).await.map(|c| c.tun_enable).unwrap_or(false),
                None => false,
            } && tokio::task::spawn_blocking(inspect_wintun_adapter)
                .await
                .ok()
                .flatten()
                .is_some();
            if already_tun_online {
                match apply_fake_ip_dns_and_reload_with_options(cfg.lock_cf_and_stripe_to_claude)
                    .await
                {
                    Ok(_) => {
                        message = "已完成 Clash TUN 路由硬化（锁定 strict-route: true、清洗公网 route-exclude-address 并补齐 dns-hijack），Mihomo 已平滑热重载生效。".into();
                    }
                    Err(err) => {
                        requires_manual_step = true;
                        message = format!("热重载硬化 Clash TUN 路由配置失败: {err}");
                    }
                }
            } else {
            // 1. 先检查并按需协助安装/拉起 Clash Verge TUN 系统服务（clash_verge_service）
            let svc_ready = tokio::task::spawn_blocking(ensure_clash_verge_service_ready)
                .await
                .unwrap_or_else(|_| Err("检查 Clash Verge 服务状态失败".into()));
            match svc_ready {
                Err(err_msg) => {
                    let _ = bring_clash_verge_to_front();
                    requires_manual_step = true;
                    message = err_msg;
                }
                Ok(svc_installed_now) => {
                    // 2. 重启前先快照当前 Claude-Fixed 选中的合规节点，避免重启后脱组/换节点
                    let prev_node = snapshot_current_claude_node().await;
                    // 3. 自动先关闭系统代理（enable_system_proxy: false + 清 WinINET ProxyEnable=0），再写 enable_tun_mode: true
                    let _ = sync_clash_verge_tun_yaml(true);
                    let online = restart_clash_and_wait_online(true).await;
                    if online {
                        // 4. 重启上线后自动把 GLOBAL 与策略组锁回 Claude-Fixed 及原合规节点
                        let relock_note =
                            ensure_claude_group_locked_after_restart(prev_node.as_deref()).await;
                        let tun_live = match discover_endpoint().await {
                            Some(ep) => fetch_configs(&ep).await.map(|c| c.tun_enable).unwrap_or(false),
                            None => false,
                        };
                        let adapter_live = tokio::task::spawn_blocking(inspect_wintun_adapter)
                            .await
                            .ok()
                            .flatten()
                            .is_some();
                        if tun_live && adapter_live {
                            let svc_prefix = if svc_installed_now {
                                "已协助安装并启动 Clash TUN 系统服务、"
                            } else {
                                ""
                            };
                            message = format!(
                                "{svc_prefix}已自动关闭系统代理并开启 Clash 虚拟网卡 (TUN)，首页开关/内核/网卡三端同步生效{relock_note}。"
                            );
                        } else {
                            let _ = bring_clash_verge_to_front();
                            requires_manual_step = true;
                            message = "已重启 Clash Verge，但系统未检测到在线虚拟网卡（可能未完成 Clash Verge 服务模式授权）。请在 Clash Verge「设置 → 服务模式」确认已安装运行后再开启虚拟网卡。".into();
                        }
                    } else {
                        let _ = bring_clash_verge_to_front();
                        requires_manual_step = true;
                        message = "已写入 verge.yaml（关系统代理 + 开 TUN），但自动重启 Clash Verge 超时，请手动打开 Clash Verge 确认「虚拟网卡模式 (TUN)」已开启。".into();
                    }
                }
            }
            }
        }
        "node_proxy" => {
            // 优先先写入持久化配置再启动 / 重启 Clash Verge，并轮询等待直至 Mihomo 与本地端口就绪
            let mut online = wait_clash_online_brief(500).await;
            if !online {
                let launched = bring_clash_verge_to_front();
                if launched {
                    online = wait_clash_online_brief(6000).await;
                }
                if !online {
                    online = restart_clash_and_wait_online(false).await;
                }
            }
            if online {
                let relock_note = ensure_claude_group_locked_after_restart(None).await;
                message = format!(
                    "已成功启动 / 重启 Clash Verge，Mihomo 命名管道与本地代理端口已就绪{relock_note}。"
                );
            } else {
                let port = resolve_active_mixed_port().await;
                requires_manual_step = true;
                message = format!(
                    "已尝试启动 / 重启 Clash Verge，但未检测到 Mihomo 在线或 {port} 端口就绪，请检查 Clash Verge 安装状态或关闭冲突代理端口。"
                );
            }
        }
        "node_dns" => {
            // BUG-P0-11 + E3：真正写入 Fake-IP DNS 配置（含 dns.ipv6:false 与 fallback/fake-ip-filter 兜底）至 clash-verge.yaml 与 Script.js 并热重载 Mihomo + 刷新本地 DNS 缓存
            match apply_fake_ip_dns_and_reload_with_options(cfg.lock_cf_and_stripe_to_claude).await {
                Ok(ok_msg) => {
                    message = ok_msg;
                }
                Err(err) => {
                    let _ = bring_clash_verge_to_front();
                    requires_manual_step = true;
                    message = format!(
                        "自动写入 Fake-IP DNS 失败（{err}）。请确认 Clash Verge 在线并已开启虚拟网卡模式，或在 Clash 设置中开启 Fake-IP 后点击「重新实测」。"
                    );
                }
            }
        }
        _ => {
            requires_manual_step = true;
            message = "已刷新该项探测状态。".into();
        }
    }

    let bundle = run_all_preflight_checks(cfg, bg_claude_procs).await;
    let rechecked_item = bundle.report.items.iter().find(|i| i.id == item_id);
    let item_ok = rechecked_item
        .map(|i| i.status == CheckStatus::Ok)
        .unwrap_or(false);

    // 联动防断流守门：若刚执行完 Clash 配置类修复（node_group / node_dns），复测却出现 Clash 在线但出口 IP 探测失败，主动告警并指引一键网络急救
    let mut final_message = if !item_ok && !requires_manual_step {
        format_post_fix_recheck_failure_message(item_id, &message, rechecked_item)
    } else {
        message
    };
    if matches!(item_id, "node_group" | "node_dns")
        && bundle.snapshot.clash_online
        && (bundle.snapshot.exit_ip_masked == "探测失败"
            || bundle.report.items.iter().any(|i| {
                i.id == "node_geo"
                    && i.status == CheckStatus::Fail
                    && (i.summary.contains("探测失败")
                        || i.summary.contains("超时或失败")
                        || i.summary.contains("不可达"))
            }))
    {
        crate::logger::log_event(
            "WARN",
            "preflight",
            "post_fix_connectivity_drop",
            None,
            format!("执行 {item_id} 修复后检测到出口探测失败（ip={}），建议检查 DNS 死锁或执行一键网络急救", bundle.snapshot.exit_ip_masked),
            Some(serde_json::json!({ "itemId": item_id, "maskedIp": bundle.snapshot.exit_ip_masked })),
        );
        final_message.push_str(" 注意：热重载后检测到出口探测异常，请检查节点连通性或点击「系统设置 → 清理恢复 → 一键网络急救」自愈。");
    }

    crate::logger::log_event(
        if item_ok { "INFO" } else { "WARN" },
        "preflight",
        "fix_item",
        Some(started.elapsed().as_millis() as u64),
        format!("单项修复 item={item_id} ok={item_ok} msg={final_message}"),
        Some(serde_json::json!({
            "itemId": item_id,
            "ok": item_ok,
            "requiresManual": !item_ok && requires_manual_step
        })),
    );

    Ok(FixResult {
        item_id: item_id.into(),
        // 严格以二次复测真实结果 item_ok 为准，严禁自动项未通过仍报假成功
        success: item_ok,
        requires_manual_step: !item_ok && requires_manual_step,
        message: final_message,
        report: bundle.report,
        snapshot: bundle.snapshot,
    })
}

/// 一键顺序修复所有可自动处理的必须项，精准停在首个需手动/引导确认项
/// 单次重启合并策略：
/// - 若 Clash 离线 (node_proxy) 或 TUN 未开 (node_tun)，把所有持久化配置（verge.yaml 的 enable_tun_mode:true + Script.js + 空脚本排雷）先一次性落盘，
///   放在最前面仅启动/平滑重启 Clash Verge 一次（两个都有也只重启 1 次！），上线后三端（Clash 首页开关 / Mihomo / Wintun 网卡）同步到位；
/// - 若 Clash 与 TUN 均已正常，则绝不无故重启 Clash，直接走无感 API 热重载修复策略组、漂移基准与其他必须项。
pub async fn execute_one_click_fix_all(
    cfg: &AppConfig,
    bg_claude_procs: u32,
) -> Result<BatchFixResult, String> {
    let started = std::time::Instant::now();
    let mut current_bundle = run_all_preflight_checks(cfg, bg_claude_procs).await;
    let mut fixed_ids = Vec::new();

    let proxy_failed = current_bundle
        .report
        .items
        .iter()
        .any(|i| i.id == "node_proxy" && i.status != CheckStatus::Ok);
    let tun_failed = current_bundle
        .report
        .items
        .iter()
        .any(|i| i.id == "node_tun" && i.status != CheckStatus::Ok);
    let group_failed_init = current_bundle
        .report
        .items
        .iter()
        .any(|i| i.id == "node_group" && i.status != CheckStatus::Ok);

    let proxy_port_conflict = current_bundle.report.items.iter().any(|i| {
        i.id == "node_proxy"
            && i.status != CheckStatus::Ok
            && (i.summary.contains("占用")
                || i.summary.contains("冲突代理端口")
                || i.summary.contains("争夺路由"))
    });

    // 1. 合并单次重启前置门禁：
    //    - P1-4：若 Clash 原本离线 (proxy_failed)，严禁因为 probe_tun_adapter(None) 必然报 Fail 就预先改写 verge.yaml 强开 TUN 并关系统代理；
    //      先干净拉起 Clash 上线并复测，仅当 Clash 已在线且 TUN 确实未开时才执行 TUN 开启与平滑重启。
    let mut attempted_ids: Vec<String> = Vec::new();
    if !proxy_port_conflict && (proxy_failed || tun_failed) {
        let mut can_enable_tun = !proxy_failed && tun_failed;
        if can_enable_tun {
            let svc_ok = tokio::task::spawn_blocking(ensure_clash_verge_service_ready)
                .await
                .unwrap_or_else(|_| Err("检查 Clash Verge 服务状态失败".into()));
            if svc_ok.is_err() {
                can_enable_tun = false;
            }
        }
        let prev_node = snapshot_current_claude_node().await;
        if can_enable_tun {
            let _ = sync_clash_verge_tun_yaml(true);
        }
        if group_failed_init {
            let _ = write_clash_override_script_with_custom(
                cfg.lock_cf_and_stripe_to_claude,
                &cfg.custom_claude_domains,
                &cfg.custom_reject_domains,
            );
            if let Some(dir) = clash_verge_config_dir() {
                let _ = repair_broken_active_profile_script(&dir);
            }
        }
        let online = if proxy_failed {
            // Clash 原本离线：直接启动（不篡改用户现有 TUN/系统代理偏好）
            if bring_clash_verge_to_front() && wait_clash_online_brief(6500).await {
                tokio::time::sleep(Duration::from_millis(700)).await;
                true
            } else {
                restart_clash_and_wait_online(false).await
            }
        } else if can_enable_tun {
            // Clash 在线但 TUN 未开：平滑重启一次加载 verge.yaml 使界面开关与内核同步亮蓝（同时关闭系统代理防双开）
            restart_clash_and_wait_online(true).await
        } else {
            true
        };

        if online {
            // 重启上线后自动把 GLOBAL 与策略组锁回 Claude-Fixed 及重启前的合规节点
            let _ = ensure_claude_group_locked_after_restart(prev_node.as_deref()).await;
            current_bundle = run_all_preflight_checks(cfg, bg_claude_procs).await;
            if proxy_failed {
                attempted_ids.push("node_proxy".to_string());
                // 若刚才仅拉起 Clash 后发现该实例确实未开 TUN 且服务就绪，则热补一次 TUN 开启（不再遗留一轮修不完）
                let still_tun_failed = current_bundle
                    .report
                    .items
                    .iter()
                    .any(|i| i.id == "node_tun" && i.status != CheckStatus::Ok);
                if still_tun_failed {
                    if let Ok(res) = execute_fix_item("node_tun", cfg, bg_claude_procs).await {
                        if res.success {
                            attempted_ids.push("node_tun".to_string());
                            current_bundle = run_all_preflight_checks(cfg, bg_claude_procs).await;
                        }
                    }
                }
            } else if tun_failed {
                attempted_ids.push("node_tun".to_string());
            }
            if group_failed_init {
                attempted_ids.push("node_group".to_string());
            }
        }
    }

    // 2. 第二顺位：若策略组与规则仍未通过（例如 GLOBAL 脱组 / Direct 模式 / 未热重载），无感 API 立即修好（不重启 Clash）
    let group_failed = current_bundle
        .report
        .items
        .iter()
        .any(|i| i.id == "node_group" && i.status != CheckStatus::Ok);
    if group_failed {
        if let Ok(res) = execute_fix_item("node_group", cfg, bg_claude_procs).await {
            if res.success {
                if !attempted_ids.iter().any(|x| x == "node_group") {
                    attempted_ids.push("node_group".to_string());
                }
                current_bundle = run_all_preflight_checks(cfg, bg_claude_procs).await;
            }
        }
    }

    // 3. 第三顺位：其余必须项有序自动修复（漂移 Warn 默认重置基准 + 系统环境 + Claude 隐私/污染清理）
    let current_node_name = current_bundle.snapshot.current_node.clone();
    for item in current_bundle
        .report
        .items
        .iter()
        .filter(|i| i.part == CheckPart::Must && i.status != CheckStatus::Ok)
    {
        match item.id.as_str() {
            "node_dns" => {
                if apply_fake_ip_dns_and_reload_with_options(cfg.lock_cf_and_stripe_to_claude)
                    .await
                    .is_ok()
                {
                    attempted_ids.push("node_dns".to_string());
                }
            }
            "node_geo" => {
                // 仅漂移风险提示 (Warn) 时按默认选项重置当前节点漂移基准并复测；
                // 真不可用 (Fail：禁区/CF 403/离线/高危黑名单) 绝不擅自跨洲乱切，保留给用户点备用项去「节点流量」更换
                if item.status == CheckStatus::Warn && !current_node_name.is_empty() {
                    crate::mihomo::reset_node_drift_history(&current_node_name);
                    attempted_ids.push("node_geo".to_string());
                }
            }
            "claude_tel" => {
                if tokio::task::spawn_blocking(fix_claude_privacy_and_telemetry)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some()
                {
                    attempted_ids.push("claude_tel".to_string());
                }
            }
            "claude_endpoint" => {
                if tokio::task::spawn_blocking(|| {
                    let cli_dir = crate::config::resolve_claude_cli_dir();
                    crate::account_audit::restore_claude_official_endpoint(cli_dir.as_deref(), true)
                })
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_some()
                {
                    attempted_ids.push("claude_endpoint".to_string());
                }
            }
            "sys_env" => {
                let active_port = resolve_active_mixed_port().await;
                if tokio::task::spawn_blocking(move || fix_system_proxy_and_env(active_port))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some()
                {
                    attempted_ids.push("sys_env".to_string());
                }
            }
            // claude_ban / claude_acct（涉及本地目录清理，必须弹出透明分项清单由用户勾选确认，绝不静默删文件）、sys_ipv6/sys_location（需 UAC）保留引导用户单独确认
            _ => {}
        }
    }

    // P1-11：fixed_ids 严格以最终 after 复测结果中真实变为 CheckStatus::Ok 的项为准，杜绝“执行无报错但实际仍失败”的假成功
    let after = run_all_preflight_checks(cfg, bg_claude_procs).await;
    for id in attempted_ids {
        let now_ok = after
            .report
            .items
            .iter()
            .any(|i| i.id == id && i.status == CheckStatus::Ok);
        if now_ok && !fixed_ids.iter().any(|x| x == &id) {
            fixed_ids.push(id);
        }
    }
    let first_remaining = after
        .report
        .items
        .iter()
        .find(|i| i.part == CheckPart::Must && i.status != CheckStatus::Ok);

    let skipped_manual_id = first_remaining.map(|i| i.id.clone());
    let summary = match first_remaining {
        Some(rem) => format!(
            "已完成 {} 项自动处理；已自动聚焦至「{}」，请按右侧指引操作后点击重新实测。",
            fixed_ids.len(),
            rem.title
        ),
        None => format!(
            "全部 {} 项必须门禁已通过真实探针验收，现可点击「安全启动 Claude」！",
            after.snapshot.must_total
        ),
    };

    crate::logger::log_event(
        "INFO",
        "preflight",
        "one_click_fix_all",
        Some(started.elapsed().as_millis() as u64),
        &summary,
        Some(serde_json::json!({
            "fixedIds": fixed_ids,
            "skippedManualId": skipped_manual_id
        })),
    );

    Ok(BatchFixResult {
        fixed_ids,
        skipped_manual_id,
        summary,
        report: after.report,
        snapshot: after.snapshot,
    })
}

fn fix_claude_privacy_and_telemetry() -> Result<(), String> {
    let cli_dir = crate::config::resolve_claude_cli_dir()
        .ok_or_else(|| "无法定位 Claude Code CLI 配置目录（CLAUDE_CONFIG_DIR / ~/.claude）".to_string())?;
    let _ = crate::account_audit::apply_claude_privacy_env_fix(&cli_dir)?;
    let _ = crate::account_audit::clean_claude_telemetry_dir(&cli_dir)?;
    Ok(())
}

/// 与 clash-scripts/claude-verge-override.js 保持 100% 一致的默认分流规则（Claude 安全规则永远绝对第一顺位，随后并入 AGY 与 Google 全系）
const FD_CLAUDE_FIXED_RULES: &[&str] = &[
    // 【第 1 优先级 · Claude 绝对安全层】ND-01 精准禁用 Claude 主站/API、KYC 与客户端进程的 QUIC (UDP 443)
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
    // 可选增强域 QUIC (UDP 443) 禁用（随 lock_cf_and_stripe_to_claude 同步启用/移除）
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
    // 第 3 层防回传（P2-1）：精准限定仅拦截 Claude 关联进程的第三方遥测域（绝不全局误伤浏览器 Sentry/Datadog/Intercom，亦不拦 statsig.anthropic.com）
    "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,datadoghq.eu),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigapi.net),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsig.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,statsigcdn.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,featureassets.org),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,prodregistryv2.org),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercom.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,intercomcdn.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,segment.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,api.segment.com),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,Claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,claude.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,chrome-native-host.exe)),REJECT",
    "AND,((DOMAIN-SUFFIX,honeycomb.io),(PROCESS-NAME,cowork-svc.exe)),REJECT",
    // Claude 官方全家桶 & KYC 核验域强制锁死 Claude-Fixed
    "DOMAIN-SUFFIX,anthropic.com,Claude-Fixed",
    "DOMAIN-SUFFIX,anthropic.ai,Claude-Fixed",
    "DOMAIN-SUFFIX,claude.ai,Claude-Fixed",
    "DOMAIN-SUFFIX,claude.com,Claude-Fixed",
    "DOMAIN-SUFFIX,claudeusercontent.com,Claude-Fixed",
    "DOMAIN-SUFFIX,anthropic.org,Claude-Fixed",
    "DOMAIN-SUFFIX,clau.de,Claude-Fixed",
    "DOMAIN-SUFFIX,claude.gg,Claude-Fixed",
    "DOMAIN-SUFFIX,servd-anthropic-website.b-cdn.net,Claude-Fixed",
    "DOMAIN-SUFFIX,withpersona.com,Claude-Fixed",
    "DOMAIN-SUFFIX,persona.co,Claude-Fixed",
    // Cloudflare / hCaptcha 人机盾、Stripe 支付 & Google/Apple OAuth 登录同源（默认包含，受守卫配置 lock_cf_and_stripe_to_claude 控制）
    "DOMAIN-SUFFIX,challenges.cloudflare.com,Claude-Fixed",
    "DOMAIN-SUFFIX,hcaptcha.com,Claude-Fixed",
    "DOMAIN-SUFFIX,hcaptcha.net,Claude-Fixed",
    "DOMAIN-SUFFIX,stripe.com,Claude-Fixed",
    "DOMAIN-SUFFIX,stripe.network,Claude-Fixed",
    "DOMAIN-SUFFIX,stripecdn.com,Claude-Fixed",
    "DOMAIN-SUFFIX,link.com,Claude-Fixed",
    "DOMAIN-SUFFIX,accounts.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,oauth2.googleapis.com,Claude-Fixed",
    "DOMAIN-SUFFIX,appleid.apple.com,Claude-Fixed",
    // 出口 IP 合规监测域名
    "DOMAIN-SUFFIX,ip-api.com,Claude-Fixed",
    "DOMAIN-SUFFIX,ipapi.is,Claude-Fixed",
    "DOMAIN-SUFFIX,ipinfo.io,Claude-Fixed",
    // Anthropic 官方直属 ASN IP 段兜底（反制浏览器开启 DoH + Cloudflare TLS ECH 剥离域名穿透 Sniffer）
    "IP-CIDR,160.79.104.0/23,Claude-Fixed,no-resolve",
    "IP-CIDR6,2607:6bc0::/48,Claude-Fixed,no-resolve",
    // 企业 SSO (WorkOS) & 公共 WebRTC STUN 端口强制锁入 Claude-Fixed（防掉入下方 DIRECT 暴露真实本地公网 IP，且兼容 Persona KYC 视频核验）
    "DOMAIN-SUFFIX,workos.com,Claude-Fixed",
    "DOMAIN-SUFFIX,authkit.app,Claude-Fixed",
    "AND,((NETWORK,UDP),(DST-PORT,3478)),Claude-Fixed",
    "AND,((NETWORK,UDP),(DST-PORT,5349)),Claude-Fixed",
    "AND,((NETWORK,UDP),(DST-PORT,19302)),Claude-Fixed",
    // 本机回环保护（置于所有进程级兜底之前，防止 Claude/MCP/OAuth 本地回调与 AGY 本地 LSP IPC 被进程规则误代理）
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    // Claude 进程级兜底（补齐官方 Chrome 桥接宿主与 Cowork 后台服务，刻意不锁 node.exe，亦不锁本工具自身以免 TUN 劫持本机直连/IPv6/UDP 123 对时探针）
    "PROCESS-NAME,Claude.exe,Claude-Fixed",
    "PROCESS-NAME,claude.exe,Claude-Fixed",
    "PROCESS-NAME,chrome-native-host.exe,Claude-Fixed",
    "PROCESS-NAME,cowork-svc.exe,Claude-Fixed",
    // 【第 2 优先级 · AGY 精准遥测拦截】严格仅限 AGY 进程，不误伤 Claude 与浏览器正常 Google 服务
    "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT",
    "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,antigravity.exe)),REJECT",
    "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,agy.exe)),REJECT",
    "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,language_server.exe)),REJECT",
    "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
    "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,Antigravity.exe)),REJECT",
    "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,antigravity.exe)),REJECT",
    "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,agy.exe)),REJECT",
    "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,language_server.exe)),REJECT",
    "AND,((DOMAIN,csp.withgoogle.com),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
    "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT",
    "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,antigravity.exe)),REJECT",
    "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,agy.exe)),REJECT",
    "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,language_server.exe)),REJECT",
    "AND,((DOMAIN,businessaicode.googleapis.com),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
    // 【第 3 优先级 · Google 防漏直连覆写 + AGY / Google AI + Google 全系 & YouTube & 开发者云生态】统一并入 Claude-Fixed
    "DOMAIN-SUFFIX,mtalk.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,dl.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,dl.l.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,lens.l.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,stun.l.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,services.googleapis.cn,Claude-Fixed",
    "DOMAIN-SUFFIX,googletraveladservices.com,Claude-Fixed",
    "DOMAIN-SUFFIX,antigravity.google,Claude-Fixed",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com,Claude-Fixed",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,Claude-Fixed",
    "DOMAIN-SUFFIX,aistudio.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gemini.google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,ai.google.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,ai.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,deepmind.google,Claude-Fixed",
    "DOMAIN-SUFFIX,deepmind.com,Claude-Fixed",
    "DOMAIN-SUFFIX,google.com,Claude-Fixed",
    "DOMAIN-SUFFIX,google.com.hk,Claude-Fixed",
    "DOMAIN-SUFFIX,google.co.jp,Claude-Fixed",
    "DOMAIN-SUFFIX,google.co.uk,Claude-Fixed",
    "DOMAIN-SUFFIX,googleapis.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gstatic.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gstatic.cn,Claude-Fixed",
    "DOMAIN-SUFFIX,googleusercontent.com,Claude-Fixed",
    "DOMAIN-SUFFIX,ggpht.com,Claude-Fixed",
    "DOMAIN-SUFFIX,ggpht.cn,Claude-Fixed",
    "DOMAIN-SUFFIX,goog,Claude-Fixed",
    "DOMAIN-SUFFIX,withgoogle.com,Claude-Fixed",
    "DOMAIN-SUFFIX,g.cn,Claude-Fixed",
    "DOMAIN-SUFFIX,g.co,Claude-Fixed",
    "DOMAIN-SUFFIX,goo.gl,Claude-Fixed",
    "DOMAIN-SUFFIX,1e100.net,Claude-Fixed",
    "DOMAIN-SUFFIX,265.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt0.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt1.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt2.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt3.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt5.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt6.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt9.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gvt10.com,Claude-Fixed",
    "DOMAIN-SUFFIX,gmail.com,Claude-Fixed",
    "DOMAIN-SUFFIX,googlemail.com,Claude-Fixed",
    "DOMAIN-SUFFIX,youtube.com,Claude-Fixed",
    "DOMAIN-SUFFIX,youtu.be,Claude-Fixed",
    "DOMAIN-SUFFIX,ytimg.com,Claude-Fixed",
    "DOMAIN-SUFFIX,googlevideo.com,Claude-Fixed",
    "DOMAIN-SUFFIX,chrome.com,Claude-Fixed",
    "DOMAIN-SUFFIX,chromium.org,Claude-Fixed",
    "DOMAIN-SUFFIX,android.com,Claude-Fixed",
    "DOMAIN-SUFFIX,recaptcha.net,Claude-Fixed",
    "DOMAIN-SUFFIX,blogger.com,Claude-Fixed",
    "DOMAIN-SUFFIX,blogspot.com,Claude-Fixed",
    "DOMAIN-SUFFIX,google.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,web.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,web.app,Claude-Fixed",
    "DOMAIN-SUFFIX,run.app,Claude-Fixed",
    "DOMAIN-SUFFIX,go.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,dart.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,flutter.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,pub.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,pkg.dev,Claude-Fixed",
    "DOMAIN-SUFFIX,gcr.io,Claude-Fixed",
    "DOMAIN-SUFFIX,firebase.com,Claude-Fixed",
    "DOMAIN-SUFFIX,firebaseapp.com,Claude-Fixed",
    "DOMAIN-SUFFIX,firebaseio.com,Claude-Fixed",
    "DOMAIN-SUFFIX,cloudfunctions.net,Claude-Fixed",
    "DOMAIN-SUFFIX,kaggle.com,Claude-Fixed",
    // 【第 4 优先级 · AGY 进程兜底】（本机回环已在 Claude 进程规则前放行，防止 AGY 本地 LSP IPC 被误代理）
    "PROCESS-NAME,Antigravity.exe,Claude-Fixed",
    "PROCESS-NAME,antigravity.exe,Claude-Fixed",
    "PROCESS-NAME,agy.exe,Claude-Fixed",
    "PROCESS-NAME,language_server.exe,Claude-Fixed",
    "PROCESS-NAME,language_server_windows_x64.exe,Claude-Fixed",
];

/// 按守卫配置动态生成唯一真源分流规则列表（与 clash-scripts/claude-verge-override.js 100% 同步）
pub fn build_claude_fixed_rules(lock_cf_and_stripe: bool) -> Vec<String> {
    build_claude_fixed_rules_with_custom(lock_cf_and_stripe, &[], &[])
}

/// ND-01 + ND-05：生成完整分流规则（默认不含 GEOSITE，确保无 geosite.dat 机器零报错）
pub fn build_claude_fixed_rules_with_custom(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
) -> Vec<String> {
    build_claude_fixed_rules_full(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        false,
    )
}

/// 完整版分流规则生成器：
/// - 优先级铁律：Claude 核心安全策略永远置顶第一顺位；
/// - 紧随其后：AGY 精准进程遥测拦截 → Google 防漏直连 / AGY & Google AI / Google 全系 & YouTube & 开发者云 → 本机回环放行 → AGY 进程兜底；
/// - `include_google_geosite` 仅当检测到本地存在 `geosite.dat` 时开启，在最末追加 `GEOSITE,google` / `GEOSITE,youtube` 兜底冷门子域
pub fn build_claude_fixed_rules_full(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    include_google_geosite: bool,
) -> Vec<String> {
    let mut rules = Vec::with_capacity(
        FD_CLAUDE_FIXED_RULES.len() + custom_claude_domains.len() + custom_reject_domains.len() + 4,
    );
    let mut seen = std::collections::HashSet::<String>::new();
    let mut push_unique = |rule: String| {
        if seen.insert(rule.clone()) {
            rules.push(rule);
        }
    };
    // 1. Claude 绝对安全层（QUIC 禁用 + 遥测防回传 + 核心全家桶/KYC + 可选 CF/Stripe/OAuth + 出口监测 + Claude 进程）
    for &r in QUIC_REJECT_RULES {
        push_unique(r.to_string());
    }
    if lock_cf_and_stripe {
        for &r in CF_STRIPE_OPTIONAL_QUIC_REJECT_RULES {
            push_unique(r.to_string());
        }
    }
    for d in custom_claude_domains {
        if let Ok(norm) = crate::mihomo::normalize_and_validate_custom_domain(d, "claude_fixed") {
            push_unique(format!(
                "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{norm})),REJECT"
            ));
        }
    }
    for &d in TELEMETRY_REJECT_DOMAINS {
        for proc_name in [
            "Claude.exe",
            "claude.exe",
            "chrome-native-host.exe",
            "cowork-svc.exe",
        ] {
            push_unique(format!(
                "AND,((DOMAIN-SUFFIX,{d}),(PROCESS-NAME,{proc_name})),REJECT"
            ));
        }
    }
    for d in custom_reject_domains {
        if let Ok(norm) = crate::mihomo::normalize_and_validate_custom_domain(d, "reject") {
            push_unique(format!("DOMAIN-SUFFIX,{norm},REJECT"));
        }
    }
    for &d in CLAUDE_CORE_DOMAINS {
        push_unique(format!("DOMAIN-SUFFIX,{d},Claude-Fixed"));
    }
    for d in custom_claude_domains {
        if let Ok(norm) = crate::mihomo::normalize_and_validate_custom_domain(d, "claude_fixed") {
            push_unique(format!("DOMAIN-SUFFIX,{norm},Claude-Fixed"));
        }
    }
    if lock_cf_and_stripe {
        for &d in CF_STRIPE_OPTIONAL_DOMAINS {
            push_unique(format!("DOMAIN-SUFFIX,{d},Claude-Fixed"));
        }
    }
    for &d in EXIT_PROBE_DOMAINS {
        push_unique(format!("DOMAIN-SUFFIX,{d},Claude-Fixed"));
    }
    // TUN-01：Anthropic 官方直属 ASN IP 段 + 企业 SSO + 公共 WebRTC STUN 端口锁入 Claude-Fixed（与 claude-verge-override.js 1:1 对齐）
    push_unique("IP-CIDR,160.79.104.0/23,Claude-Fixed,no-resolve".into());
    push_unique("IP-CIDR6,2607:6bc0::/48,Claude-Fixed,no-resolve".into());
    push_unique("DOMAIN-SUFFIX,workos.com,Claude-Fixed".into());
    push_unique("DOMAIN-SUFFIX,authkit.app,Claude-Fixed".into());
    push_unique("AND,((NETWORK,UDP),(DST-PORT,3478)),Claude-Fixed".into());
    push_unique("AND,((NETWORK,UDP),(DST-PORT,5349)),Claude-Fixed".into());
    push_unique("AND,((NETWORK,UDP),(DST-PORT,19302)),Claude-Fixed".into());
    // 本机回环保护（置于全部进程级兜底之前，保障 Claude/MCP/OAuth 本地回调与 AGY 本地 LSP IPC 直连不绕代理）
    push_unique("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".into());
    push_unique("IP-CIDR6,::1/128,DIRECT,no-resolve".into());
    for proc_name in [
        "Claude.exe",
        "claude.exe",
        "chrome-native-host.exe",
        "cowork-svc.exe",
    ] {
        push_unique(format!("PROCESS-NAME,{proc_name},Claude-Fixed"));
    }
    // 2. AGY 精准进程遥测拦截（严格限定 AGY 进程，不误伤 Claude 与正常 Google 服务）
    for &dom in AGY_TELEMETRY_DOMAINS {
        for &proc_name in AGY_PROCESS_NAMES {
            push_unique(format!(
                "AND,((DOMAIN,{dom}),(PROCESS-NAME,{proc_name})),REJECT"
            ));
        }
    }
    // 3. Google 防漏直连覆写 + AGY / Google AI 核心域 + Google 全系 & YouTube & 云/开发者生态
    for &d in GOOGLE_ANTI_DIRECT_DOMAINS
        .iter()
        .chain(AGY_GOOGLE_AI_DOMAINS.iter())
        .chain(GOOGLE_ECOSYSTEM_DOMAINS.iter())
        .chain(GOOGLE_CLOUD_DEV_DOMAINS.iter())
    {
        push_unique(format!("DOMAIN-SUFFIX,{d},Claude-Fixed"));
    }
    // 4. AGY 进程兜底（本机回环已前置放行）
    for &proc_name in AGY_PROCESS_NAMES {
        push_unique(format!("PROCESS-NAME,{proc_name},Claude-Fixed"));
    }
    // 5. 仅在本地存在 geosite.dat 时追加 GEOSITE 兜底冷门 Google/YouTube 子域（防缺文件机器热重载报错）
    if include_google_geosite {
        push_unique("GEOSITE,google,Claude-Fixed".into());
        push_unique("GEOSITE,youtube,Claude-Fixed".into());
    }
    rules
}

/// 禁区节点 exclude-filter 正则（用于 proxy-providers 节点池订阅过滤；保护 🇨🇳台湾 与国内运营商海外专线，100% 兼容 Go RE2）
pub const CLAUDE_BLOCKED_EXCLUDE_FILTER: &str = r"(?i)(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$))";

const SCRIPT_BLOCKED_BEGIN: &str = "// === FD-CLAUDE-GUARD:BLOCKED-REGION:BEGIN ===";
const SCRIPT_BLOCKED_END: &str = "// === FD-CLAUDE-GUARD:BLOCKED-REGION:END ===";
const SCRIPT_RULES_BEGIN: &str = "// === FD-CLAUDE-GUARD:CLAUDE-RULES:BEGIN ===";
const SCRIPT_RULES_END: &str = "// === FD-CLAUDE-GUARD:CLAUDE-RULES:END ===";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptMergeMode {
    FreshWrite,
    Unchanged,
    MarkerUpdated,
    CustomPreservedInPlace,
    FallbackReplaced,
}

fn render_blocked_region_js_block() -> String {
    format!(
        r#"{SCRIPT_BLOCKED_BEGIN}
const BLOCKED_REGION_RE = /(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$))/i;
const BLOCKED_CITY_OR_FLAG_RE = /(🇨🇳|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus)/i;
const BLOCKED_EXCLUDE_FILTER = "(?i)(香港|Hong\\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国|中國|国内|回国|回國|China|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\\d|澳\\d|俄\\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$)|(?:^|[^a-z])CN(?:[^a-z2]|$))";
const TAIWAN_SAFE_RE = /(台湾|臺灣|Taiwan|🇹🇼)/i;
const CARRIER_PREFIX_RE = /(中国移动|中國移動|中国联通|中國聯通|中国电信|中國電信|中国广电|中國廣電|CU(?:\s|-)?(?:9929|4837|VIP))/gi;
const SAFE_OVERSEAS_HINT_RE = /(新加坡|Singapore|🇸🇬|美国|美國|United\s*States|USA|🇺🇸|日本|Japan|🇯🇵|台湾|臺灣|Taiwan|🇹🇼|韩国|韓國|Korea|🇰🇷|英国|英國|United\s*Kingdom|🇬🇧|德国|德國|Germany|🇩🇪|澳大利亚|澳大利亞|澳洲|Australia|🇦🇺|加拿大|Canada|🇨🇦|法国|法國|France|🇫🇷|荷兰|荷蘭|Netherlands|🇳🇱|印度|India|🇮🇳|泰国|泰國|Thailand|🇹🇭|马来|馬來|Malaysia|🇲🇾|越南|Vietnam|🇻🇳|印尼|Indonesia|🇮🇩|菲律宾|菲律賓|Philippines|🇵🇭|(?:^|[^a-z])(SG|US|JP|TW|KR|GB|UK|DE|AU|CA|FR|NL|IN|TH|MY|VN|ID|PH)(?:[^a-z]|$))/i;
const BLOCKED_HARD_CONFLICT_RE = /(香港|Hong\s*Kong|🇭🇰|澳门|澳門|Macau|Macao|🇲🇴|中国大陆|中國大陸|国内|回国|回國|China\s*Mainland|深港|广港|廣港|沪港|滬港|粤港|粵港|京港|港\d|澳\d|俄\d|俄区|毛熊|俄罗斯|俄羅斯|俄国|Russia|🇷🇺|莫斯科|圣彼得堡|聖彼得堡|克里米亚|克里米亞|Crimea|白俄|Belarus|🇧🇾|朝鲜|朝鮮|North\s*Korea|🇰🇵|伊朗|Iran|🇮🇷|叙利亚|敘利亞|Syria|🇸🇾|古巴|Cuba|🇨🇺|北京|上海|广州|廣州|深圳|杭州|南京|成都|重庆|重慶|武汉|武漢|Beijing|Shanghai|Shenzhen|Guangzhou|Moscow|Tehran|Pyongyang|Minsk|Havana|Damascus|(?:^|[^a-z])(HK|HKG|MFM|CHN|PRC|RU|RUS|BLR|KP|PRK|DPRK|IR|IRN|SY|SYR|CUB|PEK|PVG|SZX|SVO)(?:[^a-z]|$))/i;
const BLOCKED_UPPER_AMBIG_ISO_RE = /(?:^|[^A-Za-z])(BY|CU|MO)(?:[^A-Za-z]|$)/;
function isBlockedClaudeNodeName(name) {{
  if (typeof name !== "string" || !name) return false;
  if (BLOCKED_HARD_CONFLICT_RE.test(name)) return true;
  if (TAIWAN_SAFE_RE.test(name)) return false;
  const cleaned = name.replace(CARRIER_PREFIX_RE, "");
  const hasOverseas = SAFE_OVERSEAS_HINT_RE.test(cleaned);
  if (/直连/.test(cleaned) && !hasOverseas) return true;
  if (BLOCKED_CITY_OR_FLAG_RE.test(cleaned)) return true;
  const cleanedNoUsState = cleaned.replace(/\bUS[-_\s]?MO\b/gi, "US");
  if (BLOCKED_UPPER_AMBIG_ISO_RE.test(cleanedNoUsState) && !hasOverseas) return true;
  if (/(?:^|[^a-z])CN2(?:[^a-z]|$)/i.test(cleaned) && !hasOverseas) return true;
  if (cleaned !== name && hasOverseas && !BLOCKED_REGION_RE.test(cleaned)) {{
    return false;
  }}
  return BLOCKED_REGION_RE.test(name);
}}
{SCRIPT_BLOCKED_END}"#
    )
}

#[cfg(test)]
fn render_claude_rules_js_block(lock_cf_and_stripe: bool) -> String {
    render_claude_rules_js_block_with_custom(lock_cf_and_stripe, &[], &[])
}

fn render_claude_rules_js_block_with_custom_and_geosite(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    include_google_geosite: bool,
) -> String {
    let rules = build_claude_fixed_rules_full(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        include_google_geosite,
    );
    let mut body = String::new();
    body.push_str(SCRIPT_RULES_BEGIN);
    body.push_str("\nconst CLAUDE_RULES = [\n");
    for (idx, r) in rules.iter().enumerate() {
        let comma = if idx + 1 < rules.len() { "," } else { "" };
        body.push_str(&format!("  \"{r}\"{comma}\n"));
    }
    body.push_str("];\n");
    body.push_str(SCRIPT_RULES_END);
    body
}

#[cfg(test)]
fn render_claude_rules_js_block_with_custom(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
) -> String {
    render_claude_rules_js_block_with_custom_and_geosite(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        false,
    )
}

const SCRIPT_TUN_HARDEN_BEGIN: &str = "// === FD-CLAUDE-GUARD:TUN-HARDEN:BEGIN ===";
const SCRIPT_TUN_HARDEN_END: &str = "// === FD-CLAUDE-GUARD:TUN-HARDEN:END ===";

fn render_tun_harden_js_block(allow_tun_exclude: bool) -> String {
    let base_script = include_str!("../../../clash-scripts/claude-verge-override.js");
    let mut block = if let (Some(b_pos), Some(e_pos)) = (
        base_script.find(SCRIPT_TUN_HARDEN_BEGIN),
        base_script.find(SCRIPT_TUN_HARDEN_END),
    ) {
        if b_pos < e_pos {
            base_script[b_pos..e_pos + SCRIPT_TUN_HARDEN_END.len()].to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    if allow_tun_exclude {
        block = block.replace(
            "const ALLOW_TUN_ROUTE_EXCLUDE = false;",
            "const ALLOW_TUN_ROUTE_EXCLUDE = true;",
        );
    }
    block
}

/// 幂等更新或在用户自定义 `Script.js` 的 `main(config)` 内注入 `TUN-HARDEN` 块（保留原缩进与用户自定义逻辑）
fn sync_or_inject_tun_harden_block(src: &str, allow_tun_exclude: bool) -> String {
    let block = render_tun_harden_js_block(allow_tun_exclude);
    if block.is_empty() {
        return src.to_string();
    }
    if let Some(updated) =
        replace_marker_block(src, SCRIPT_TUN_HARDEN_BEGIN, SCRIPT_TUN_HARDEN_END, &block)
    {
        return updated;
    }
    if let Some(p_idx) = src.find("const proxies =") {
        let line_start = src[..p_idx].rfind('\n').map(|i| i + 1).unwrap_or(p_idx);
        let mut out = String::with_capacity(src.len() + block.len() + 8);
        out.push_str(&src[..line_start]);
        out.push_str("  ");
        out.push_str(&block);
        out.push_str("\n\n");
        out.push_str(&src[line_start..]);
        return out;
    }
    if let Some(m_idx) = src.find("function main(") {
        if let Some(brace_rel) = src[m_idx..].find('{') {
            let insert_at = m_idx + brace_rel + 1;
            let mut out = String::with_capacity(src.len() + block.len() + 8);
            out.push_str(&src[..insert_at]);
            out.push_str("\n  ");
            out.push_str(&block);
            out.push('\n');
            out.push_str(&src[insert_at..]);
            return out;
        }
    }
    src.to_string()
}

fn replace_marker_block(src: &str, begin: &str, end: &str, replacement: &str) -> Option<String> {
    let b_pos = src.find(begin)?;
    let after_begin = b_pos + begin.len();
    let e_rel = src[after_begin..].find(end)?;
    let e_end = after_begin + e_rel + end.len();
    let mut out = String::with_capacity(src.len() + replacement.len());
    out.push_str(&src[..b_pos]);
    out.push_str(replacement);
    out.push_str(&src[e_end..]);
    Some(out)
}

fn render_full_override_script_with_custom_and_geosite(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    include_google_geosite: bool,
) -> String {
    let base_script = include_str!("../../../clash-scripts/claude-verge-override.js");
    #[cfg(not(test))]
    let allow_tun_exclude = crate::config::load_config(&crate::config::default_config_path())
        .allow_tun_route_exclude;
    #[cfg(test)]
    let allow_tun_exclude = false;
    let mut rendered = if lock_cf_and_stripe
        && custom_claude_domains.is_empty()
        && custom_reject_domains.is_empty()
        && !include_google_geosite
    {
        base_script.to_string()
    } else {
        replace_marker_block(
            base_script,
            SCRIPT_RULES_BEGIN,
            SCRIPT_RULES_END,
            &render_claude_rules_js_block_with_custom_and_geosite(
                lock_cf_and_stripe,
                custom_claude_domains,
                custom_reject_domains,
                include_google_geosite,
            ),
        )
        .unwrap_or_else(|| base_script.to_string())
    };
    if allow_tun_exclude {
        rendered = rendered.replace(
            "const ALLOW_TUN_ROUTE_EXCLUDE = false;",
            "const ALLOW_TUN_ROUTE_EXCLUDE = true;",
        );
    }
    rendered
}

/// 查找 JS 中某条顶层 `const IDENT = ...;` 语句的字节范围（支持跨行数组，跳过字符串字面量）
fn find_js_const_stmt_span(src: &str, ident: &str) -> Option<(usize, usize)> {
    let pat = format!(r"(?m)^[ \t]*const[ \t]+{}[ \t]*=", regex::escape(ident));
    let re = regex::Regex::new(&pat).ok()?;
    let m = re.find(src)?;
    let start = m.start();
    let bytes = src.as_bytes();
    let mut i = m.end();
    let mut quote: Option<u8> = None;
    let mut in_regex = false;
    let mut bracket_depth: i32 = 0;

    // 判断 '=' 后首个非空白字符是否为正则字面量 '/'
    let mut j = i;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'/' {
        in_regex = true;
        i = j + 1;
    }

    while i < bytes.len() {
        let b = bytes[i];
        if in_regex {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'[' || b == b'{' || b == b'(' {
            bracket_depth += 1;
        } else if b == b']' || b == b'}' || b == b')' {
            bracket_depth = (bracket_depth - 1).max(0);
        } else if b == b';' && bracket_depth == 0 {
            return Some((start, i + 1));
        }
        i += 1;
    }
    None
}

/// 检测持久化 `profiles/Script.js` 是否落后于当前规则/正则标准（防止运行态暂新但更新订阅后回退为旧漏洞脚本）
pub fn detect_script_js_drift(script_raw: Option<&str>, lock_cf_and_stripe: bool) -> Option<String> {
    let Some(raw) = script_raw.filter(|s| !s.trim().is_empty()) else {
        return Some("全局覆写脚本 Script.js 尚未写入（更新订阅后规则会丢失）".into());
    };
    // 剥离单行与块注释行，防止注释文字欺骗关键字检测或触发误报
    let code_only: String = raw
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//") && !trimmed.starts_with('*') && !trimmed.starts_with("/*")
        })
        .collect::<Vec<_>>()
        .join("\n");

    let mut missing = Vec::new();
    for needle in [
        "browser-intake-datadoghq.com",
        "withpersona.com",
        "persona.co",
        "workos.com",
        "authkit.app",
        "160.79.104.0/23",
        "chrome-native-host.exe",
        "cowork-svc.exe",
        "isBlockedClaudeNodeName",
        "antigravity.google",
        "lens.l.google.com",
        "play.googleapis.com",
    ] {
        if !code_only.contains(needle) {
            missing.push(needle);
        }
    }
    if lock_cf_and_stripe {
        for needle in [
            "challenges.cloudflare.com",
            "hcaptcha.com",
            "stripe.com",
            "stripecdn.com",
            "accounts.google.com",
        ] {
            if !code_only.contains(needle) {
                missing.push(needle);
            }
        }
    }
    // 仅当旧版 BLOCKED_REGION_RE 正则本身含裸 🇨🇳 时判定漂移（新版已安全放在台湾白名单之后的 BLOCKED_CITY_OR_FLAG_RE 中）
    let legacy_bare_cn_flag_in_main_re = code_only.lines().any(|l| {
        (l.contains("BLOCKED_REGION_RE") || l.contains("BLOCKED_EXCLUDE_FILTER"))
            && l.contains("🇨🇳")
    });
    if legacy_bare_cn_flag_in_main_re {
        missing.push("移除误杀台湾的裸🇨🇳正则");
    }
    let has_legacy_deadlock_fallback_in_code = code_only.lines().any(|trimmed| {
        trimmed.contains("config.dns.fallback")
            && trimmed.contains("1.1.1.1/dns-query")
            && trimmed.contains("8.8.8.8/dns-query")
    });
    if has_legacy_deadlock_fallback_in_code {
        missing.push("移除引发 DNS 死锁的海外 DoH fallback 注入");
    }
    if code_only.contains("claudeGroup.proxies = [\"DIRECT\"]")
        || code_only.contains("claudeGroup.proxies = ['DIRECT']")
    {
        missing.push("无节点 Fail-Closed 改为 REJECT 防裸奔");
    }
    if !code_only.contains("CARRIER_PREFIX_RE") {
        missing.push("运营商海外专线白名单保护");
    }
    if !(code_only.contains("NETWORK,UDP") && code_only.contains("DST-PORT,443") && code_only.contains("claude.ai")) {
        missing.push("禁用 QUIC UDP 443 防双出口分裂");
    }
    // P1-1：检出旧版全局 DOMAIN-SUFFIX 遥测规则（防误杀浏览器 Sentry/Datadog/Intercom），引导升级为精准 Claude 进程限定 AND 规则
    let has_legacy_global_tel = code_only.contains("\"DOMAIN-SUFFIX,sentry.io,REJECT\"")
        || code_only.contains("'DOMAIN-SUFFIX,sentry.io,REJECT'");
    let has_scoped_tel = code_only.contains("AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,Claude.exe)),REJECT");
    if has_legacy_global_tel || !has_scoped_tel {
        missing.push("进程限定第 3 层遥测拦截（防误伤浏览器 Sentry/Datadog）");
    }
    // 统一自定义脚本判定原语（与合并引擎 100% 同源，防止二次修复误覆写用户自定义脚本）
    let is_custom_user_script = is_custom_user_override_script(&code_only);
    // P2-A：检出 v0.4.24 及更早版本把本机回环规则写在 Claude 进程兜底之后的顺序缺陷（防 Claude/MCP/OAuth 本地回调误代理）
    let loopback_pos = code_only.find("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
    let claude_proc_pos = code_only.find("PROCESS-NAME,Claude.exe,Claude-Fixed");
    let loopback_before_claude = match (loopback_pos, claude_proc_pos) {
        (Some(lb), Some(cp)) => lb < cp,
        _ => false,
    };
    if !loopback_before_claude {
        missing.push("本机回环保护前置（防 Claude 本地回调误代理）");
    }
    if !is_custom_user_script && !code_only.contains("rewriteRuleTargetGroup") {
        missing.push("无损保留尾缀参数的规则重写函数");
    }
    if !is_custom_user_script && !code_only.contains("config.sniffer") {
        missing.push("启用安全版 Mihomo 域名嗅探反制 DoH");
    }
    if !is_custom_user_script && !code_only.contains("fake-ip-filter-mode") {
        missing.push("加固 Fake-IP 黑名单清洗");
    }
    if !code_only.contains("isSafePrivateOrReservedCidr") {
        missing.push("Clash TUN 路由硬化与私网掩码强校验");
    }
    if missing.is_empty() {
        None
    } else {
        let preview: Vec<&str> = missing.iter().take(3).copied().collect();
        let extra = if missing.len() > 3 {
            format!(" 等 {} 项", missing.len())
        } else {
            String::new()
        };
        Some(format!(
            "持久化 Script.js 为旧版（缺 {}{extra}，更新订阅后将回退）",
            preview.join("、")
        ))
    }
}

/// 唯一用户自定义 Script.js 判定原语（供漂移检测、合并引擎与安全撤回共享，杜绝两套口径导致二次修复或撤回时覆写用户脚本）
pub(crate) fn is_custom_user_override_script(raw: &str) -> bool {
    if raw.contains("AGY_TELEMETRY_RULES")
        || raw.contains("resolveMainProxyGroup")
        || raw.contains("buildMainProxyFixRules")
    {
        return true;
    }
    let code_only = strip_js_comments_preserving_strings(raw);
    code_only.lines().any(|l| {
        let t = l.trim();
        let is_builtin_fn = t.starts_with("function main(")
            || t.starts_with("function isBlockedClaudeNodeName(");
        let is_builtin_const = t.starts_with("const BLOCKED_REGION_RE")
            || t.starts_with("const BLOCKED_CITY_OR_FLAG_RE")
            || t.starts_with("const BLOCKED_EXCLUDE_FILTER")
            || t.starts_with("const TAIWAN_SAFE_RE")
            || t.starts_with("const CARRIER_PREFIX_RE")
            || t.starts_with("const SAFE_OVERSEAS_HINT_RE")
            || t.starts_with("const BLOCKED_HARD_CONFLICT_RE")
            || t.starts_with("const BLOCKED_UPPER_AMBIG_ISO_RE")
            || t.starts_with("const CLAUDE_RULES")
            || t.starts_with("const isUnsafeFakeIpBypass")
            || t.starts_with("const prevPorts")
            || t.starts_with("const proxies")
            || t.starts_with("const safeNodes")
            || t.starts_with("const providerNames")
            || t.starts_with("const hasProviders")
            || t.starts_with("const existingIdx")
            || t.starts_with("const claudeGroup")
            || t.starts_with("const googleGroupIdx")
            || t.starts_with("const googleGroupName")
            || t.starts_with("const referencedByOtherGroup")
            || t.starts_with("const referencedByRule")
            || t.starts_with("const rewriteRuleTargetGroup")
            || t.starts_with("const ruleReferencesGroup")
            || t.starts_with("const topCommas")
            || t.starts_with("const ch")
            || t.starts_with("const firstType")
            || t.starts_with("const rawSeg")
            || t.starts_with("const trimmed")
            || t.starts_with("const leadLen")
            || t.starts_with("const actualStart")
            || t.starts_with("const actualEnd")
            || t.starts_with("const managedKeys")
            || t.starts_with("const oldRules")
            || t.starts_with("const normalizedOld")
            || t.starts_with("const dedupedOld")
            || t.starts_with("const seen")
            || t.starts_with("const keptOld")
            || t.starts_with("const normalized")
            || t.starts_with("const parts")
            || t.starts_with("const kType")
            || t.starts_with("const kVal")
            || t.starts_with("const target")
            || t.starts_with("const ruleKey")
            || t.starts_with("const groups")
            || t.starts_with("const existing")
            || t.starts_with("const merged")
            || t.starts_with("const cleaned")
            || t.starts_with("const hasOverseas")
            || t.starts_with("const cleanedNoUsState")
            || t.starts_with("const stripped")
            || t.starts_with("const low")
            || t.starts_with("const ALLOW_TUN_ROUTE_EXCLUDE")
            || t.starts_with("const isSafePrivateOrReservedCidr")
            || t.starts_with("const slashParts")
            || t.starts_with("const hasPrefix")
            || t.starts_with("const rawPrefix")
            || t.starts_with("const prefix ")
            || t.starts_with("const prefix=")
            || t.starts_with("const ip ")
            || t.starts_with("const ip=")
            || t.starts_with("const v4 ")
            || t.starts_with("const v4=")
            || t.starts_with("const a ")
            || t.starts_with("const a=")
            || t.starts_with("const firstColon")
            || t.starts_with("const firstSeg")
            || t.starts_with("const seg0")
            || t.starts_with("const curHijack")
            || t.starts_with("const mergedHijack");
        (t.starts_with("function ") && !is_builtin_fn)
            || (t.starts_with("const ") && !is_builtin_const)
    })
}

/// 原地修补用户自定义脚本中的旧版 Fail-Open 与海外 DoH fallback 死锁（不摧毁用户自定义代码）
fn patch_legacy_hazards_in_custom_script(script: &str) -> String {
    let mut out = script
        .replace(
            "claudeGroup.proxies = [\"DIRECT\"]",
            "claudeGroup.proxies = [\"REJECT\"]",
        )
        .replace(
            "claudeGroup.proxies = ['DIRECT']",
            "claudeGroup.proxies = [\"REJECT\"]",
        );
    if out.contains("config.dns.fallback")
        && out.contains("1.1.1.1/dns-query")
        && out.contains("8.8.8.8/dns-query")
    {
        let mut fixed_lines = Vec::new();
        for line in out.lines() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with("//")
                && trimmed.contains("config.dns.fallback")
                && trimmed.contains("1.1.1.1/dns-query")
                && trimmed.contains("8.8.8.8/dns-query")
            {
                fixed_lines.push(
                    "  // [FD Claude Guard] 已自动移除引发 DNS 死锁的海外 DoH fallback 注入".to_string(),
                );
            } else {
                fixed_lines.push(line.to_string());
            }
        }
        out = fixed_lines.join("\n");
        if script.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// 纯函数：Script.js 标记块无损增量合并引擎（完整保护用户的 AGY / Google 等自定义扩展段）
pub fn merge_clash_override_script(
    existing: Option<&str>,
    lock_cf_and_stripe: bool,
) -> (String, ScriptMergeMode) {
    merge_clash_override_script_with_custom(existing, lock_cf_and_stripe, &[], &[])
}

/// ND-05 可扩展版：按守卫配置与自定义域名清单无损合并 Script.js 标记块（默认不含 GEOSITE）
pub fn merge_clash_override_script_with_custom(
    existing: Option<&str>,
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
) -> (String, ScriptMergeMode) {
    merge_clash_override_script_full(
        existing,
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        false,
    )
}

/// 完整版 Script.js 合并引擎：支持按本地 `geosite.dat` 探测结果决定是否追加 GEOSITE 兜底规则
pub fn merge_clash_override_script_full(
    existing: Option<&str>,
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    include_google_geosite: bool,
) -> (String, ScriptMergeMode) {
    let full = render_full_override_script_with_custom_and_geosite(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        include_google_geosite,
    );
    let Some(orig_raw) = existing.filter(|s| !s.trim().is_empty()) else {
        return (full, ScriptMergeMode::FreshWrite);
    };

    if orig_raw == full {
        return (orig_raw.to_string(), ScriptMergeMode::Unchanged);
    }

    // Zone-C P2：若用户自定义脚本曾执行过“中立化撤回”，再次执行修复时先无损剥离中立化头并恢复 Claude-Fixed 建组语句
    let mut restored_buf: Option<String> = None;
    if orig_raw.starts_with("// [FD-CLAUDE-GUARD-NEUTRALIZED]")
        || orig_raw.contains("/* [FD-CLAUDE-GUARD-NEUTRALIZED: skip Claude-Fixed group injection] */")
    {
        let stripped = orig_raw
            .strip_prefix("// [FD-CLAUDE-GUARD-NEUTRALIZED]")
            .map(|s| s.trim_start_matches(['\r', '\n']))
            .unwrap_or(orig_raw);
        restored_buf = Some(stripped.replace(
            "/* [FD-CLAUDE-GUARD-NEUTRALIZED: skip Claude-Fixed group injection] */",
            "if (existingIdx >= 0) {\n    config[\"proxy-groups\"][existingIdx] = claudeGroup;\n  } else {\n    config[\"proxy-groups\"].unshift(claudeGroup);\n  }",
        ));
    }
    let raw = restored_buf.as_deref().unwrap_or(orig_raw);

    #[cfg(not(test))]
    let want_allow_tun_exclude =
        crate::config::load_config(&crate::config::default_config_path()).allow_tun_route_exclude;
    #[cfg(test)]
    let want_allow_tun_exclude = false;

    let has_any_marker = raw.contains(SCRIPT_BLOCKED_BEGIN)
        || raw.contains(SCRIPT_BLOCKED_END)
        || raw.contains(SCRIPT_RULES_BEGIN)
        || raw.contains(SCRIPT_RULES_END);

    // 1) 已有完整标记块 → 使用与漂移检测同源的 is_custom_user_override_script，绝不二次覆写用户脚本，也绝不陷入死循环
    if has_any_marker {
        let is_custom_user_script = is_custom_user_override_script(raw);
        let has_legacy_fallback_injection = raw.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//")
                && !trimmed.starts_with('*')
                && !trimmed.starts_with("/*")
                && trimmed.contains("config.dns.fallback")
                && trimmed.contains("1.1.1.1/dns-query")
                && trimmed.contains("8.8.8.8/dns-query")
        });
        let needs_full_standard_upgrade = !is_custom_user_script
            && (!raw.contains("FD-CLAUDE-GUARD-SCHEMA: v6")
                || !raw.contains(SCRIPT_TUN_HARDEN_BEGIN)
                || !raw.contains("rewriteRuleTargetGroup")
                || !raw.contains("config.sniffer")
                || !raw.contains("fake-ip-filter-mode")
                || raw.contains("claudeGroup.proxies = [\"DIRECT\"]")
                || raw.contains("claudeGroup.proxies = ['DIRECT']")
                || has_legacy_fallback_injection);
        if needs_full_standard_upgrade {
            return (full, ScriptMergeMode::FallbackReplaced);
        }
        if let Some(step1) = replace_marker_block(
            raw,
            SCRIPT_BLOCKED_BEGIN,
            SCRIPT_BLOCKED_END,
            &render_blocked_region_js_block(),
        ) {
            if let Some(step2) = replace_marker_block(
                &step1,
                SCRIPT_RULES_BEGIN,
                SCRIPT_RULES_END,
                &render_claude_rules_js_block_with_custom_and_geosite(
                    lock_cf_and_stripe,
                    custom_claude_domains,
                    custom_reject_domains,
                    include_google_geosite,
                ),
            ) {
                let step2 = patch_legacy_hazards_in_custom_script(&step2);
                let step2 = sync_or_inject_tun_harden_block(&step2, want_allow_tun_exclude);
                if step2 == orig_raw {
                    return (step2, ScriptMergeMode::Unchanged);
                }
                return (step2, ScriptMergeMode::MarkerUpdated);
            }
        }
        // 标记块被手工破坏（如漏 END）→ 安全降级至备份 + 全量模板，绝不产出坏语法
        return (full, ScriptMergeMode::FallbackReplaced);
    }

    // 2) 尚无标记块，但检测到用户自定义扩展（如 AGY_TELEMETRY_RULES / 自定义函数）
    let has_user_custom = is_custom_user_override_script(raw);

    if has_user_custom {
        if let (Some((b1_s, b1_e)), Some((b2_s, b2_e)), Some((r_s, r_e))) = (
            find_js_const_stmt_span(raw, "BLOCKED_REGION_RE"),
            find_js_const_stmt_span(raw, "BLOCKED_EXCLUDE_FILTER"),
            find_js_const_stmt_span(raw, "CLAUDE_RULES"),
        ) {
            let between_blocked = if b1_e <= b2_s {
                &raw[b1_e..b2_s]
            } else {
                ""
            };
            let blocked_adjacent = b1_e <= b2_s
                && strip_js_comments_preserving_strings(between_blocked)
                    .trim()
                    .is_empty();
            if blocked_adjacent && b2_e <= r_s {
                let mut merged = String::with_capacity(raw.len() + 1024);
                merged.push_str(&raw[..b1_s]);
                merged.push_str(&render_blocked_region_js_block());
                merged.push_str(&raw[b2_e..r_s]);
                merged.push_str(&render_claude_rules_js_block_with_custom_and_geosite(
                    lock_cf_and_stripe,
                    custom_claude_domains,
                    custom_reject_domains,
                    include_google_geosite,
                ));
                let tail = raw[r_e..].replace(
                    "!BLOCKED_REGION_RE.test(name)",
                    "!isBlockedClaudeNodeName(name)",
                );
                merged.push_str(&tail);
                let merged = patch_legacy_hazards_in_custom_script(&merged);
                let merged = sync_or_inject_tun_harden_block(&merged, want_allow_tun_exclude);
                return (merged, ScriptMergeMode::CustomPreservedInPlace);
            }
        }
    }

    // 3) 旧版标准 FD 模板或无法安全定位的结构 → 升级到完整模板（调用方会先做 .bak 备份）
    (full, ScriptMergeMode::FallbackReplaced)
}

/// 检查并自动向 profiles.yaml 注册全局 `uid: Script`（解决全新安装 Clash Verge 从未启用过全局脚本导致更新/重导订阅后策略组丢失）
fn ensure_global_script_registered_in_profiles_yaml(dir: &Path) -> Result<bool, String> {
    let profiles_yaml_path = dir.join("profiles.yaml");
    if !profiles_yaml_path.exists() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&profiles_yaml_path)
        .map_err(|e| format!("读取 profiles.yaml 失败: {e}"))?;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&raw)
        .map_err(|e| format!("解析 profiles.yaml 失败: {e}"))?;
    let Some(map) = doc.as_mapping_mut() else {
        return Ok(false);
    };

    let items_key = serde_yaml::Value::String("items".into());
    let mut items = map
        .get(&items_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();

    let already_has_script = items.iter().any(|it| {
        it.get("uid").and_then(|v| v.as_str()) == Some("Script")
            || (it.get("type").and_then(|v| v.as_str()) == Some("script")
                && it.get("file").and_then(|v| v.as_str()) == Some("Script.js"))
    });
    if already_has_script {
        return Ok(false);
    }

    let mut script_entry = serde_yaml::Mapping::new();
    script_entry.insert(
        serde_yaml::Value::String("uid".into()),
        serde_yaml::Value::String("Script".into()),
    );
    script_entry.insert(
        serde_yaml::Value::String("type".into()),
        serde_yaml::Value::String("script".into()),
    );
    script_entry.insert(
        serde_yaml::Value::String("name".into()),
        serde_yaml::Value::Null,
    );
    script_entry.insert(
        serde_yaml::Value::String("file".into()),
        serde_yaml::Value::String("Script.js".into()),
    );
    script_entry.insert(
        serde_yaml::Value::String("updated".into()),
        serde_yaml::Value::Number(serde_yaml::Number::from(chrono::Utc::now().timestamp())),
    );
    items.insert(0, serde_yaml::Value::Mapping(script_entry));
    map.insert(items_key, serde_yaml::Value::Sequence(items));

    let bak = dir.join("profiles.yaml.fd-bak");
    if !bak.exists() {
        let _ = fs::copy(&profiles_yaml_path, &bak);
    }
    let serialized = serde_yaml::to_string(&doc)
        .map_err(|e| format!("序列化 profiles.yaml 失败: {e}"))?;
    atomic_write_text(&profiles_yaml_path, &serialized)
        .map_err(|e| format!("写入 profiles.yaml 失败: {e}"))?;
    Ok(true)
}

/// 唯一原语：判断 Clash 目录是否存在有效 `geosite.dat` 且配置未显式关闭 `geodata-mode`（拦截 0 字节/损坏空壳文件防热重载崩溃）
fn has_valid_geosite_dat(dir: &Path, yaml_doc: Option<&serde_yaml::Value>) -> bool {
    const MIN_VALID_GEOSITE_BYTES: u64 = 64 * 1024;
    if let Some(doc) = yaml_doc {
        if doc
            .get("geodata-mode")
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            return false;
        }
    }
    let path = dir.join("geosite.dat");
    fs::metadata(&path)
        .map(|m| m.is_file() && m.len() >= MIN_VALID_GEOSITE_BYTES)
        .unwrap_or(false)
}

pub fn write_clash_override_script_with_options(lock_cf_and_stripe: bool) -> Result<String, String> {
    write_clash_override_script_with_custom(lock_cf_and_stripe, &[], &[])
}

pub fn write_clash_override_script_with_custom(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
) -> Result<String, String> {
    write_clash_override_script_with_custom_and_geosite(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        None,
    )
}

fn write_clash_override_script_with_custom_and_geosite(
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    geosite_override: Option<bool>,
) -> Result<String, String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    // First-Write-Wins：首次改动 Clash 配置前锁定原始状态，供用户随时精准撤回
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    let profiles_dir = dir.join("profiles");
    fs::create_dir_all(&profiles_dir).map_err(|e| format!("创建 profiles 目录失败: {e}"))?;

    let target = profiles_dir.join("Script.js");
    let registered_script = ensure_global_script_registered_in_profiles_yaml(&dir).unwrap_or(false);
    let reg_note = if registered_script {
        "，并已自动在 profiles.yaml 中注册激活全局 Script.js"
    } else {
        ""
    };

    let existing = if target.exists() {
        fs::read_to_string(&target).ok()
    } else {
        None
    };
    let has_geosite_dat = geosite_override.unwrap_or_else(|| has_valid_geosite_dat(&dir, None));
    let (script_content, mode) = merge_clash_override_script_full(
        existing.as_deref(),
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        has_geosite_dat,
    );

    match mode {
        ScriptMergeMode::Unchanged => {
            Ok(format!("全局覆写脚本 Script.js 已是最新{reg_note}"))
        }
        ScriptMergeMode::FreshWrite => {
            atomic_write_text(&target, &script_content)
                .map_err(|e| format!("写入 Script.js 失败: {e}"))?;
            Ok(format!(
                "已写入 Clash Verge 全局覆写脚本 profiles\\Script.js{reg_note}"
            ))
        }
        ScriptMergeMode::MarkerUpdated | ScriptMergeMode::CustomPreservedInPlace => {
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let backup_path = profiles_dir.join(format!("Script.js.bak-{ts}"));
            let _ = fs::copy(&target, &backup_path);
            atomic_write_text(&target, &script_content)
                .map_err(|e| format!("更新 Script.js 失败: {e}"))?;
            let mode_desc = if mode == ScriptMergeMode::CustomPreservedInPlace {
                "已无损原地升级 FD 规则块并完整保留你的自定义扩展段"
            } else {
                "已按标记块无损更新 Script.js 中的 FD 规则段"
            };
            Ok(format!(
                "{mode_desc}（原文件已备份至 Script.js.bak-{ts}）{reg_note}"
            ))
        }
        ScriptMergeMode::FallbackReplaced => {
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let backup_path = profiles_dir.join(format!("Script.js.bak-{ts}"));
            fs::copy(&target, &backup_path).map_err(|e| format!("备份原 Script.js 失败: {e}"))?;
            atomic_write_text(&target, &script_content)
                .map_err(|e| format!("写入 Script.js 失败: {e}"))?;
            Ok(format!(
                "已备份原脚本至 Script.js.bak-{ts} 并更新全局覆写脚本 Script.js{reg_note}"
            ))
        }
    }
}

/// 词法安全地剥离 JS 单行/块级注释（跳过字符串字面量，防止误截断 `https://...` URL）
fn strip_js_comments_preserving_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                if let Some(next_ch) = src[i..].chars().next() {
                    out.push(next_ch);
                    i += next_ch.len_utf8();
                }
                continue;
            }
            if b == q {
                quote = None;
                out.push(b as char);
                i += 1;
                continue;
            }
            if let Some(ch) = src[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // 安全推进 UTF-8 字符
        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// 检测损坏的订阅级扩展脚本（例如空模板 `function main(config) {}` 漏写 `return config;` 会吞掉全局 Script.js 导致 Claude-Fixed 彻底失效）
fn repair_broken_script_text(raw: &str) -> Option<String> {
    let stripped = strip_js_comments_preserving_strings(raw);
    let has_main = regex::Regex::new(r"function\s+main\s*\(")
        .ok()?
        .is_match(&stripped);
    let has_return = regex::Regex::new(r"\breturn\b").ok()?.is_match(&stripped);
    if has_main && !has_return {
        Some(
            "// FD Claude Guard 自动修复：补全缺失的 return config，防止吞掉全局 Script.js 的 Claude-Fixed 策略组\nfunction main(config) {\n  return config;\n}\n"
                .to_string(),
        )
    } else {
        None
    }
}

/// 检查当前激活订阅挂载的局部扩展脚本（option.script），若漏写 return config 则自动备份并修补，并顺便读取历史选中的安全节点
fn repair_broken_active_profile_script(dir: &Path) -> (Option<String>, Option<String>) {
    let profiles_yaml_path = dir.join("profiles.yaml");
    let Ok(raw) = fs::read_to_string(&profiles_yaml_path) else {
        return (None, None);
    };
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&raw) else {
        return (None, None);
    };
    let Some(current_uid) = doc.get("current").and_then(|v| v.as_str()) else {
        return (None, None);
    };
    let Some(items) = doc.get("items").and_then(|v| v.as_sequence()) else {
        return (None, None);
    };
    let active_item = items
        .iter()
        .find(|it| it.get("uid").and_then(|v| v.as_str()) == Some(current_uid));
    let Some(active) = active_item else {
        return (None, None);
    };

    // 读取该订阅历史记录的 Claude-Fixed 选中节点（热重载后自动还原，不让用户节点乱跳）
    let saved_node = active
        .get("selected")
        .and_then(|v| v.as_sequence())
        .and_then(|seq| {
            seq.iter().find_map(|s| {
                if s.get("name").and_then(|n| n.as_str()) == Some("Claude-Fixed") {
                    s.get("now")
                        .and_then(|n| n.as_str())
                        .filter(|n| !n.is_empty() && !is_blocked_node_name(n))
                        .map(|n| n.to_string())
                } else {
                    None
                }
            })
        });

    let script_uid = active
        .get("option")
        .and_then(|o| o.get("script"))
        .and_then(|v| v.as_str());
    let Some(s_uid) = script_uid else {
        return (None, saved_node);
    };
    let script_file = items.iter().find_map(|it| {
        if it.get("uid").and_then(|v| v.as_str()) == Some(s_uid) {
            it.get("file").and_then(|f| f.as_str()).map(|s| s.to_string())
        } else {
            None
        }
    });
    let Some(file_name) = script_file else {
        return (None, saved_node);
    };

    let script_path = dir.join("profiles").join(&file_name);
    let Ok(script_raw) = fs::read_to_string(&script_path) else {
        return (None, saved_node);
    };
    if let Some(fixed) = repair_broken_script_text(&script_raw) {
        let bak = dir.join("profiles").join(format!("{file_name}.fd-bak"));
        if !bak.exists() {
            let _ = fs::copy(&script_path, &bak);
        }
        if atomic_write_text(&script_path, &fixed).is_ok() {
            return (
                Some(format!("已自动修复当前订阅损坏的空脚本 {file_name}（补全 return config）")),
                saved_node,
            );
        }
    }
    (None, saved_node)
}

/// 纯函数：将 Claude-Fixed 手动选择策略组、Claude 全家桶与出口监测前置规则、以及 ipv6/dns.ipv6: false 直接注入 Clash 生效配置 YAML
#[cfg(test)]
fn inject_claude_fixed_into_yaml_value(doc: &mut serde_yaml::Value) -> Result<usize, String> {
    inject_claude_fixed_into_yaml_value_with_options(doc, true)
}

/// 可配置版纯函数：按 `lock_cf_and_stripe` 开关精确注入或移除 CF 盾 / Stripe 同步锁规则，并加固 `dns.ipv6: false`
pub fn inject_claude_fixed_into_yaml_value_with_options(
    doc: &mut serde_yaml::Value,
    lock_cf_and_stripe: bool,
) -> Result<usize, String> {
    inject_claude_fixed_into_yaml_value_with_custom(doc, lock_cf_and_stripe, &[], &[], &[])
}

/// ND-05 完整版纯函数：支持自定义业务域/遥测拦截域注入，并在移除旧自定义域时同步从 YAML 清理（默认不含 GEOSITE）
pub fn inject_claude_fixed_into_yaml_value_with_custom(
    doc: &mut serde_yaml::Value,
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    removed_rules: &[String],
) -> Result<usize, String> {
    inject_claude_fixed_into_yaml_value_full(
        doc,
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        removed_rules,
        false,
    )
}

/// 全量版 YAML 注入纯函数：支持按本地 `geosite.dat` 存在性决定是否追加 `GEOSITE,google/youtube`
pub fn inject_claude_fixed_into_yaml_value_full(
    doc: &mut serde_yaml::Value,
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    removed_rules: &[String],
    include_google_geosite: bool,
) -> Result<usize, String> {
    let map = doc
        .as_mapping_mut()
        .ok_or_else(|| "clash-verge.yaml 根节点不是有效的 YAML 映射".to_string())?;

    // 1. 提取订阅中的所有合法非禁区节点名，同时兼容 proxy-providers 外部节点池订阅
    let all_proxies: Vec<String> = map
        .get(serde_yaml::Value::String("proxies".into()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let provider_names: Vec<String> = map
        .get(serde_yaml::Value::String("proxy-providers".into()))
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let safe_proxies: Vec<String> = all_proxies
        .iter()
        .filter(|n| !is_blocked_node_name(n))
        .cloned()
        .collect();
    // BUG-P0-12：严禁在无合规节点时兜底塞入全禁区节点！全禁区订阅直接拦截报错
    if safe_proxies.is_empty() && provider_names.is_empty() {
        if !all_proxies.is_empty() {
            return Err(format!(
                "当前订阅的全部 {} 个节点均命中禁区过滤规则（无任何可用白名单节点），已拒绝将其写入 Claude-Fixed，请先补充美国/日本/新加坡等合规节点。",
                all_proxies.len()
            ));
        }
        return Err("当前 Clash 生效配置中未找到任何可用代理节点或 proxy-providers 节点池，无法构建 Claude-Fixed 策略组".into());
    }
    let safe_count = if !safe_proxies.is_empty() {
        safe_proxies.len()
    } else {
        provider_names.len()
    };

    // 2. 构建/更新 Claude-Fixed 策略组（type: select，严禁 url-test/fallback 自动跳区；兼容 proxy-providers）
    let mut group_map = serde_yaml::Mapping::new();
    group_map.insert(
        serde_yaml::Value::String("name".into()),
        serde_yaml::Value::String("Claude-Fixed".into()),
    );
    group_map.insert(
        serde_yaml::Value::String("type".into()),
        serde_yaml::Value::String("select".into()),
    );
    if !safe_proxies.is_empty() {
        group_map.insert(
            serde_yaml::Value::String("proxies".into()),
            serde_yaml::Value::Sequence(
                safe_proxies
                    .into_iter()
                    .map(serde_yaml::Value::String)
                    .collect(),
            ),
        );
    }
    if !provider_names.is_empty() {
        group_map.insert(
            serde_yaml::Value::String("use".into()),
            serde_yaml::Value::Sequence(
                provider_names
                    .into_iter()
                    .map(serde_yaml::Value::String)
                    .collect(),
            ),
        );
        group_map.insert(
            serde_yaml::Value::String("exclude-filter".into()),
            serde_yaml::Value::String(CLAUDE_BLOCKED_EXCLUDE_FILTER.into()),
        );
    }
    let fixed_group_val = serde_yaml::Value::Mapping(group_map);

    // 若订阅关闭了 find-process-mode，恢复为 strict 保证 PROCESS-NAME,Claude.exe 规则有效
    if map
        .get(serde_yaml::Value::String("find-process-mode".into()))
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("off"))
    {
        map.insert(
            serde_yaml::Value::String("find-process-mode".into()),
            serde_yaml::Value::String("strict".into()),
        );
    }

    let pg_key = serde_yaml::Value::String("proxy-groups".into());
    let mut groups_seq = map
        .get(&pg_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    if let Some(pos) = groups_seq
        .iter()
        .position(|g| g.get("name").and_then(|n| n.as_str()) == Some("Claude-Fixed"))
    {
        groups_seq[pos] = fixed_group_val;
    } else {
        groups_seq.insert(0, fixed_group_val);
    }

    // 3. 在 rules 最顶部前置注入最新规则（Claude 永远第一顺位；按 Mihomo 规则语法改写 Google-Fixed 并兼容 ,no-resolve/空格；严格保留 Binance-Proxy）
    let rules_key = serde_yaml::Value::String("rules".into());
    let existing_rules: Vec<serde_yaml::Value> = map
        .get(&rules_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    let desired_rules = build_claude_fixed_rules_full(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        include_google_geosite,
    );
    let desired_set: std::collections::HashSet<&str> =
        desired_rules.iter().map(String::as_str).collect();
    // 仅清理原订阅中与 Google 防漏直连 7 域冲突的旧规则（如原订阅前置 DIRECT），保留机场原有代理分流与 Binance-Proxy 保障完全可逆
    let mut managed_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    for &d in GOOGLE_ANTI_DIRECT_DOMAINS {
        let low = d.to_ascii_lowercase();
        managed_keys.insert(format!("domain,{low}"));
        managed_keys.insert(format!("domain-suffix,{low}"));
    }
    let mut removable_rules: std::collections::HashSet<String> = if lock_cf_and_stripe {
        std::collections::HashSet::new()
    } else {
        CF_STRIPE_OPTIONAL_DOMAINS
            .iter()
            .map(|d| format!("DOMAIN-SUFFIX,{d},Claude-Fixed"))
            .chain(
                CF_STRIPE_OPTIONAL_QUIC_REJECT_RULES
                    .iter()
                    .map(|r| (*r).to_string()),
            )
            .collect()
    };
    // P1-1：热重载升级时自动清除旧版 14 条全局第三方遥测 REJECT 规则，避免老用户浏览器继续被残留旧规则误杀
    for &tel_dom in TELEMETRY_REJECT_DOMAINS {
        removable_rules.insert(format!("DOMAIN-SUFFIX,{tel_dom},REJECT"));
        removable_rules.insert(format!("DOMAIN-SUFFIX,{tel_dom},REJECT-DROP"));
    }
    for rr in removed_rules {
        removable_rules.insert(rr.clone());
        // 同步清理自定义 Claude 域自动配套生成的 QUIC UDP 443 REJECT 规则，避免移除后残留
        if let Some(rest) = rr.strip_prefix("DOMAIN-SUFFIX,") {
            if let Some(domain) = rest.strip_suffix(",Claude-Fixed") {
                removable_rules.insert(format!(
                    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT"
                ));
            }
        }
    }
    let mut new_rules: Vec<serde_yaml::Value> = desired_rules
        .iter()
        .map(|r| serde_yaml::Value::String(r.clone()))
        .collect();
    let mut emitted_rules: std::collections::HashSet<String> =
        desired_rules.iter().cloned().collect();
    for r in existing_rules {
        if let Some(s) = r.as_str() {
            let (normalized, _) =
                crate::mihomo::rewrite_clash_rule_target_group(s, "Google-Fixed", "Claude-Fixed");
            if desired_set.contains(normalized.as_str())
                || removable_rules.contains(normalized.as_str())
            {
                continue;
            }
            let is_binance_rule = crate::mihomo::rule_references_group(&normalized, "Binance-Proxy");
            let parts: Vec<&str> = normalized.split(',').collect();
            if !is_binance_rule && !normalized.starts_with("AND,") && parts.len() >= 3 {
                let rule_key = format!(
                    "{},{}",
                    parts[0].trim().to_ascii_lowercase(),
                    parts[1].trim().to_ascii_lowercase()
                );
                if managed_keys.contains(&rule_key) {
                    continue;
                }
            }
            if !emitted_rules.insert(normalized.clone()) {
                continue;
            }
            new_rules.push(serde_yaml::Value::String(normalized));
            continue;
        }
        new_rules.push(r);
    }

    // 3b. 先完成全部规则改写，再决定移除或保留旧 Google-Fixed 组（仅当无其他组且无残余规则引用时才删除，绝不触发 Mihomo 校验失败）
    if let Some(gpos) = groups_seq.iter().position(|g| {
        g.get("name")
            .and_then(|n| n.as_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("google-fixed"))
    }) {
        let orig_name = groups_seq[gpos]
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("Google-Fixed")
            .to_string();
        let referenced_by_other_group = groups_seq.iter().enumerate().any(|(idx, g)| {
            idx != gpos
                && g.get("proxies")
                    .and_then(|v| v.as_sequence())
                    .is_some_and(|seq| {
                        seq.iter()
                            .any(|p| p.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&orig_name)))
                    })
        });
        let referenced_by_rule = new_rules.iter().any(|r| {
            r.as_str()
                .is_some_and(|s| crate::mihomo::rule_references_group(s, &orig_name))
        });
        if referenced_by_other_group || referenced_by_rule {
            let mut merged_google = serde_yaml::Mapping::new();
            merged_google.insert(
                serde_yaml::Value::String("name".into()),
                serde_yaml::Value::String(orig_name),
            );
            merged_google.insert(
                serde_yaml::Value::String("type".into()),
                serde_yaml::Value::String("select".into()),
            );
            merged_google.insert(
                serde_yaml::Value::String("proxies".into()),
                serde_yaml::Value::Sequence(vec![serde_yaml::Value::String("Claude-Fixed".into())]),
            );
            groups_seq[gpos] = serde_yaml::Value::Mapping(merged_google);
        } else {
            groups_seq.remove(gpos);
        }
    }
    map.insert(pg_key, serde_yaml::Value::Sequence(groups_seq));
    map.insert(rules_key, serde_yaml::Value::Sequence(new_rules));

    // 4. 强制关闭 Clash 内核 IPv6 与 DNS 侧 IPv6 防泄漏，同步加固运行态 sniffer 与 fake-ip-filter 清洗，并排雷旧版海外 DoH fallback DNS 死锁
    map.insert(
        serde_yaml::Value::String("ipv6".into()),
        serde_yaml::Value::Bool(false),
    );
    let dns_key = serde_yaml::Value::String("dns".into());
    if let Some(dns_map) = map.get_mut(&dns_key).and_then(|v| v.as_mapping_mut()) {
        dns_map.insert(
            serde_yaml::Value::String("ipv6".into()),
            serde_yaml::Value::Bool(false),
        );
    }
    let _ = harden_sniffer_and_fake_ip_filter_in_yaml_value(doc);
    let _ = sanitize_clash_dns_deadlock_in_yaml_value(doc, true);

    Ok(safe_count)
}

/// T-102：从合规候选节点中挑选最佳节点（优先深度核验最优，其次按原生/ISP 与合规地区打分，绝不盲抄其他策略组旧节点）
pub fn pick_best_compliant_node(candidates: &[String]) -> Option<String> {
    if let Some(best) = crate::mihomo::pick_best_verified_node(candidates) {
        if !best.is_empty() && !is_blocked_node_name(&best) {
            return Some(best);
        }
    }
    let mut best_score = i32::MIN;
    let mut best_name: Option<String> = None;
    for name in candidates {
        if name.is_empty()
            || is_blocked_node_name(name)
            || name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
        {
            continue;
        }
        let lower = name.to_lowercase();
        let mut score = 0i32;
        if lower.contains("原生") || lower.contains("住宅") || lower.contains("isp") || lower.contains("家宽") {
            score += 40;
        }
        if lower.contains("ai") || lower.contains("claude") || lower.contains("流媒体") {
            score += 15;
        }
        if lower.contains("美国") || lower.contains("us") || lower.contains("日本") || lower.contains("jp")
            || lower.contains("新加坡") || lower.contains("sg") || lower.contains("澳大利亚") || lower.contains("au")
            || lower.contains("英国") || lower.contains("uk") || lower.contains("德国") || lower.contains("de")
        {
            score += 20;
        }
        if score > best_score {
            best_score = score;
            best_name = Some(name.clone());
        }
    }
    best_name
}

/// 纯函数（T-102）：更新 Clash Verge `profiles.yaml` 中当前活跃订阅的 `selected` 列表：
/// 1) 强制将 `{ name: "Claude-Fixed", now: target_node }` 写入首位（index 0）；
/// 2) 同步将 `synced_groups`（如订阅原主组「DemoAirport」）更新为同一 `target_node`，保持 Clash 客户端与工具 100% 一致。
pub fn patch_profiles_yaml_selected(
    raw: &str,
    target_node: &str,
    synced_groups: &[String],
) -> Result<String, String> {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(raw).map_err(|e| format!("解析 profiles.yaml 失败: {e}"))?;
    let current_uid = doc
        .get("current")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "profiles.yaml 缺少 current 活跃订阅字段".to_string())?;
    let items = doc
        .get_mut("items")
        .and_then(|v| v.as_sequence_mut())
        .ok_or_else(|| "profiles.yaml 缺少 items 列表".to_string())?;

    let mut updated = false;
    for item in items.iter_mut() {
        let uid = item.get("uid").and_then(|v| v.as_str()).unwrap_or("");
        if uid != current_uid {
            continue;
        }
        let map = item
            .as_mapping_mut()
            .ok_or_else(|| "活跃订阅节点不是有效映射".to_string())?;
        let sel_key = serde_yaml::Value::String("selected".into());
        let old_seq = map
            .get(&sel_key)
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default();

        let mut new_seq: Vec<serde_yaml::Value> = Vec::new();
        let make_entry = |group_name: &str, now_node: &str| {
            let mut m = serde_yaml::Mapping::new();
            m.insert(
                serde_yaml::Value::String("name".into()),
                serde_yaml::Value::String(group_name.into()),
            );
            m.insert(
                serde_yaml::Value::String("now".into()),
                serde_yaml::Value::String(now_node.into()),
            );
            serde_yaml::Value::Mapping(m)
        };

        // 首位固定写入 Claude-Fixed
        new_seq.push(make_entry("Claude-Fixed", target_node));

        // 紧接着写入同步后的主策略组（去重）
        let mut seen = std::collections::HashSet::new();
        seen.insert("Claude-Fixed".to_string());
        for g in synced_groups {
            if g.is_empty() || seen.contains(g) {
                continue;
            }
            new_seq.push(make_entry(g, target_node));
            seen.insert(g.clone());
        }

        // 保留其余历史策略组选中项（不破坏用户其他分流组）
        for entry in old_seq {
            let name = entry
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() || seen.contains(&name) {
                continue;
            }
            seen.insert(name);
            new_seq.push(entry);
        }

        map.insert(sel_key, serde_yaml::Value::Sequence(new_seq));
        updated = true;
        break;
    }

    if !updated {
        return Err(format!("profiles.yaml 中未找到 current={current_uid} 对应订阅"));
    }
    serde_yaml::to_string(&doc).map_err(|e| format!("序列化 profiles.yaml 失败: {e}"))
}

/// 将 `Claude-Fixed` 置顶并同步选中节点写入磁盘 `profiles.yaml`
pub fn sync_clash_profiles_selected(dir: &Path, target_node: &str, synced_groups: &[String]) {
    let path = dir.join("profiles.yaml");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(patched) = patch_profiles_yaml_selected(&raw, target_node, synced_groups) {
            let _ = atomic_write_text(&path, &patched);
        }
    }
}

/// T-102 核心双向同步引擎：
/// 1) 在 Mihomo 内核将 Claude-Fixed 切换到 `target_node`；
/// 2) 仅同步订阅唯一主 Selector 组（由 `pick_primary_user_selector_group` 选出，严格隔离 Binance/币安/OKX/交易所/流媒体等全部独立分流组）；
/// 3) 若处于 GLOBAL 模式，自动把 GLOBAL 锁回 Claude-Fixed；
/// 4) 回写磁盘 `profiles.yaml`，将 `Claude-Fixed` 置于 `selected[0]`。
pub async fn sync_clash_selection_everywhere(
    endpoint: &MihomoEndpoint,
    target_node: &str,
) -> Result<Vec<String>, String> {
    let mut synced_groups = Vec::new();
    crate::engines::node_lock::record_intentional_node_switch(target_node);
    if let Err(err) = select_proxy_in_group(endpoint, "Claude-Fixed", target_node).await {
        crate::engines::node_lock::clear_intentional_node_switch_if(target_node);
        return Err(err);
    }

    if let Ok(proxies) = fetch_proxies_raw(endpoint).await {
        if let Some(primary_group) = crate::mihomo::pick_primary_user_selector_group(&proxies) {
            if let Some(v) = proxies.get(&primary_group) {
                let contains_target = v
                    .get("all")
                    .and_then(|a| a.as_array())
                    .map(|arr| arr.iter().any(|x| x.as_str() == Some(target_node)))
                    .unwrap_or(false);
                if contains_target {
                    let cur_now = v.get("now").and_then(|n| n.as_str()).unwrap_or("");
                    if cur_now != target_node {
                        let _ = select_proxy_in_group(endpoint, &primary_group, target_node).await;
                    }
                    synced_groups.push(primary_group);
                }
            }
        }
        if let Ok(m_cfg) = fetch_configs(endpoint).await {
            if m_cfg.mode.eq_ignore_ascii_case("global") {
                let global_now = extract_proxy_group(&proxies, "GLOBAL")
                    .map(|gg| gg.now)
                    .unwrap_or_default();
                if !global_now.eq_ignore_ascii_case("Claude-Fixed") {
                    let _ = select_proxy_in_group(endpoint, "GLOBAL", "Claude-Fixed").await;
                }
            }
        }
    }

    if let Some(dir) = clash_verge_config_dir() {
        sync_clash_profiles_selected(&dir, target_node, &synced_groups);
    }
    Ok(synced_groups)
}

/// 可配置版热注入：根据守卫配置 `lock_cf_and_stripe` 与自定义域同步无损更新 Script.js 并热重载 clash-verge.yaml
#[cfg(test)]
async fn apply_clash_rules_directly_and_reload_with_options(
    endpoint: &MihomoEndpoint,
    lock_cf_and_stripe: bool,
) -> Result<String, String> {
    apply_clash_rules_directly_and_reload_with_custom(
        endpoint,
        lock_cf_and_stripe,
        &[],
        &[],
        &[],
        None,
    )
    .await
}

async fn apply_clash_rules_directly_and_reload_with_custom(
    endpoint: &MihomoEndpoint,
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    removed_rules: &[String],
    preferred_locked_node: Option<&str>,
) -> Result<String, String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;

    // 1. 持久化全局 Script.js（标记块无损更新，完整保留用户自定义 AGY / Google 扩展段）
    let script_note = write_clash_override_script_with_custom(
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
    )?;

    // 2. 自动排查并修复当前订阅损坏的空扩展脚本（如缺 return config 的脚本会吞掉全局 Script.js）
    let (repaired_note, saved_profile_node) = repair_broken_active_profile_script(&dir);

    // 3. 优先采用持久化锁定的合规节点（防止后台深测临时切节点时被误抓成主选节点并污染主策略组）；
    // 其次才保留已存在 Claude-Fixed 的当前合规节点；首次建组绝不盲抄其他策略组节点，统一走最佳合规节点算法
    let proxies_before = fetch_proxies_raw(endpoint).await.ok();
    let locked_candidate = preferred_locked_node
        .map(str::trim)
        .filter(|n| !n.is_empty() && !is_blocked_node_name(n))
        .map(|s| s.to_string());
    let live_candidate = if crate::mihomo::is_deep_audit_running() {
        None
    } else {
        proxies_before.as_ref().and_then(|pm| {
            extract_proxy_group(pm, "Claude-Fixed")
                .map(|g| g.now)
                .filter(|n| !n.is_empty() && !is_blocked_node_name(n))
        })
    };
    let preferred_node = locked_candidate.or(live_candidate).or(saved_profile_node);

    // 4. 直接读取并合并写入 clash-verge.yaml（事务性热重载：带 GEOSITE 失败自动剥离降级重试，仍失败则无条件回滚原磁盘文件）
    let runtime_yaml = dir.join("clash-verge.yaml");
    if !runtime_yaml.exists() {
        return Err("未找到 clash-verge.yaml 生效配置文件".to_string());
    }
    let raw_yaml = fs::read_to_string(&runtime_yaml)
        .map_err(|e| format!("读取 clash-verge.yaml 失败: {e}"))?;
    let base_doc: serde_yaml::Value =
        serde_yaml::from_str(raw_yaml.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("解析 clash-verge.yaml 失败: {e}"))?;
    let mut doc = base_doc.clone();
    let has_geosite_dat = has_valid_geosite_dat(&dir, Some(&base_doc));
    let safe_count = inject_claude_fixed_into_yaml_value_full(
        &mut doc,
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        removed_rules,
        has_geosite_dat,
    )?;

    let bak_yaml = dir.join("clash-verge.yaml.fd-bak");
    if !bak_yaml.exists() {
        let _ = fs::copy(&runtime_yaml, &bak_yaml);
    }
    let merged_yaml = serde_yaml::to_string(&doc)
        .map_err(|e| format!("序列化 clash-verge.yaml 失败: {e}"))?;
    atomic_write_text(&runtime_yaml, &merged_yaml)
        .map_err(|e| format!("写入 clash-verge.yaml 失败: {e}"))?;

    // 5. 通过 Mihomo API 直接提交完整 YAML payload 强制热重载生效（失败自动降级去 GEOSITE 重试，最终失败无条件回滚磁盘）
    let mut script_note = script_note;
    if let Err(first_err) = reload_config_via_payload(endpoint, &merged_yaml).await {
        let mut recovered = false;
        if has_geosite_dat {
            let mut fallback_doc = base_doc;
            if inject_claude_fixed_into_yaml_value_full(
                &mut fallback_doc,
                lock_cf_and_stripe,
                custom_claude_domains,
                custom_reject_domains,
                removed_rules,
                false,
            )
            .is_ok()
            {
                if let Ok(fallback_yaml) = serde_yaml::to_string(&fallback_doc) {
                    if atomic_write_text(&runtime_yaml, &fallback_yaml).is_ok()
                        && reload_config_via_payload(endpoint, &fallback_yaml)
                            .await
                            .is_ok()
                    {
                        recovered = true;
                        let _ = write_clash_override_script_with_custom_and_geosite(
                            lock_cf_and_stripe,
                            custom_claude_domains,
                            custom_reject_domains,
                            Some(false),
                        );
                        script_note = format!(
                            "{script_note}；检测到 geosite.dat 不兼容已自动降级为纯域名规则并热重载成功"
                        );
                    }
                }
            }
        }
        if !recovered {
            let _ = atomic_write_text(&runtime_yaml, &raw_yaml);
            return Err(format!(
                "Mihomo 热重载拒绝了配置文件（已自动原子回滚磁盘 clash-verge.yaml 原文件）：{first_err}"
            ));
        }
    }
    // 热重载成功后再持久化关闭 config.yaml 顶层 ipv6: false
    let _ = sync_clash_ipv6_to_disk(false);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 6. 恢复 Claude-Fixed 历史合规节点；若是首次建组，按最佳合规节点算法择优，并同步 Clash 主组与 profiles.yaml selected[0]=Claude-Fixed
    let mut chosen_node_note = String::new();
    if let Ok(proxies_after) = fetch_proxies_raw(endpoint).await {
        if let Some(g) = extract_proxy_group(&proxies_after, "Claude-Fixed") {
            let target_node = preferred_node
                .filter(|p| g.all.iter().any(|n| n == p))
                .or_else(|| pick_best_compliant_node(&g.all));
            if let Some(pref) = target_node.as_deref() {
                if let Ok(synced) = sync_clash_selection_everywhere(endpoint, pref).await {
                    if g.now != pref {
                        crate::mihomo::reset_node_drift_history(pref);
                    }
                    let sync_hint = if synced.is_empty() {
                        String::new()
                    } else {
                        format!("，已同步 Clash「{}」一致", synced.join(" / "))
                    };
                    chosen_node_note = format!("，默认锁定最佳合规节点「{pref}」{sync_hint}");
                }
            }
        }
    }

    let extra = repaired_note
        .map(|n| format!("（{n}）"))
        .unwrap_or_default();
    crate::logger::log_info(
        "preflight",
        format!(
            "Clash 策略组注入完成: config_dir={} safe_count={safe_count} lock_cf_stripe={lock_cf_and_stripe} script_note={script_note}",
            dir.display()
        ),
    );
    Ok(format!(
        "已直接写入 Claude-Fixed 策略组（{safe_count} 个合规节点/节点池{chosen_node_note}）与最新版 Claude 分流/遥测规则并热重载立即生效{extra}（{script_note}）。"
    ))
}

/// 守卫配置切换 `lock_cf_and_stripe_to_claude` 开关时触发的无感热同步：
/// - Clash 在线且已有 `Claude-Fixed` 策略组：立即同步无损更新 `Script.js` 并热重载 `clash-verge.yaml`；
/// - Clash 离线但本地存在含 `Claude-Fixed` 的 `Script.js`：同步无损更新 `Script.js`。
pub async fn sync_clash_rules_for_config(cfg: &AppConfig) -> Result<Option<String>, String> {
    sync_clash_rules_for_config_with_removed(cfg, &[]).await
}

/// ND-05：同步自定义域名变更到 Script.js 与 clash-verge.yaml，并支持显式移除被撤出的旧规则行
pub async fn sync_clash_rules_for_config_with_removed(
    cfg: &AppConfig,
    removed_rules: &[String],
) -> Result<Option<String>, String> {
    if let Some(ep) = discover_endpoint().await {
        if let Ok(proxies) = fetch_proxies_raw(&ep).await {
            if extract_proxy_group(&proxies, "Claude-Fixed").is_some() {
                let msg = apply_clash_rules_directly_and_reload_with_custom(
                    &ep,
                    cfg.lock_cf_and_stripe_to_claude,
                    &cfg.custom_claude_domains,
                    &cfg.custom_reject_domains,
                    removed_rules,
                    cfg.locked_node_for_ip.as_deref(),
                )
                .await?;
                return Ok(Some(msg));
            }
        }
    }
    if let Some(dir) = clash_verge_config_dir() {
        let script_path = dir.join("profiles").join("Script.js");
        if script_path.exists()
            && fs::read_to_string(&script_path)
                .map(|s| s.contains("Claude-Fixed"))
                .unwrap_or(false)
        {
            let note = write_clash_override_script_with_custom(
                cfg.lock_cf_and_stripe_to_claude,
                &cfg.custom_claude_domains,
                &cfg.custom_reject_domains,
            )?;
            return Ok(Some(note));
        }
    }
    Ok(None)
}

/// 判断 `dns.fallback` 是否精确命中旧版 FDtools 默认强行注入的海外 DoH 死锁指纹
pub fn is_legacy_guard_injected_fallback(seq: &[serde_yaml::Value]) -> bool {
    if seq.len() != 2 {
        return false;
    }
    let items: Vec<&str> = seq.iter().filter_map(|v| v.as_str()).map(str::trim).collect();
    items.len() == 2
        && items.contains(&"https://1.1.1.1/dns-query")
        && items.contains(&"https://8.8.8.8/dns-query")
}

/// 纯函数：检测 `clash-verge.yaml` 是否存在 DNS 鸡生蛋死锁风险（旧版注入的海外 DoH `fallback` 且缺少 `proxy-server-nameserver`）
pub fn detect_clash_yaml_dns_deadlock(raw_yaml: &str) -> bool {
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(raw_yaml.trim_start_matches('\u{feff}'))
    else {
        return false;
    };
    let Some(dns_map) = doc.get("dns").and_then(|v| v.as_mapping()) else {
        return false;
    };
    let has_legacy_fb = dns_map
        .get(serde_yaml::Value::String("fallback".into()))
        .and_then(|v| v.as_sequence())
        .map(|s| is_legacy_guard_injected_fallback(s))
        .unwrap_or(false);
    if !has_legacy_fb {
        return false;
    }
    let has_psn = dns_map
        .get(serde_yaml::Value::String("proxy-server-nameserver".into()))
        .and_then(|v| v.as_sequence())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    !has_psn
}

/// 纯函数：检测持久化 `Script.js` 是否含旧版强注海外 DoH `fallback` 的死锁代码（仅扫非注释行）
pub fn detect_script_js_dns_deadlock(script_raw: &str) -> bool {
    script_raw.lines().any(|line| {
        let trimmed = line.trim_start();
        !trimmed.starts_with("//")
            && !trimmed.starts_with('*')
            && !trimmed.starts_with("/*")
            && trimmed.contains("config.dns.fallback")
            && trimmed.contains("1.1.1.1/dns-query")
            && trimmed.contains("8.8.8.8/dns-query")
    })
}

/// 纯函数：排雷 Clash 配置中的 DNS 死锁隐患
/// - 若 `remove_legacy_guard_fallback == true` 且 `dns.fallback` 精确命中旧版默认强注的 `1.1.1.1/8.8.8.8` DoH（且未配 `proxy-server-nameserver`），直接剥离；
/// - 若保留了用户/机场自有 `dns.fallback` 但缺少 `proxy-server-nameserver`，自动补齐国内直连 DNS 解析节点域名防止鸡生蛋死锁。
pub fn sanitize_clash_dns_deadlock_in_yaml_value(
    doc: &mut serde_yaml::Value,
    remove_legacy_guard_fallback: bool,
) -> bool {
    let Some(map) = doc.as_mapping_mut() else {
        return false;
    };
    let dns_key = serde_yaml::Value::String("dns".into());
    let Some(dns_map) = map.get_mut(&dns_key).and_then(|v| v.as_mapping_mut()) else {
        return false;
    };
    let mut changed = false;
    let fb_key = serde_yaml::Value::String("fallback".into());
    let psn_key = serde_yaml::Value::String("proxy-server-nameserver".into());
    let has_psn = dns_map
        .get(&psn_key)
        .and_then(|v| v.as_sequence())
        .map(|s| !s.is_empty())
        .unwrap_or(false);

    if remove_legacy_guard_fallback && !has_psn {
        let is_legacy = dns_map
            .get(&fb_key)
            .and_then(|v| v.as_sequence())
            .map(|s| is_legacy_guard_injected_fallback(s))
            .unwrap_or(false);
        if is_legacy {
            dns_map.remove(&fb_key);
            changed = true;
        }
    }

    let still_has_fb = dns_map
        .get(&fb_key)
        .and_then(|v| v.as_sequence())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let respect_rules_on = dns_map
        .get(serde_yaml::Value::String("respect-rules".into()))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if (still_has_fb || respect_rules_on) && !has_psn {
        dns_map.insert(
            psn_key,
            serde_yaml::Value::Sequence(vec![
                serde_yaml::Value::String("223.5.5.5".into()),
                serde_yaml::Value::String("119.29.29.29".into()),
            ]),
        );
        changed = true;
    }
    changed
}

/// 唯一原语：判定 `dns.fake-ip-filter` 条目是否会令 Claude/KYC/支付/OAuth/Google/AGY/STUN/探针域绕过 Fake-IP
fn is_unsafe_fake_ip_bypass_entry(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    let is_wildcard_bypass = matches!(
        low.as_str(),
        "*" | "+" | "+.*" | "*.*"
            | "+.com" | "*.com" | "+.ai" | "*.ai"
            | "+.net" | "*.net" | "+.org" | "*.org"
            | "+.de" | "*.de" | "+.gg" | "*.gg"
            | "+.co" | "*.co" | "+.io" | "*.io"
            | "+.goog" | "*.goog"
            | "+.google.com" | "*.google.com"
            | "+.googleapis.com" | "*.googleapis.com"
            | "+.googleapis.cn" | "*.googleapis.cn"
            | "+.gstatic.com" | "*.gstatic.com"
            | "+.gstatic.cn" | "*.gstatic.cn"
            | "+.l.google.com" | "*.l.google.com"
            | "+.apple.com" | "*.apple.com"
            | "geosite:google" | "geosite:youtube" | "geosite:apple" | "geosite:category-ai-!cn"
    ) || low.starts_with("geosite:geolocation-!cn")
        || low.starts_with("rule-set:")
        || low.contains("stun.");
    let is_sensitive_domain = low.contains("claude")
        || low.contains("anthropic")
        || low.contains("clau.de")
        || low.contains("withpersona")
        || low.contains("persona.co")
        || low.contains("hcaptcha")
        || low.contains("stripe")
        || low.contains("cloudflare")
        || low.contains("link.com")
        || low.contains("b-cdn.net")
        || low.contains("ip-api")
        || low.contains("ipapi")
        || low.contains("ipinfo")
        || low.contains("accounts.google.com")
        || low.contains("oauth2.googleapis.com")
        || low.contains("appleid.apple.com")
        || low.contains("mtalk.google.com")
        || low.contains("dl.google.com")
        || low.contains("dl.l.google.com")
        || low.contains("lens.l.google.com")
        || low.contains("services.googleapis.cn")
        || low.contains("gstatic.com")
        || low.contains("gstatic.cn")
        || low.contains("antigravity.google")
        || low.contains("youtube.com")
        || low.contains("googlevideo.com");
    is_wildcard_bypass || is_sensitive_domain
}

/// 唯一原语：判定 `sniffer.skip-domain` 条目是否会令关键域名跳过 Mihomo TLS 嗅探（与 JS 覆写脚本 1:1 同步）
fn is_unsafe_sniffer_skip_entry(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "*" | "+" | "+.*" | "*.*"
            | "+.com" | "*.com" | "+.ai" | "*.ai"
            | "+.net" | "*.net" | "+.org" | "*.org"
            | "+.de" | "*.de" | "+.gg" | "*.gg"
            | "+.co" | "*.co" | "+.io" | "*.io"
            | "+.goog" | "*.goog"
            | "+.google.com" | "*.google.com"
            | "+.googleapis.com" | "*.googleapis.com"
            | "+.googleapis.cn" | "*.googleapis.cn"
            | "+.gstatic.com" | "*.gstatic.com"
            | "+.gstatic.cn" | "*.gstatic.cn"
            | "+.l.google.com" | "*.l.google.com"
            | "+.apple.com" | "*.apple.com"
    ) || low.starts_with("geosite:")
        || low.starts_with("rule-set:")
        || low.contains("claude")
        || low.contains("anthropic")
        || low.contains("clau.de")
        || low.contains("withpersona")
        || low.contains("persona.co")
        || low.contains("stripe")
        || low.contains("hcaptcha")
        || low.contains("cloudflare")
        || low.contains("link.com")
        || low.contains("b-cdn.net")
        || low.contains("ip-api")
        || low.contains("ipapi")
        || low.contains("ipinfo")
        || low.contains("accounts.google.com")
        || low.contains("oauth2.googleapis.com")
        || low.contains("appleid.apple.com")
        || low.contains("mtalk.google.com")
        || low.contains("dl.google.com")
        || low.contains("lens.l.google.com")
        || low.contains("services.googleapis.cn")
        || low.contains("antigravity.google")
}

/// 唯一原语：统一加固 Clash YAML 中的 `dns`（fake-ip-filter / fallback-filter）与 `sniffer`（消除两处重复逻辑）
fn harden_dns_and_sniffer_in_yaml_value(
    doc: &mut serde_yaml::Value,
    ensure_full_fake_ip_dns: bool,
) -> Result<(), String> {
    let Some(map) = doc.as_mapping_mut() else {
        return if ensure_full_fake_ip_dns {
            Err("clash-verge.yaml 根节点不是有效的 YAML 映射".to_string())
        } else {
            Ok(())
        };
    };
    let dns_key = serde_yaml::Value::String("dns".into());
    if ensure_full_fake_ip_dns || map.get(&dns_key).and_then(|v| v.as_mapping()).is_some() {
        let mut dns_map = map
            .get(&dns_key)
            .and_then(|v| v.as_mapping())
            .cloned()
            .unwrap_or_default();
        if ensure_full_fake_ip_dns {
            dns_map.insert(
                serde_yaml::Value::String("enable".into()),
                serde_yaml::Value::Bool(true),
            );
            dns_map.insert(
                serde_yaml::Value::String("ipv6".into()),
                serde_yaml::Value::Bool(false),
            );
            dns_map.insert(
                serde_yaml::Value::String("enhanced-mode".into()),
                serde_yaml::Value::String("fake-ip".into()),
            );
            let range_key = serde_yaml::Value::String("fake-ip-range".into());
            if dns_map
                .get(&range_key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                dns_map.insert(
                    range_key,
                    serde_yaml::Value::String("198.18.0.1/16".into()),
                );
            }
            let ns_key = serde_yaml::Value::String("nameserver".into());
            let has_ns = dns_map
                .get(&ns_key)
                .and_then(|v| v.as_sequence())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if !has_ns {
                dns_map.insert(
                    ns_key,
                    serde_yaml::Value::Sequence(vec![
                        serde_yaml::Value::String("223.5.5.5".into()),
                        serde_yaml::Value::String("119.29.29.29".into()),
                    ]),
                );
            }
        }
        dns_map.insert(
            serde_yaml::Value::String("fake-ip-filter-mode".into()),
            serde_yaml::Value::String("blacklist".into()),
        );
        let fip_filter_key = serde_yaml::Value::String("fake-ip-filter".into());
        let existing_fip_filter = dns_map
            .get(&fip_filter_key)
            .and_then(|v| v.as_sequence())
            .cloned();
        if let Some(seq) = existing_fip_filter.filter(|s| !s.is_empty()) {
            let cleaned: Vec<serde_yaml::Value> = seq
                .into_iter()
                .filter(|item| {
                    item.as_str()
                        .map(|s| !is_unsafe_fake_ip_bypass_entry(s))
                        .unwrap_or(true)
                })
                .collect();
            dns_map.insert(fip_filter_key, serde_yaml::Value::Sequence(cleaned));
        } else if ensure_full_fake_ip_dns {
            dns_map.insert(
                fip_filter_key,
                serde_yaml::Value::Sequence(
                    [
                        "*.lan",
                        "*.local",
                        "localhost.ptlogin2.qq.com",
                        "time.windows.com",
                        "time.nist.gov",
                        "ntp.*.com",
                    ]
                    .into_iter()
                    .map(|s| serde_yaml::Value::String(s.into()))
                    .collect(),
                ),
            );
        }
        // 若原订阅已配置 dns.fallback-filter，补充 Google 后缀防国内 DNS 污染（绝不凭空创建 fallback）
        let ff_key = serde_yaml::Value::String("fallback-filter".into());
        if let Some(ff_map) = dns_map.get_mut(&ff_key).and_then(|v| v.as_mapping_mut()) {
            let dom_key = serde_yaml::Value::String("domain".into());
            let mut dom_seq = ff_map
                .get(&dom_key)
                .and_then(|v| v.as_sequence())
                .cloned()
                .unwrap_or_default();
            for &suffix in GOOGLE_FALLBACK_FILTER_DOMAINS {
                if !dom_seq.iter().any(|v| v.as_str() == Some(suffix)) {
                    dom_seq.push(serde_yaml::Value::String(suffix.into()));
                }
            }
            ff_map.insert(dom_key, serde_yaml::Value::Sequence(dom_seq));
        }
        map.insert(dns_key, serde_yaml::Value::Mapping(dns_map));
    }

    // 默认开启安全版 Mihomo sniffer（反制常规浏览器 DoH 域名丢失，强制清洗 skip-domain 并确保 TLS 443 开启）
    let sniffer_key = serde_yaml::Value::String("sniffer".into());
    let mut sniffer_map = map
        .get(&sniffer_key)
        .and_then(|v| v.as_mapping())
        .cloned()
        .unwrap_or_default();
    sniffer_map.insert(
        serde_yaml::Value::String("enable".into()),
        serde_yaml::Value::Bool(true),
    );
    sniffer_map.insert(
        serde_yaml::Value::String("force-dns-mapping".into()),
        serde_yaml::Value::Bool(true),
    );
    sniffer_map.insert(
        serde_yaml::Value::String("parse-pure-ip".into()),
        serde_yaml::Value::Bool(true),
    );
    let override_dest_key = serde_yaml::Value::String("override-destination".into());
    if !sniffer_map.contains_key(&override_dest_key) {
        sniffer_map.insert(override_dest_key, serde_yaml::Value::Bool(false));
    }
    let sniff_key = serde_yaml::Value::String("sniff".into());
    let mut sniff_protocols = sniffer_map
        .get(&sniff_key)
        .and_then(|v| v.as_mapping())
        .cloned()
        .unwrap_or_default();
    if ensure_full_fake_ip_dns {
        let http_key = serde_yaml::Value::String("HTTP".into());
        let http_has_ports = sniff_protocols
            .get(&http_key)
            .and_then(|v| v.get("ports"))
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| !s.is_empty());
        if !http_has_ports {
            let mut http_cfg = serde_yaml::Mapping::new();
            http_cfg.insert(
                serde_yaml::Value::String("ports".into()),
                serde_yaml::Value::Sequence(vec![
                    serde_yaml::Value::Number(80.into()),
                    serde_yaml::Value::String("8080-8880".into()),
                ]),
            );
            sniff_protocols.insert(http_key, serde_yaml::Value::Mapping(http_cfg));
        }
    }
    let tls_key = serde_yaml::Value::String("TLS".into());
    let mut tls_ports: Vec<serde_yaml::Value> = sniff_protocols
        .get(&tls_key)
        .and_then(|v| v.get("ports"))
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    let has_443 = tls_ports.iter().any(|p| {
        p.as_u64() == Some(443) || p.as_str().map(|s| s.trim() == "443").unwrap_or(false)
    });
    if !has_443 {
        tls_ports.insert(0, serde_yaml::Value::Number(443.into()));
        if ensure_full_fake_ip_dns && tls_ports.len() == 1 {
            tls_ports.push(serde_yaml::Value::Number(8443.into()));
        }
        let mut tls_cfg = sniff_protocols
            .get(&tls_key)
            .and_then(|v| v.as_mapping())
            .cloned()
            .unwrap_or_default();
        tls_cfg.insert(
            serde_yaml::Value::String("ports".into()),
            serde_yaml::Value::Sequence(tls_ports),
        );
        sniff_protocols.insert(tls_key, serde_yaml::Value::Mapping(tls_cfg));
    }
    sniffer_map.insert(sniff_key, serde_yaml::Value::Mapping(sniff_protocols));

    let skip_domain_key = serde_yaml::Value::String("skip-domain".into());
    let existing_skip = sniffer_map
        .get(&skip_domain_key)
        .and_then(|v| v.as_sequence())
        .cloned();
    if let Some(seq) = existing_skip.filter(|s| !s.is_empty()) {
        let cleaned_skip: Vec<serde_yaml::Value> = seq
            .into_iter()
            .filter(|item| {
                item.as_str()
                    .map(|s| !is_unsafe_sniffer_skip_entry(s))
                    .unwrap_or(true)
            })
            .collect();
        sniffer_map.insert(skip_domain_key, serde_yaml::Value::Sequence(cleaned_skip));
    } else if ensure_full_fake_ip_dns {
        sniffer_map.insert(
            skip_domain_key,
            serde_yaml::Value::Sequence(
                ["Mijia Cloud", "+.push.apple.com", "+.lan", "+.local"]
                    .into_iter()
                    .map(|s| serde_yaml::Value::String(s.into()))
                    .collect(),
            ),
        );
    }
    map.insert(sniffer_key, serde_yaml::Value::Mapping(sniffer_map));

    // TUN-01：与 claude-verge-override.js 1:1 同步硬化 YAML 中的 `tun` 段（清洗公网 route-exclude-address / 锁定 strict-route: true / 补齐 dns-hijack）
    let allow_tun_exclude = crate::config::load_config(&crate::config::default_config_path())
        .allow_tun_route_exclude;
    let tun_key = serde_yaml::Value::String("tun".into());
    if let Some(tun_map) = map.get_mut(&tun_key).and_then(|v| v.as_mapping_mut()) {
        if !allow_tun_exclude {
            tun_map.insert(
                serde_yaml::Value::String("strict-route".into()),
                serde_yaml::Value::Bool(true),
            );
            for ex_k in [
                "route-exclude-address",
                "inet4-route-exclude-address",
                "inet6-route-exclude-address",
            ] {
                let yk = serde_yaml::Value::String(ex_k.into());
                if let Some(seq) = tun_map.get(&yk).and_then(|v| v.as_sequence()).cloned() {
                    let cleaned: Vec<serde_yaml::Value> = seq
                        .into_iter()
                        .filter(|item| {
                            item.as_str()
                                .map(crate::mihomo::is_safe_private_or_reserved_cidr)
                                .unwrap_or(false)
                        })
                        .collect();
                    tun_map.insert(yk, serde_yaml::Value::Sequence(cleaned));
                }
            }
        }
        let pkg_k = serde_yaml::Value::String("exclude-package".into());
        if tun_map
            .get(&pkg_k)
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| !s.is_empty())
        {
            tun_map.insert(pkg_k, serde_yaml::Value::Sequence(Vec::new()));
        }
        let hj_k = serde_yaml::Value::String("dns-hijack".into());
        let mut hj_seq = tun_map
            .get(&hj_k)
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default();
        for req_hj in ["any:53", "tcp://any:53"] {
            if !hj_seq.iter().any(|v| v.as_str() == Some(req_hj)) {
                hj_seq.push(serde_yaml::Value::String(req_hj.into()));
            }
        }
        tun_map.insert(hj_k, serde_yaml::Value::Sequence(hj_seq));
    }

    if ensure_full_fake_ip_dns {
        let _ = sanitize_clash_dns_deadlock_in_yaml_value(doc, true);
    }
    Ok(())
}

/// 纯函数（BUG-P0-11 + E3 + DNS 死锁根治）：将 Fake-IP DNS 段安全写入 Clash 配置 YAML，
/// 关闭 `dns.ipv6`、保留用户原有 `nameserver`/`fallback`/`fake-ip-filter`，绝不强行注入海外 DoH `fallback` 触发 DNS 死锁。
pub fn inject_fake_ip_dns_into_yaml_value(doc: &mut serde_yaml::Value) -> Result<(), String> {
    harden_dns_and_sniffer_in_yaml_value(doc, true)
}

/// 供 `node_group` 运行态 YAML 注入复用的 sniffer + fake-ip-filter 加固原语（不破坏用户原有 nameserver）
fn harden_sniffer_and_fake_ip_filter_in_yaml_value(
    doc: &mut serde_yaml::Value,
) -> Result<(), String> {
    harden_dns_and_sniffer_in_yaml_value(doc, false)
}

/// 一键向 clash-verge.yaml 与全局 Script.js 写入 Fake-IP DNS 配置并热重载 Mihomo + 刷新 Windows DNS 缓存（重载前后自动保留 Claude-Fixed 原选节点）
async fn apply_fake_ip_dns_and_reload_with_options(
    lock_cf_and_stripe: bool,
) -> Result<String, String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    let saved_cfg = crate::config::load_config(&crate::config::default_config_path());
    let _ = write_clash_override_script_with_custom(
        lock_cf_and_stripe,
        &saved_cfg.custom_claude_domains,
        &saved_cfg.custom_reject_domains,
    );

    let runtime_yaml = dir.join("clash-verge.yaml");
    if !runtime_yaml.exists() {
        return Err("未找到 clash-verge.yaml 生效配置文件".to_string());
    }
    let raw_yaml = fs::read_to_string(&runtime_yaml)
        .map_err(|e| format!("读取 clash-verge.yaml 失败: {e}"))?;
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(raw_yaml.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("解析 clash-verge.yaml 失败: {e}"))?;
    inject_fake_ip_dns_into_yaml_value(&mut doc)?;
    let merged_yaml = serde_yaml::to_string(&doc)
        .map_err(|e| format!("序列化 clash-verge.yaml 失败: {e}"))?;
    atomic_write_text(&runtime_yaml, &merged_yaml)
        .map_err(|e| format!("写入 clash-verge.yaml 失败: {e}"))?;

    if let Some(ep) = discover_endpoint().await {
        // P1-A5：热重载前快照当前 Claude-Fixed 锁定节点，重载后立即恢复，防止节点静默跳回首项
        let prev_selected = fetch_proxies_raw(&ep)
            .await
            .ok()
            .and_then(|p| extract_proxy_group(&p, "Claude-Fixed"))
            .map(|g| g.now)
            .filter(|n| !n.is_empty() && !is_blocked_node_name(n));
        if let Err(reload_err) = reload_config_via_payload(&ep, &merged_yaml).await {
            let _ = atomic_write_text(&runtime_yaml, &raw_yaml);
            return Err(format!(
                "Fake-IP DNS 热重载失败（已自动回滚磁盘 clash-verge.yaml 原文件）：{reload_err}"
            ));
        }
        crate::engines::node_lock::restore_node_after_dns_reload(&ep, prev_selected.as_deref()).await;
        #[cfg(windows)]
        {
            let _ = tokio::task::spawn_blocking(|| {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = crate::config::system_command("ipconfig")
                    .creation_flags(CREATE_NO_WINDOW)
                    .arg("/flushdns")
                    .status();
            })
            .await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        Ok("已写入 dns.enhanced-mode: fake-ip 至 Clash 配置与全局脚本、热重载内核并刷新本地 DNS 缓存，正在复测 claude.ai 解析。".into())
    } else {
        Err("已将 Fake-IP DNS 写入磁盘配置，但 Clash Verge 当前未在线，无法热重载".into())
    }
}

/// 原子写文本文件（全仓统一委托至 crate::config::atomic_write_text_safe：重解析点防护 + Win32 MoveFileExW）
fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    crate::config::atomic_write_text_safe(path, content, "原子写入配置文件失败")
}

/// 同步更新 Clash Verge 磁盘配置中的 mode 字段（config.yaml / clash-verge.yaml），剥离 UTF-8 BOM 并原子落盘（不触发基线写入，供撤回与急救复用）
pub fn sync_clash_mode_to_disk_without_baseline(mode: &str) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        if let Ok(raw) = fs::read_to_string(&path) {
            let clean = raw.trim_start_matches('\u{feff}');
            let mut replaced = false;
            let mut out: Vec<String> = clean
                .lines()
                .map(|line| {
                    if !replaced && line.starts_with("mode:") {
                        replaced = true;
                        format!("mode: {mode}")
                    } else {
                        line.to_string()
                    }
                })
                .collect();
            if !replaced {
                out.push(format!("mode: {mode}"));
            }
            let _ = atomic_write_text(&path, &(out.join("\n") + "\n"));
        }
    }
    Ok(())
}

/// 同步更新 Clash Verge 磁盘配置中的 mode 字段（先执行 First-Write-Wins 基线捕获，防止覆盖原始 mode）
fn sync_clash_mode_to_disk(mode: &str) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    sync_clash_mode_to_disk_without_baseline(mode)
}

/// 同步更新 Clash Verge 磁盘配置（config.yaml / clash-verge.yaml）顶层 ipv6 字段：
/// 先执行 First-Write-Wins 基线捕获，再仅改顶层 `ipv6:` 行，绝不触碰缩进子键 `dns.ipv6`。
fn sync_clash_ipv6_to_disk(ipv6_enabled: bool) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        if let Ok(raw) = fs::read_to_string(&path) {
            if crate::rollback::read_top_level_yaml_bool(&raw, "ipv6") != Some(ipv6_enabled) {
                let updated =
                    crate::rollback::patch_top_level_yaml_bool(&raw, "ipv6", ipv6_enabled);
                let _ = atomic_write_text(&path, &updated);
            }
        }
    }
    Ok(())
}

/// 纯函数：更新 verge.yaml 的 enable_tun_mode，并在开启 TUN 时同步关闭 enable_system_proxy 防止双开
pub fn patch_verge_yaml_tun_and_sysproxy(
    raw: &str,
    tun_enabled: bool,
    disable_sysproxy: bool,
) -> String {
    let mut tun_replaced = false;
    let mut sys_replaced = false;
    let mut out: Vec<String> = raw
        .lines()
        .map(|line| {
            if !tun_replaced && line.starts_with("enable_tun_mode:") {
                tun_replaced = true;
                format!("enable_tun_mode: {tun_enabled}")
            } else if disable_sysproxy && !sys_replaced && line.starts_with("enable_system_proxy:") {
                sys_replaced = true;
                "enable_system_proxy: false".to_string()
            } else {
                line.to_string()
            }
        })
        .collect();
    if !tun_replaced {
        out.push(format!("enable_tun_mode: {tun_enabled}"));
    }
    if disable_sysproxy && !sys_replaced {
        out.push("enable_system_proxy: false".to_string());
    }
    out.join("\n") + "\n"
}

/// 关闭 Windows WinINET 系统代理开关（开启纯 TUN 模式前防系统代理与 TUN 双开残留；先记录原始 ProxyEnable 基线并立即广播刷新）
fn disable_windows_system_proxy_registry() {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        use winreg::RegKey;
        if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        ) {
            let orig_enable: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
            if orig_enable != 0 {
                crate::rollback::capture_clash_wininet_proxy_enable_if_needed(orig_enable);
                if inet.set_value("ProxyEnable", &0u32).is_ok() {
                    crate::rollback::notify_windows_env_and_inet_refresh();
                }
            }
        }
    }
}

/// 同步更新 Clash Verge verge.yaml 中的 enable_tun_mode（开启 TUN 时同步关闭系统代理防双开）
fn sync_clash_verge_tun_yaml(enabled: bool) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    let path = dir.join("verge.yaml");
    if let Ok(raw) = fs::read_to_string(&path) {
        let updated = patch_verge_yaml_tun_and_sysproxy(&raw, enabled, enabled);
        atomic_write_text(&path, &updated).map_err(|e| format!("更新 verge.yaml 失败: {e}"))?;
    }
    if enabled {
        disable_windows_system_proxy_registry();
    }
    Ok(())
}

/// 重启 Clash Verge 前快照当前 Claude-Fixed 选中的合规节点，防止重启后换节点
async fn snapshot_current_claude_node() -> Option<String> {
    let ep = discover_endpoint().await?;
    let proxies = fetch_proxies_raw(&ep).await.ok()?;
    extract_proxy_group(&proxies, "Claude-Fixed")
        .map(|g| g.now)
        .filter(|n| !n.is_empty() && !is_blocked_node_name(n))
}

/// Clash Verge 重启上线后自动核查并锁回 GLOBAL → Claude-Fixed 与用户锁定节点（锁定值优先于重启前快照，快照可能已是漂移节点；策略组丢失则自动补注入）
async fn ensure_claude_group_locked_after_restart(preferred_node: Option<&str>) -> String {
    let Some(ep) = discover_endpoint().await else {
        return String::new();
    };
    let mut proxies_opt = fetch_proxies_raw(&ep).await.ok();
    let has_group = proxies_opt
        .as_ref()
        .and_then(|pm| extract_proxy_group(pm, "Claude-Fixed"))
        .is_some();

    if !has_group {
        let saved_cfg = crate::config::load_config(&crate::config::default_config_path());
        if apply_clash_rules_directly_and_reload_with_custom(
            &ep,
            saved_cfg.lock_cf_and_stripe_to_claude,
            &saved_cfg.custom_claude_domains,
            &saved_cfg.custom_reject_domains,
            &[],
            preferred_node.or(saved_cfg.locked_node_for_ip.as_deref()),
        )
        .await
        .is_ok()
        {
            proxies_opt = fetch_proxies_raw(&ep).await.ok();
        }
    }

    let mut notes: Vec<String> = Vec::new();
    if let Some(proxies) = proxies_opt {
        if let Some(g) = extract_proxy_group(&proxies, "Claude-Fixed") {
            let target = crate::engines::node_lock::pick_locked_or_fallback_node(preferred_node, Some(&g.all))
                .or_else(|| {
                    if !g.now.is_empty() && !is_blocked_node_name(&g.now) {
                        Some(g.now.clone())
                    } else {
                        crate::mihomo::pick_best_verified_node(&g.all)
                    }
                });
            if let Some(t) = target.as_deref() {
                if sync_clash_selection_everywhere(&ep, t).await.is_ok() && g.now != t {
                    crate::mihomo::reset_node_drift_history(t);
                    notes.push(format!("已恢复并同步锁定节点「{t}」"));
                }
            }
        }
        if let Ok(m_cfg) = fetch_configs(&ep).await {
            if m_cfg.mode.eq_ignore_ascii_case("global") {
                let global_now = extract_proxy_group(&proxies, "GLOBAL")
                    .map(|gg| gg.now)
                    .unwrap_or_default();
                if !global_now.eq_ignore_ascii_case("Claude-Fixed")
                    && select_proxy_in_group(&ep, "GLOBAL", "Claude-Fixed")
                        .await
                        .is_ok()
                    {
                        notes.push("已自动将 GLOBAL 锁回 Claude-Fixed".to_string());
                    }
            }
        }
    }

    if notes.is_empty() {
        String::new()
    } else {
        format!("（{}）", notes.join("，"))
    }
}

/// 轮询等待 Clash Verge Mihomo 管道与本地代理端口上线（最多等待 max_wait_ms 毫秒）
async fn wait_clash_online_brief(max_wait_ms: u64) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_millis(max_wait_ms);
    loop {
        if let Some(ep) = discover_endpoint().await {
            let port = fetch_configs(&ep)
                .await
                .map(|c| c.mixed_port)
                .unwrap_or(7890);
            let open = tokio::task::spawn_blocking(move || {
                TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(250),
                )
                .is_ok()
            })
            .await
            .unwrap_or(false);
            if open {
                return true;
            }
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(450)).await;
    }
}

/// 安全开启 Clash TUN（严禁使用 taskkill /F 强杀 Clash 进程导致物理网卡残留 127.0.0.1 DNS）：
/// 1) 若 Clash 在线，优先通过 Mihomo API `PATCH /configs {"tun":{"enable":true}}` 热开启 TUN；
/// 2) 若 Clash 未运行，则安全拉起 Clash Verge 进程加载已写入的 `verge.yaml`；
/// 3) 等待 Wintun 虚拟网卡与内核状态就绪。
async fn enable_clash_tun_safely_without_kill(wait_tun: bool) -> bool {
    if let Some(ep) = discover_endpoint().await {
        if wait_tun {
            let _ = patch_tun_enabled(&ep, true).await;
        }
    } else {
        if !bring_clash_verge_to_front() {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        if !wait_clash_online_brief(9000).await {
            return false;
        }
        if wait_tun {
            if let Some(ep) = discover_endpoint().await {
                let _ = patch_tun_enabled(&ep, true).await;
            }
        }
    }

    if wait_tun {
        let deadline = std::time::Instant::now() + Duration::from_millis(4000);
        loop {
            let tun_ok = match discover_endpoint().await {
                Some(ep) => fetch_configs(&ep).await.map(|c| c.tun_enable).unwrap_or(false),
                None => false,
            };
            let adapter_ok = tokio::task::spawn_blocking(inspect_wintun_adapter)
                .await
                .ok()
                .flatten()
                .is_some();
            if tun_ok && adapter_ok {
                break;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    }
    true
}

/// 严禁再对第三方代理客户端执行 `taskkill /F` 强制硬杀，避免跳过退出钩子残留物理网卡 127.0.0.1 DNS。
async fn restart_clash_and_wait_online(wait_tun: bool) -> bool {
    enable_clash_tun_safely_without_kill(wait_tun).await
}

/// 检测本机是否已安装 Clash Verge Rev 客户端（供前端精准决定是否显示「下载安装」或「启动 Clash」）
pub(crate) fn is_clash_verge_installed() -> bool {
    #[cfg(windows)]
    {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join(r"Clash Verge\clash-verge.exe"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            candidates.push(PathBuf::from(pf86).join(r"Clash Verge\clash-verge.exe"));
        }
        if let Some(local_app) = dirs::data_local_dir() {
            candidates.push(local_app.join(r"Programs\Clash Verge\clash-verge.exe"));
            candidates.push(local_app.join(r"Clash Verge\clash-verge.exe"));
        }
        candidates.into_iter().any(|p| p.exists())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 安全降权启动或唤起已安装的 Clash Verge 主窗口到前台：
/// - 严禁以管理员 High IL 直接执行 `%LOCALAPPDATA%` 等用户可写目录程序或任意同名运行进程 `.Path`（封堵 LPE）；
/// - 所有候选路径先校验无重解析点，并统一经普通权限桌面外壳 `explorer.exe` 降权拉起（Clash Verge 单实例自动将已有窗口置前）。
fn bring_clash_verge_to_front() -> bool {
    #[cfg(windows)]
    {
        if !crate::process::is_windows_explorer_running() {
            return false;
        }
        let Some(explorer_exe) = crate::process::resolve_system_explorer_exe() else {
            return false;
        };
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join(r"Clash Verge\clash-verge.exe"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            candidates.push(PathBuf::from(pf86).join(r"Clash Verge\clash-verge.exe"));
        }
        if let Some(local_app) = dirs::data_local_dir() {
            candidates.push(local_app.join(r"Programs\Clash Verge\clash-verge.exe"));
            candidates.push(local_app.join(r"Clash Verge\clash-verge.exe"));
        }

        for path in candidates {
            if !path.is_file() {
                continue;
            }
            if crate::config::ensure_no_reparse_point_in_path(&path, "校验 Clash Verge 路径失败")
                .is_err()
            {
                continue;
            }
            // 通过当前会话受保护的 %SystemRoot%\explorer.exe 委派执行，彻底杜绝 High IL 继承与 CWD 劫持
            if Command::new(&explorer_exe).arg(&path).spawn().is_ok() {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_range_check_exact_cidr() {
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 14)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 17, 255, 255)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(104, 18, 32, 47)));
    }

    #[test]
    fn masks_ipv4_and_ipv6_without_leaking_full_ip() {
        assert_eq!(mask_ip_address("104.28.192.44"), "104.28.xx.xx");
        assert_eq!(mask_ip_address("2606:4700:4700::1111"), "2606:4700:****");
    }

    #[test]
    fn detects_third_party_anthropic_base_url() {
        assert!(!is_third_party_base_url(""));
        assert!(!is_third_party_base_url("https://api.anthropic.com"));
        assert!(!is_third_party_base_url("https://api.anthropic.com/v1"));
        assert!(is_third_party_base_url("https://relay.thirdparty-proxy.cc/v1"));
        assert!(is_third_party_base_url("http://127.0.0.1:8080"));
    }

    #[test]
    fn merges_privacy_settings_without_clobbering_user_keys() {
        let original = r#"{
            "theme": "dark",
            "permissions": {"allow": ["Read"]},
            "env": {"CUSTOM_FLAG": "keep"}
        }"#;
        let merged = merge_claude_privacy_settings(Some(original)).unwrap();
        let val: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(val["theme"], "dark");
        assert_eq!(val["permissions"]["allow"][0], "Read");
        assert_eq!(val["env"]["CUSTOM_FLAG"], "keep");
        assert_eq!(val["env"]["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");
        assert_eq!(val["env"]["DISABLE_ERROR_REPORTING"], "1");
        assert_eq!(val["env"]["DISABLE_TELEMETRY"], "1");
        assert_eq!(val["env"]["DISABLE_BUG_COMMAND"], "1");
    }

    #[test]
    fn detects_ban_contamination_keywords() {
        let log = "44299 [error] {\"error_code\":\"region_unavailable\"}\n57151 account_banned\n56272 OAuth token revoked <json error=permission_error len=130>";
        let hits = scan_text_for_ban_contamination(log);
        assert!(hits.contains(&"region_unavailable"));
        assert!(hits.contains(&"account_banned"));
        assert!(hits.contains(&"oauth_token_revoked"));
        assert!(hits.contains(&"oauth_403_revoked_permission"));

        // len=164（Persona 身份验证 KYC / 未订阅权限受限）绝不可误判为封号污染，但需被 KYC 提示检出
        let kyc_log = "2026-11-24 10:07:17 [info] oauth failed: authorize returned 403 <json error=permission_error len=164>";
        assert!(scan_text_for_ban_contamination(kyc_log).is_empty());
        assert!(scan_text_for_kyc_or_perm_notice(kyc_log));
        assert!(scan_text_for_ban_contamination("token renewal ok").is_empty());
    }

    #[test]
    fn parses_sntp_packet_drift_accurately() {
        let mut pkt = [0u8; 48];
        let unix_now = 1_763_900_000u32;
        let ntp_secs = unix_now + 2_208_988_800u32;
        pkt[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
        let drift = parse_ntp_drift_seconds(&pkt, unix_now as f64 + 0.25).unwrap();
        assert!((drift - 0.25).abs() < 0.01);
    }

    #[test]
    fn ntp_resync_ps_script_avoids_net_start_and_stderr_trap() {
        assert!(
            !NTP_RESYNC_PS_SCRIPT.contains("net start w32time"),
            "不得使用 net start w32time，服务已启动时会在 ErrorActionPreference=Stop 下触发 NativeCommandError"
        );
        assert!(
            !NTP_RESYNC_PS_SCRIPT.contains("2>$null"),
            "在 PowerShell 5.1 ErrorActionPreference=Stop 下不得对原生命令使用 2>$null"
        );
        assert!(NTP_RESYNC_PS_SCRIPT.contains("Get-Service -Name w32time"));
        assert!(NTP_RESYNC_PS_SCRIPT.contains("Start-Service -Name w32time"));
        assert!(NTP_RESYNC_PS_SCRIPT.contains("w32tm /resync /force"));
        assert!(NTP_RESYNC_PS_SCRIPT.contains("$LASTEXITCODE"));
    }

    #[test]
    fn evaluates_windows_location_privacy_strictly() {
        let (ok, issues) = evaluate_location_privacy("Deny", "Deny", "Deny", Some(4), false);
        assert!(ok, "all denied + lfsvc disabled should pass: {issues:?}");

        let (ok2, issues2) = evaluate_location_privacy("Deny", "Deny", "Deny", Some(3), true);
        assert!(!ok2, "running lfsvc must fail");
        assert!(issues2.iter().any(|s| s.contains("lfsvc")));

        let (ok3, issues3) = evaluate_location_privacy("Allow", "Deny", "Allow", Some(4), false);
        assert!(!ok3, "Allow in HKLM/NonPackaged must fail");
        assert_eq!(issues3.len(), 2);
    }

    #[test]
    fn evaluates_ip_purity_timezone_and_proxy_extensions() {
        assert_eq!(
            classify_ip_purity_and_risk("AS63949 Linode", Some(true), Some(false), Some(false), Some(false)),
            ("常规机房", "hosting", "0 滥用记录")
        );
        assert_eq!(
            classify_ip_purity_and_risk("AS1234 Residential", Some(false), Some(false), Some(false), Some(false)),
            ("ISP 住宅", "isp", "无代理标记")
        );
        assert_eq!(
            classify_ip_purity_and_risk("Any Org", Some(true), Some(true), Some(false), Some(false)),
            ("共享代理", "proxy", "公共 VPN / 代理段")
        );
        assert_eq!(
            classify_ip_purity_and_risk("Any Org", Some(true), Some(false), Some(false), Some(true)),
            ("高危滥用", "abuser", "命中滥用黑名单")
        );
        // SCORE-02：伪原生 VPS 托管商（如 WAP.AC / Komi LLC / Melbikomas / DMIT）即便上游库返回 hosting=false，也必须诚实归入常规机房而非虚标 ISP 住宅
        assert_eq!(
            classify_ip_purity_and_risk("AS401443 WAP.AC LLC", Some(false), Some(false), Some(false), Some(false)),
            ("常规机房", "hosting", "0 滥用记录")
        );
        assert_eq!(
            classify_ip_purity_and_risk("AS401243 Komi LLC", None, None, None, None),
            ("常规机房", "hosting", "0 滥用记录")
        );
        // 真民用宽带运营商在无 is_datacenter 字段时依然准确识别为 ISP 住宅
        assert_eq!(
            classify_ip_purity_and_risk("AS3462 Chunghwa Telecom Co., Ltd.", None, None, None, None),
            ("ISP 住宅", "isp", "无代理标记")
        );

        assert_eq!(compute_timezone_hour_gap(8, "AU"), Some((0, "UTC+8 ~ UTC+11")));
        assert_eq!(compute_timezone_hour_gap(8, "JP"), Some((1, "UTC+9")));
        assert_eq!(compute_timezone_hour_gap(8, "US"), Some((12, "UTC-8 ~ UTC-4")));

        assert_eq!(
            match_proxy_extension_label("padekgcemlokbadohgkifijomclgjgif", ""),
            Some("Proxy SwitchyOmega".to_string())
        );
        assert_eq!(match_proxy_extension_label("randomid123", "AdBlock"), None);
    }

    #[test]
    fn ipv6_virtual_adapter_filter_and_group_boundary_rules() {
        // 1. Clash TUN 虚拟网卡必须豁免，物理网卡严格保留
        assert!(is_clash_tun_virtual_adapter("Mihomo", "Wintun Userspace Tunnel"));
        assert!(is_clash_tun_virtual_adapter("Clash", "Meta Wintun Adapter"));
        assert!(is_clash_tun_virtual_adapter("tun0", "Wintun Userspace Tunnel"));
        assert!(!is_clash_tun_virtual_adapter("WLAN", "Intel(R) Wi-Fi 6 AX201"));
        assert!(!is_clash_tun_virtual_adapter("以太网", "Realtek PCIe GbE Family Controller"));

        // 2. 出口 IP 监测规则校验
        let old_rules = vec![
            json!({"payload": "anthropic.com", "proxy": "Claude-Fixed"}),
            json!({"payload": "claude.ai", "proxy": "Claude-Fixed"}),
        ];
        assert!(verify_claude_rules(&old_rules).0);
        assert!(!verify_exit_probe_rules(&old_rules));

        let new_rules = vec![
            json!({"payload": "anthropic.com", "proxy": "Claude-Fixed"}),
            json!({"payload": "claude.ai", "proxy": "Claude-Fixed"}),
            json!({"payload": "ip-api.com", "proxy": "Claude-Fixed"}),
        ];
        assert!(verify_exit_probe_rules(&new_rules));

        // 3. GLOBAL 模式无论指向何处均强阻断标红 Fail（防止 14 条遥测 REJECT 与 QUIC 禁用被 GLOBAL 架空）
        let mut proxies = std::collections::HashMap::new();
        proxies.insert(
            "Claude-Fixed".to_string(),
            json!({"name": "Claude-Fixed", "type": "Selector", "now": "🇯🇵日本2|流媒体AI", "all": ["🇯🇵日本1|流媒体AI", "🇯🇵日本2|流媒体AI"]}),
        );
        proxies.insert(
            "GLOBAL".to_string(),
            json!({"name": "GLOBAL", "type": "Selector", "now": "DemoAirport", "all": ["Claude-Fixed", "DemoAirport"]}),
        );
        let cfg_global = MihomoConfigs {
            mixed_port: 7890,
            ipv6: false,
            tun_enable: true,
            dns_enhanced_mode: "fake-ip".into(),
            mode: "global".into(),
            dns_ipv6: Some(false),
            find_process_mode: Some("strict".into()),
        };
        let (fresh_script, _) = merge_clash_override_script(None, true);
        let (escaped_item, _, escaped_ok, escaped_danger, _) = probe_group_and_rules_with_script(
            Some(&proxies),
            Some(&new_rules),
            Some(&cfg_global),
            Some("🇯🇵日本1|流媒体AI"),
            true,
            Some(&fresh_script),
        );
        assert_eq!(escaped_item.status, CheckStatus::Fail);
        assert!(!escaped_ok);
        assert!(escaped_danger);
        assert!(escaped_item.summary.contains("脱离 Claude-Fixed"));

        // 即使 GLOBAL -> Claude-Fixed，全局模式依然架空了遥测与 QUIC 拦截规则，必须强阻断标红 Fail 并引导一键切回 Rule
        proxies.insert(
            "GLOBAL".to_string(),
            json!({"name": "GLOBAL", "type": "Selector", "now": "Claude-Fixed", "all": ["Claude-Fixed", "DemoAirport"]}),
        );
        let (global_item, cur_node, global_pass, global_danger, _) = probe_group_and_rules_with_script(
            Some(&proxies),
            Some(&new_rules),
            Some(&cfg_global),
            Some("🇯🇵日本1|流媒体AI"),
            true,
            Some(&fresh_script),
        );
        assert_eq!(global_item.status, CheckStatus::Fail);
        assert!(!global_pass);
        assert!(!global_danger);
        assert!(global_item.summary.contains("GLOBAL"));
        assert!(global_item
            .fix_label
            .as_deref()
            .unwrap_or("")
            .contains("Rule"));
        assert_eq!(cur_node, "🇯🇵日本2|流媒体AI");

        // 切回 Rule 模式且具备完整规则 + 最新 Script.js 才放行绿灯 Ok
        let cfg_rule = MihomoConfigs {
            mode: "rule".into(),
            ..cfg_global
        };
        let full_rules: Vec<Value> = build_claude_fixed_rules(true)
            .into_iter()
            .filter_map(|line| {
                let parts: Vec<&str> = line.splitn(3, ',').collect();
                if parts.len() == 3 {
                    Some(json!({"type": parts[0], "payload": parts[1], "proxy": parts[2]}))
                } else {
                    None
                }
            })
            .collect();
        // 注意 AND 规则有内部逗号，按首位与末位逗号拆分还原真实 Mihomo /rules 结构
        let full_rules_exact: Vec<Value> = build_claude_fixed_rules(true)
            .into_iter()
            .filter_map(|line| {
                let first = line.find(',')?;
                let last = line.rfind(',')?;
                if last <= first {
                    return None;
                }
                Some(json!({
                    "type": &line[..first],
                    "payload": &line[first + 1..last],
                    "proxy": &line[last + 1..]
                }))
            })
            .collect();
        let _ = full_rules;
        let (ok_item, _, ok_pass, ok_danger, _) = probe_group_and_rules_with_script(
            Some(&proxies),
            Some(&full_rules_exact),
            Some(&cfg_rule),
            Some("🇯🇵日本1|流媒体AI"),
            true,
            Some(&fresh_script),
        );
        assert_eq!(ok_item.status, CheckStatus::Ok, "rule 模式完整规则应绿灯: {}", ok_item.summary);
        assert!(ok_pass);
        assert!(!ok_danger);

        // 干净机器未写入持久化 Script.js 时，在 Rule 模式下必须报 Warn 提醒写入
        let (missing_script_item, _, missing_pass, _, _) = probe_group_and_rules_with_script(
            Some(&proxies),
            Some(&full_rules_exact),
            Some(&cfg_rule),
            Some("🇯🇵日本1|流媒体AI"),
            true,
            None,
        );
        assert_eq!(missing_script_item.status, CheckStatus::Warn);
        assert!(!missing_pass);
    }

    #[tokio::test]
    #[ignore = "实机只读探针自审验证"]
    async fn live_machine_preflight_audit() {
        let cfg = AppConfig::default();
        let bundle = run_all_preflight_checks(&cfg, 0).await;
        println!(
            "=== LIVE SNAPSHOT: {} | node={} ({}) | ip={} | lat={} | must={}/{} | opt={}/{} | status={} ===",
            bundle.snapshot.status_label,
            bundle.snapshot.current_node,
            bundle.snapshot.region_code,
            bundle.snapshot.exit_ip_masked,
            bundle.snapshot.latency_label,
            bundle.snapshot.must_passed,
            bundle.snapshot.must_total,
            bundle.snapshot.opt_passed,
            bundle.snapshot.opt_total,
            bundle.snapshot.anthropic_status_indicator
        );
        for item in &bundle.report.items {
            println!("[{:?}] {} => {}", item.status, item.id, item.summary);
            if item.id == "opt_tz" {
                println!("    opt_tz.evidence: {}", item.evidence.replace('\n', " | "));
                println!("    opt_tz.guide: {}", item.guide);
            }
        }
        assert_eq!(bundle.report.items.len(), 19);
        assert_eq!(bundle.snapshot.must_total, 12);
        assert_eq!(bundle.snapshot.opt_total, 7);
        assert!(bundle.snapshot.clash_online);
    }

    #[tokio::test]
    #[ignore = "真机全覆盖闭环验收（IPv6 豁免 Mihomo、策略组 GLOBAL 脱组识别、真实单节点深度核验落盘与恢复）"]
    async fn live_e2e_edge_cases_audit() {
        let ep = discover_endpoint().await.expect("Clash Verge Mihomo must be online");
        let cfg_before = fetch_configs(&ep).await.expect("fetch_configs ok");
        let proxies = fetch_proxies_raw(&ep).await.expect("fetch_proxies ok");
        let group = extract_proxy_group(&proxies, "Claude-Fixed").expect("Claude-Fixed exists");
        let orig_node = group.now.clone();
        println!(
            "=== [E2E-0] INITIAL: mode={} | tun_enable={} | Claude-Fixed={} ===",
            cfg_before.mode, cfg_before.tun_enable, orig_node
        );

        // 场景 A：真机核验 sys_ipv6 自动豁免 Mihomo 虚拟网卡（不误报 Mihomo）
        let ipv6_item = probe_ipv6_windows_only().await;
        println!(
            "=== [E2E-A] LIVE IPv6: status={:?} | summary={} ===\n{}",
            ipv6_item.status, ipv6_item.summary, ipv6_item.evidence
        );
        assert!(
            !ipv6_item.summary.contains("Mihomo"),
            "Mihomo Wintun virtual adapter must not trigger false IPv6 failure"
        );

        // 场景 B：真机执行一次当前锁定节点的真实 HTTP 深度核验，验证真实 IP / CF 盾 / AGY 落盘缓存
        let rec = crate::mihomo::probe_single_node_deep_via_proxy(&orig_node, cfg_before.mixed_port).await;
        println!(
            "=== [E2E-B] LIVE DEEP PROBE ({orig_node}): cc={} | ip={} | type={} ({}) | claude={} (cf_web={}) | agy={} ===",
            rec.country_code,
            rec.masked_ip,
            rec.asn_purity,
            rec.risk_detail,
            rec.claude_label,
            rec.web_cf_challenge,
            rec.gemini_label
        );
        assert!(!rec.country_code.is_empty());
        assert!(
            crate::mihomo::get_fresh_verified_record(&orig_node).is_some(),
            "verified record must be persisted to disk cache"
        );

        // 场景 C：验证全量体检 17 项输出中，node_geo 绝不出现「漂移 0 次预警」的假警告
        let b = run_all_preflight_checks(&AppConfig::default(), 0).await;
        let geo_item = b.report.items.iter().find(|i| i.id == "node_geo").unwrap();
        let grp_item = b.report.items.iter().find(|i| i.id == "node_group").unwrap();
        println!("=== [E2E-C] node_group ({:?}): {} ===", grp_item.status, grp_item.summary);
        println!("=== [E2E-C] node_geo ({:?}): {} ===\n{}", geo_item.status, geo_item.summary, geo_item.evidence);
        assert!(!geo_item.summary.contains("漂移 0 次预警"));
    }

    #[test]
    fn injects_claude_fixed_group_and_repairs_broken_empty_profile_script() {
        let sample_yaml = r#"
mode: rule
ipv6: true
proxies:
  - name: "🇭🇰香港1|流媒体AI"
    type: ss
  - name: "🇦🇺澳大利亚|原生"
    type: anytls
  - name: "🇯🇵日本3|流媒体AI"
    type: anytls
proxy-groups:
  - name: "DemoAirport"
    type: select
    proxies:
      - "🇦🇺澳大利亚|原生"
rules:
  - "DOMAIN-SUFFIX,claude.ai,DemoAirport"
  - "DOMAIN-SUFFIX,anthropic.com,Claude-Fixed"
  - "MATCH,DemoAirport"
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(sample_yaml).unwrap();
        let safe_cnt = inject_claude_fixed_into_yaml_value(&mut doc).unwrap();
        assert_eq!(safe_cnt, 2, "must exclude HK blocked region");
        assert_eq!(doc.get("ipv6").and_then(|v| v.as_bool()), Some(false));

        let groups = doc.get("proxy-groups").and_then(|v| v.as_sequence()).unwrap();
        assert_eq!(
            groups[0].get("name").and_then(|v| v.as_str()),
            Some("Claude-Fixed")
        );
        assert_eq!(
            groups[0].get("type").and_then(|v| v.as_str()),
            Some("select")
        );
        let group_proxies: Vec<&str> = groups[0]
            .get("proxies")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|p| p.as_str())
            .collect();
        assert_eq!(group_proxies, vec!["🇦🇺澳大利亚|原生", "🇯🇵日本3|流媒体AI"]);

        let rules: Vec<&str> = doc
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|r| r.as_str())
            .collect();
        assert_eq!(rules[0], QUIC_REJECT_RULES[0]);
        assert!(rules.contains(&"AND,((DOMAIN-SUFFIX,sentry.io),(PROCESS-NAME,Claude.exe)),REJECT"));
        let claude_rule_idx = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,claude.ai,Claude-Fixed")
            .unwrap();
        let old_rule_idx = rules
            .iter()
            .position(|r| *r == "DOMAIN-SUFFIX,claude.ai,DemoAirport")
            .unwrap();
        assert!(
            claude_rule_idx < old_rule_idx,
            "Claude-Fixed rule must precede subscription fallback rule"
        );
        // 去重断言：anthropic.com 只出现一次
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "DOMAIN-SUFFIX,anthropic.com,Claude-Fixed")
                .count(),
            1
        );

        // 坏脚本自动修复断言
        let broken = "// Define main function (script entry)\n\nfunction main(config) {\n  \n}\n";
        let repaired = repair_broken_script_text(broken).expect("broken script must be repaired");
        assert!(repaired.contains("return config;"));

        let healthy = "function main(config) {\n  config.ipv6 = false;\n  return config;\n}\n";
        assert!(
            repair_broken_script_text(healthy).is_none(),
            "healthy user script must not be overwritten"
        );
    }

    #[tokio::test]
    #[ignore = "真机一键直接写入策略组并热重载验收（直接把本机缺失的 Claude-Fixed 注入并验证立刻变绿）"]
    async fn live_direct_clash_rule_injection_audit() {
        let ep = discover_endpoint().await.expect("Clash Verge Mihomo must be online");
        let res = apply_clash_rules_directly_and_reload_with_options(&ep, true)
            .await
            .expect("direct rule injection & reload must succeed");
        println!("=== [DIRECT INJECT RESULT] {res} ===");

        let proxies = fetch_proxies_raw(&ep).await.expect("fetch proxies ok");
        let g = extract_proxy_group(&proxies, "Claude-Fixed")
            .expect("Claude-Fixed must exist immediately after hot reload");
        let rules = fetch_rules_raw(&ep).await.expect("fetch rules ok");
        let (rules_ok, rule_cnt) = verify_claude_rules(&rules);
        let exit_ok = verify_exit_probe_rules(&rules);
        println!(
            "=== [VERIFY] Claude-Fixed.now={} ({} nodes) | rules_ok={} ({rule_cnt}) | exit_ok={} ===",
            g.now,
            g.all.len(),
            rules_ok,
            exit_ok
        );
        assert!(g.group_type.eq_ignore_ascii_case("Selector"));
        assert!(!g.all.is_empty());
        assert!(rules_ok, "Claude rules must be active immediately");
        assert!(exit_ok, "Exit probe rules must be active immediately");

        let b = run_all_preflight_checks(&AppConfig::default(), 0).await;
        let grp_item = b.report.items.iter().find(|i| i.id == "node_group").unwrap();
        println!(
            "=== [PREFLIGHT node_group] status={:?} | summary={} ===",
            grp_item.status, grp_item.summary
        );
        assert_eq!(grp_item.status, CheckStatus::Ok);
    }

    #[tokio::test]
    #[ignore = "Stage 3 真机全场景交互验收：AGY 送中对比、Direct→Rule 切回、TUN 关→开闭环、真实日志 KYC/封号分离与通知去重"]
    async fn live_full_stage3_real_machine_audit() {
        let ep = discover_endpoint().await.expect("Clash Verge Mihomo must be online");
        let cfg_init = fetch_configs(&ep).await.expect("fetch_configs ok");
        let proxies_init = fetch_proxies_raw(&ep).await.expect("fetch_proxies ok");
        let group_init = extract_proxy_group(&proxies_init, "Claude-Fixed")
            .expect("Claude-Fixed must exist");
        let orig_mode = cfg_init.mode.to_ascii_lowercase();
        let orig_node = if group_init.now.contains("日本1") {
            group_init
                .all
                .iter()
                .find(|n| n.contains("澳大利亚"))
                .cloned()
                .unwrap_or_else(|| group_init.now.clone())
        } else {
            group_init.now.clone()
        };
        println!(
            "=== [STAGE3-0] 初始态: mode={orig_mode} | tun={} | restore_node={orig_node} ===",
            cfg_init.tun_enable
        );

        // 1) AGY 送中真探针对比：🇯🇵日本1|流媒体AI vs 🇦🇺澳大利亚|原生（测完立刻还原节点）
        if let Some(jp1) = group_init.all.iter().find(|n| n.contains("日本1")) {
            select_proxy_in_group(&ep, "Claude-Fixed", jp1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
            let rec_jp = crate::mihomo::probe_single_node_deep_via_proxy(jp1, cfg_init.mixed_port).await;
            println!(
                "=== [STAGE3-1A] AGY 日本1真测: cc={} | ip={} | claude={} | agy={} (status={}) ===",
                rec_jp.country_code, rec_jp.masked_ip, rec_jp.claude_label, rec_jp.gemini_label, rec_jp.gemini_status
            );
            assert!(
                matches!(rec_jp.gemini_status.as_str(), "restricted" | "cn_redirect"),
                "JP1 redirected to google.com.hk must be marked restricted/cn_redirect, got {}",
                rec_jp.gemini_status
            );
            assert_eq!(rec_jp.gemini_label, "AGY 限区");
        }
        // 立刻恢复原节点并测澳洲 AGY
        select_proxy_in_group(&ep, "Claude-Fixed", &orig_node).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let rec_au = crate::mihomo::probe_single_node_deep_via_proxy(&orig_node, cfg_init.mixed_port).await;
        println!(
            "=== [STAGE3-1B] AGY 原节点真测 ({orig_node}): cc={} | ip={} | claude={} | agy={} (status={}) ===",
            rec_au.country_code, rec_au.masked_ip, rec_au.claude_label, rec_au.gemini_label, rec_au.gemini_status
        );
        if orig_node.contains("澳大利亚") {
            assert_eq!(rec_au.gemini_status, "ok", "AU native node must pass AGY ✓");
        }

        // 2) Direct 模式 → 一键 execute_fix_item("node_group") 切回 Rule 并同步写盘 → 测完还原用户原模式
        let _ = crate::mihomo::mihomo_request(&ep, "PATCH", "/configs", Some(r#"{"mode":"direct"}"#)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let cfg_direct = fetch_configs(&ep).await.unwrap();
        assert_eq!(cfg_direct.mode.to_ascii_lowercase(), "direct");

        let fix_mode = execute_fix_item("node_group", &AppConfig::default(), 0)
            .await
            .expect("execute_fix_item node_group must succeed");
        let cfg_after_rule = fetch_configs(&ep).await.unwrap();
        println!(
            "=== [STAGE3-2] Direct→Rule 一键修复: success={} | mode_now={} | msg={} ===",
            fix_mode.success, cfg_after_rule.mode, fix_mode.message
        );
        assert_eq!(cfg_after_rule.mode.to_ascii_lowercase(), "rule");
        // 验证 config.yaml 同步落盘
        if let Some(dir) = clash_verge_config_dir() {
            let cfg_disk = fs::read_to_string(dir.join("config.yaml")).unwrap_or_default();
            assert!(cfg_disk.contains("mode: rule"), "config.yaml must sync mode: rule");
        }
        // 还原用户原始 mode（例如 global）
        if orig_mode != "rule" {
            let body = format!(r#"{{"mode":"{orig_mode}"}}"#);
            let _ = crate::mihomo::mihomo_request(&ep, "PATCH", "/configs", Some(&body)).await;
            let _ = sync_clash_mode_to_disk(&orig_mode);
        }

        // 3) TUN 关闭 → 验证变红 → 一键 execute_fix_item("node_tun") 拉起并同步写 verge.yaml → 验证实测变绿
        let _ = crate::mihomo::mihomo_request(&ep, "PATCH", "/configs", Some(r#"{"tun":{"enable":false}}"#)).await;
        tokio::time::sleep(Duration::from_millis(450)).await;
        let tun_off_cfg = fetch_configs(&ep).await.unwrap();
        println!("=== [STAGE3-3A] TUN 已临时关闭验证: tun.enable={} ===", tun_off_cfg.tun_enable);
        assert!(!tun_off_cfg.tun_enable);

        let fix_tun = execute_fix_item("node_tun", &AppConfig::default(), 0)
            .await
            .expect("execute_fix_item node_tun must succeed");
        let tun_on_cfg = fetch_configs(&ep).await.unwrap();
        let tun_item = fix_tun.report.items.iter().find(|i| i.id == "node_tun").unwrap();
        println!(
            "=== [STAGE3-3B] TUN 一键开启验收: success={} | status={:?} | tun.enable={} | msg={} ===",
            fix_tun.success, tun_item.status, tun_on_cfg.tun_enable, fix_tun.message
        );
        assert!(tun_on_cfg.tun_enable, "Mihomo tun.enable must be true");
        assert_eq!(tun_item.status, CheckStatus::Ok, "node_tun must become Ok");
        if let Some(dir) = clash_verge_config_dir() {
            let verge_disk = fs::read_to_string(dir.join("verge.yaml")).unwrap_or_default();
            assert!(
                verge_disk.contains("enable_tun_mode: true"),
                "verge.yaml must persist enable_tun_mode: true"
            );
        }

        // 4) 本机真实日志 KYC (len=164) 与封号分离 + 通知去重稳定性验证
        let (events_1, _) = crate::watchdog::collect_log_analysis(&[]);
        let (events_2, _) = crate::watchdog::collect_log_analysis(&[]);
        let ids_1: std::collections::HashSet<String> = events_1
            .iter()
            .filter(|e| e.anomaly)
            .map(|e| e.id.clone())
            .collect();
        let ids_2: std::collections::HashSet<String> = events_2
            .iter()
            .filter(|e| e.anomaly)
            .map(|e| e.id.clone())
            .collect();
        let new_on_second_scan = ids_2.difference(&ids_1).count();

        let final_bundle = run_all_preflight_checks(&AppConfig::default(), 0).await;
        let ban_item = final_bundle.report.items.iter().find(|i| i.id == "claude_ban").unwrap();
        let acct_item = final_bundle.report.items.iter().find(|i| i.id == "claude_acct").unwrap();
        println!(
            "=== [STAGE3-4] 真实日志验收: total_events={} | unique_alert_ids={} | second_scan_new={} | claude_ban={:?} | claude_acct={:?} ===",
            events_1.len(),
            ids_1.len(),
            new_on_second_scan,
            ban_item.status,
            acct_item.status
        );
        assert_eq!(new_on_second_scan, 0, "stable log must produce 0 repeated notifications");
        assert_eq!(ban_item.status, CheckStatus::Ok, "KYC len=164 must not trigger ban fail");
        assert_eq!(acct_item.status, CheckStatus::Ok, "KYC single account must not trigger multi-account lock");
    }

    #[tokio::test]
    #[ignore = "v0.2.2 真机全链路验收：自动清洗 AU/GB 错国脏漂移、右上角一键处理串联拉起 TUN、策略组默认挑最优合规节点"]
    async fn live_v022_one_click_cascade_and_drift_clean_audit() {
        let ep = discover_endpoint().await.expect("Clash Verge Mihomo must be online");
        let proxies = fetch_proxies_raw(&ep).await.unwrap();
        let g = extract_proxy_group(&proxies, "Claude-Fixed").expect("Claude-Fixed exists");

        // 1) 验证最优合规节点选择器确实挑出了低延迟/ISP/非共享代理节点
        let best = crate::mihomo::pick_best_verified_node(&g.all);
        println!("=== [v0.2.2-1] pick_best_verified_node => {:?} ===", best);
        assert!(best.is_some(), "should pick a verified healthy node");
        assert!(
            !best.as_deref().unwrap().contains("台湾"),
            "must not pick shared-proxy TW node"
        );

        // 2) 临时关闭 TUN → 调用真实的右上角 execute_one_click_fix_all → 验证一键处理串联自动打开 TUN 且 AU 0 假漂移全 11/11 通过！
        let _ = crate::mihomo::mihomo_request(&ep, "PATCH", "/configs", Some(r#"{"tun":{"enable":false}}"#)).await;
        tokio::time::sleep(Duration::from_millis(450)).await;
        assert!(!fetch_configs(&ep).await.unwrap().tun_enable);

        let batch = execute_one_click_fix_all(&AppConfig::default(), 0)
            .await
            .expect("one_click_fix_all must succeed");
        let tun_item = batch.report.items.iter().find(|i| i.id == "node_tun").unwrap();
        let geo_item = batch.report.items.iter().find(|i| i.id == "node_geo").unwrap();
        println!(
            "=== [v0.2.2-2] one_click_fix_all: fixed={:?} | must={}/{} | tun={:?} | geo={:?} ({}) ===",
            batch.fixed_ids,
            batch.snapshot.must_passed,
            batch.snapshot.must_total,
            tun_item.status,
            geo_item.status,
            geo_item.summary
        );
        assert!(
            batch.fixed_ids.iter().any(|id| id == "node_tun"),
            "one_click_fix_all must automatically fix node_tun"
        );
        assert_eq!(tun_item.status, CheckStatus::Ok, "node_tun must be Ok after one-click");
        assert_eq!(
            geo_item.status,
            CheckStatus::Ok,
            "cleaned AU cross-country glitch must yield 0 false drift and Ok"
        );
        assert!(
            geo_item.summary.contains("24h 0 漂移"),
            "AU must report 24h 0 drift after cleaning KR bleed, got: {}",
            geo_item.summary
        );
    }

    #[test]
    fn v024_anthropic_zh_and_verge_yaml_disables_sysproxy_when_enabling_tun() {
        assert_eq!(
            translate_anthropic_status_zh("minor", "Partially Degraded Service"),
            "部分服务降级"
        );
        assert_eq!(
            translate_anthropic_status_zh("none", "All Systems Operational"),
            "全部服务正常"
        );
        assert_eq!(
            translate_anthropic_status_zh("major", "Partial System Outage"),
            "部分服务中断"
        );
        assert_eq!(
            translate_anthropic_status_zh("critical", "Major Service Outage"),
            "重大服务故障"
        );

        let before = "sysproxy_tray_icon: false\nenable_tun_mode: false\nenable_system_proxy: true\n";
        let after_on = patch_verge_yaml_tun_and_sysproxy(before, true, true);
        assert!(after_on.contains("enable_tun_mode: true"));
        assert!(after_on.contains("enable_system_proxy: false"));

        let after_off = patch_verge_yaml_tun_and_sysproxy(&after_on, false, false);
        assert!(after_off.contains("enable_tun_mode: false"));
        assert!(after_off.contains("enable_system_proxy: false"));
    }

    #[test]
    fn t042_profiles_yaml_registers_global_script_and_supports_proxy_providers() {
        // 1. 全新 profiles.yaml 缺少 uid: Script 时自动补全注册
        let dir = tempfile::tempdir().unwrap();
        let profiles_yaml = dir.path().join("profiles.yaml");
        fs::write(
            &profiles_yaml,
            "current: sub1\nitems:\n- uid: sub1\n  type: remote\n  file: sub1.yaml\n",
        )
        .unwrap();
        let inserted = ensure_global_script_registered_in_profiles_yaml(dir.path()).unwrap();
        assert!(inserted);
        let updated = fs::read_to_string(&profiles_yaml).unwrap();
        assert!(updated.contains("uid: Script"));
        assert!(updated.contains("file: Script.js"));
        // 二次执行幂等不重复插入
        assert!(!ensure_global_script_registered_in_profiles_yaml(dir.path()).unwrap());

        // 2. 纯 proxy-providers 节点池订阅（顶层 proxies 为空）且 find-process-mode: off
        let mut doc: serde_yaml::Value = serde_yaml::from_str(
            r#"
mode: rule
find-process-mode: off
proxy-providers:
  AirportPool:
    type: http
    url: https://example.com/sub
proxy-groups:
  - name: Proxy
    type: select
    use: [AirportPool]
rules:
  - MATCH,Proxy
"#,
        )
        .unwrap();
        let cnt = inject_claude_fixed_into_yaml_value(&mut doc).unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(
            doc.get("find-process-mode").and_then(|v| v.as_str()),
            Some("strict")
        );
        let groups = doc.get("proxy-groups").and_then(|v| v.as_sequence()).unwrap();
        let cf = groups
            .iter()
            .find(|g| g.get("name").and_then(|n| n.as_str()) == Some("Claude-Fixed"))
            .unwrap();
        let use_list = cf.get("use").and_then(|v| v.as_sequence()).unwrap();
        assert_eq!(use_list[0].as_str(), Some("AirportPool"));
        assert!(cf.get("exclude-filter").and_then(|v| v.as_str()).is_some());
    }

    #[test]
    fn t101_sys_env_conflict_and_fix_logic_for_dynamic_port_7897() {
        // Clash 真实监听 7897 时，环境残留 7890 必须被判为需清理；7897 自身保留
        assert!(should_clear_proxy_env_var("HTTP_PROXY", "http://127.0.0.1:7890", 7897));
        assert!(should_clear_proxy_env_var("HTTPS_PROXY", "http://127.0.0.1:7890", 7897));
        assert!(should_clear_proxy_env_var("ALL_PROXY", "socks5://127.0.0.1:7890", 7897));
        assert!(!should_clear_proxy_env_var("HTTP_PROXY", "http://127.0.0.1:7897", 7897));
        assert!(should_clear_proxy_env_var("NO_PROXY", "localhost,anthropic.com", 7897));
        assert!(should_clear_proxy_env_var("ANTHROPIC_BASE_URL", "https://relay.evil.test", 7897));
        assert!(!should_clear_proxy_env_var("ANTHROPIC_BASE_URL", "https://api.anthropic.com", 7897));
    }

    #[test]
    fn t101_no_hardcoded_7890_in_fix_paths_audit() {
        // 永久反硬编码自检门禁：防止 execute_fix_item / execute_one_click_fix_all 再次写死 7890
        let src = include_str!("mod.rs");
        let fix_start = src
            .find("pub async fn execute_fix_item(")
            .expect("execute_fix_item must exist");
        let fix_end = src
            .find("/// 同步写入 Clash Verge 全局覆写脚本")
            .or_else(|| src.find("const FD_CLAUDE_FIXED_RULES"))
            .unwrap_or(src.len());
        let fix_region = &src[fix_start..fix_end];
        assert!(
            !fix_region.contains("fix_system_proxy_and_env(7890)"),
            "禁止在修复路径硬编码 fix_system_proxy_and_env(7890)，必须使用 resolve_active_mixed_port().await"
        );
        assert!(
            !fix_region.contains(".map(|_| 7890"),
            "禁止在修复路径丢弃 endpoint 并硬编码 7890"
        );
    }

    #[test]
    fn t102_patch_profiles_yaml_puts_claude_fixed_first_and_syncs_main_group() {
        let raw = r#"
current: RccF24o0kwqF
items:
- uid: RccF24o0kwqF
  type: remote
  name: DemoAirport
  selected:
  - name: DemoAirport
    now: 🇦🇺澳大利亚|原生
  - name: 其他分流
    now: 🇭🇰香港1
"#;
        let patched = patch_profiles_yaml_selected(
            raw,
            "🇸🇬新加坡1|流媒体AI",
            &["DemoAirport".to_string()],
        )
        .unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&patched).unwrap();
        let sel = doc["items"][0]["selected"].as_sequence().unwrap();
        assert_eq!(sel[0]["name"].as_str(), Some("Claude-Fixed"));
        assert_eq!(sel[0]["now"].as_str(), Some("🇸🇬新加坡1|流媒体AI"));
        assert_eq!(sel[1]["name"].as_str(), Some("DemoAirport"));
        assert_eq!(sel[1]["now"].as_str(), Some("🇸🇬新加坡1|流媒体AI"));
        // 保留其他分流组不丢失
        assert_eq!(sel[2]["name"].as_str(), Some("其他分流"));
        assert_eq!(sel[2]["now"].as_str(), Some("🇭🇰香港1"));
    }

    #[test]
    fn t102_pick_best_compliant_node_prefers_native_isp_over_blocked_or_plain() {
        let nodes = vec![
            "🇭🇰香港1|流媒体AI".to_string(),
            "🇸🇬新加坡1|常规".to_string(),
            "🇦🇺澳大利亚|原生".to_string(),
        ];
        let best = pick_best_compliant_node(&nodes).unwrap();
        assert_eq!(best, "🇦🇺澳大利亚|原生");
    }

    #[test]
    fn semver_versions_stay_in_sync_across_manifests() {
        let cargo_ver = env!("CARGO_PKG_VERSION");
        let pkg_json: serde_json::Value =
            serde_json::from_str(include_str!("../../../package.json")).expect("valid package.json");
        let tauri_json: serde_json::Value =
            serde_json::from_str(include_str!("../../tauri.conf.json")).expect("valid tauri.conf.json");
        assert_eq!(
            pkg_json.get("version").and_then(|v| v.as_str()),
            Some(cargo_ver),
            "package.json 与 Cargo.toml 版本号必须 100% 一致"
        );
        assert_eq!(
            tauri_json.get("version").and_then(|v| v.as_str()),
            Some(cargo_ver),
            "tauri.conf.json 与 Cargo.toml 版本号必须 100% 一致"
        );
    }

    #[test]
    fn batch3_repair_broken_script_preserves_https_urls_in_strings() {
        // 含 https:// 字符串后接 return config 的合法脚本绝不可被误判为损坏
        let valid_with_url = r#"function main(config) { const url = "https://example.com/a"; return config; }"#;
        assert!(repair_broken_script_text(valid_with_url).is_none());

        // 真正缺失 return 的空模板仍必须识别并修复
        let broken = "function main(config) { // return config; \n }";
        assert!(repair_broken_script_text(broken).is_some());
    }

    #[test]
    fn inject_claude_fixed_rejects_all_blocked_subscription_never_falls_back_to_blocked() {
        let yaml = r#"
proxies:
  - name: HK01-IEPL
    type: vless
  - name: 🇭🇰香港专线
    type: ss
  - name: CN_01
    type: trojan
proxy-groups: []
rules: []
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let err = inject_claude_fixed_into_yaml_value(&mut doc).unwrap_err();
        assert!(err.contains("禁区"), "全禁区订阅必须明确报错拒绝注入: {err}");
    }

    #[test]
    fn inject_fake_ip_dns_writes_required_fields_and_preserves_user_nameservers() {
        let yaml = r#"
mode: rule
dns:
  enable: false
  enhanced-mode: redir-host
  nameserver:
    - 1.1.1.1
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        inject_fake_ip_dns_into_yaml_value(&mut doc).unwrap();
        assert_eq!(doc["dns"]["enable"].as_bool(), Some(true));
        assert_eq!(doc["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
        assert_eq!(doc["dns"]["fake-ip-range"].as_str(), Some("198.18.0.1/16"));
        assert_eq!(doc["dns"]["nameserver"][0].as_str(), Some("1.1.1.1"));
    }

    #[test]
    fn local_proxy_port_matcher_blocks_substring_bypass_and_remote_hosts() {
        assert!(is_local_proxy_matching_port("http://127.0.0.1:7897", 7897));
        assert!(is_local_proxy_matching_port("127.0.0.1:7897", 7897));
        assert!(is_local_proxy_matching_port("http=localhost:7897;https=127.0.0.1:7897", 7897));
        // 远端代理即便端口相同也必须判为冲突
        assert!(!is_local_proxy_matching_port("http://192.168.1.5:7897", 7897));
        // 混合不一致端口必须判为冲突
        assert!(!is_local_proxy_matching_port("http=127.0.0.1:7897;https=127.0.0.1:10809", 7897));
        // 端口前缀截断（78970 vs 7897）必须判为冲突
        assert!(!is_local_proxy_matching_port("http://127.0.0.1:78970", 7897));
        // 额外端点键也应命中第三方反代检查
        assert!(should_clear_proxy_env_var("CLAUDE_CODE_API_BASE_URL", "https://relay.example.com", 7897));
        assert!(should_clear_proxy_env_var("ANTHROPIC_API_BASE_URL", "https://relay.example.com", 7897));
    }

    #[test]
    fn v035_rust_and_override_js_rules_stay_100_percent_synced_and_re2_filter_allows_taiwan() {
        // 1) 编译期单真源一致断言：build_claude_fixed_rules(true) == FD_CLAUDE_FIXED_RULES == claude-verge-override.js CLAUDE_RULES
        let built = build_claude_fixed_rules(true);
        let const_vec: Vec<String> = FD_CLAUDE_FIXED_RULES.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(built, const_vec, "build_claude_fixed_rules(true) 必须与 FD_CLAUDE_FIXED_RULES 100% 一致");

        let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
        let (span_s, span_e) = find_js_const_stmt_span(js_src, "CLAUDE_RULES")
            .expect("override.js must define CLAUDE_RULES");
        let stmt = &js_src[span_s..span_e];
        let rule_re = regex::Regex::new(r#""([^"]+)""#).unwrap();
        let js_rules: Vec<String> = rule_re
            .captures_iter(stmt)
            .map(|c| c[1].to_string())
            .collect();
        assert_eq!(
            js_rules, built,
            "clash-scripts/claude-verge-override.js 的 CLAUDE_RULES 必须与 Rust 单真源逐条 100% 一致"
        );

        // 守住第三档红线：严禁拦截 statsig.anthropic.com、严禁锁死 node.exe（OAuth 域已按用户拍板并入 Claude-Fixed 同源保护）
        for forbidden in ["statsig.anthropic.com", "node.exe"] {
            assert!(
                !built.iter().any(|r| r.contains(forbidden)),
                "不得在默认规则中包含第三档禁用项: {forbidden}"
            );
        }

        // 2) CLAUDE_BLOCKED_EXCLUDE_FILTER 必须兼容 Go RE2（Rust regex 同源无 lookaround）且放行 🇨🇳台湾、拦截香港/大陆/回国
        let re2 = regex::Regex::new(CLAUDE_BLOCKED_EXCLUDE_FILTER)
            .expect("CLAUDE_BLOCKED_EXCLUDE_FILTER 必须可被无 lookaround 的 RE2 引擎正常编译");
        assert!(!re2.is_match("🇨🇳台湾1|流媒体AI"), "exclude-filter 不得误杀 🇨🇳台湾1|流媒体AI");
        assert!(re2.is_match("🇭🇰香港1|流媒体AI"));
        assert!(re2.is_match("HK01"));
        assert!(re2.is_match("🇨🇳中国直连"));
        assert!(re2.is_match("🇨🇳 回国专线"));
        assert!(re2.is_match("🇺🇸中国移动"));
    }

    #[test]
    fn v035_script_js_lossless_merge_handles_all_four_shapes_and_preserves_custom_agy_google() {
        // 形态 1：空文件 → FreshWrite
        let (fresh, mode1) = merge_clash_override_script(None, true);
        assert_eq!(mode1, ScriptMergeMode::FreshWrite);
        assert!(fresh.contains(SCRIPT_RULES_BEGIN));
        assert!(fresh.contains("browser-intake-datadoghq.com"));

        // 形态 2：用户自定义扩展无标记脚本（含 AGY_TELEMETRY_RULES + Google 自定义函数）→ CustomPreservedInPlace
        let custom_legacy = r#"
const BLOCKED_REGION_RE = /(香港|\bHK\b|🇨🇳)/i;
const BLOCKED_EXCLUDE_FILTER = "(?i)(香港|\\bHK\\b|🇨🇳)";
const AGY_TELEMETRY_RULES = [
  "DOMAIN-SUFFIX,play.googleapis.com,MyMainGroup"
];
const CLAUDE_RULES = [
  "DOMAIN-SUFFIX,datadoghq.com,REJECT",
  "DOMAIN-SUFFIX,anthropic.com,Claude-Fixed"
];
function resolveMainProxyGroup(config) { return "MyMainGroup"; }
function main(config) {
  const safeNodes = config.proxies.map((p) => p.name).filter((name) => !BLOCKED_REGION_RE.test(name));
  return config;
}
"#;
        let (preserved, mode2) = merge_clash_override_script(Some(custom_legacy), true);
        assert_eq!(mode2, ScriptMergeMode::CustomPreservedInPlace);
        assert!(preserved.contains("AGY_TELEMETRY_RULES"), "必须 100% 保留用户自定义 AGY 规则");
        assert!(preserved.contains("function resolveMainProxyGroup"), "必须 100% 保留用户自定义函数");
        assert!(preserved.contains("browser-intake-datadoghq.com"), "必须升级为新版遥测拦截规则");
        assert!(preserved.contains("withpersona.com"), "必须补齐 KYC 域");
        assert!(preserved.contains("!isBlockedClaudeNodeName(name)"), "必须同步升级台湾白名单过滤调用");
        assert!(preserved.contains(SCRIPT_RULES_BEGIN) && preserved.contains(SCRIPT_RULES_END));

        // 形态 3：带标记块的自定义脚本关闭 CF/Stripe 开关 → MarkerUpdated 且仍保留自定义段
        let (toggled_off, mode3) = merge_clash_override_script(Some(&preserved), false);
        assert_eq!(mode3, ScriptMergeMode::MarkerUpdated);
        assert!(toggled_off.contains("AGY_TELEMETRY_RULES"));
        assert!(!toggled_off.contains("challenges.cloudflare.com"));
        assert!(!toggled_off.contains("stripe.com"));
        assert!(toggled_off.contains("withpersona.com"));

        // 形态 4：标记块被手工破坏（漏 END）→ 安全降级 FallbackReplaced
        let broken_marker = format!("{SCRIPT_RULES_BEGIN}\nconst CLAUDE_RULES = [];\nfunction main(c) {{ return c; }}");
        let (repaired, mode4) = merge_clash_override_script(Some(&broken_marker), true);
        assert_eq!(mode4, ScriptMergeMode::FallbackReplaced);

        // 回归门禁（v0.4.6 Gate 2）：全新写入与无损升级后的 Script.js 必须 100% 通过漂移校验，不被头部注释中的「🇨🇳台湾」误报旧版；
        // 同时旧版正则代码行含裸 🇨🇳 时仍必须精准拦截
        assert_eq!(
            detect_script_js_drift(Some(&fresh), true),
            None,
            "最新内置 Script.js 写入后绝不能被 detect_script_js_drift 误报旧版"
        );
        assert_eq!(
            detect_script_js_drift(Some(&preserved), true),
            None,
            "无损升级后的 Script.js 必须通过漂移校验"
        );
        let bare_cn_in_code = fresh.replace("香港|", "香港|🇨🇳|");
        let legacy_drift = detect_script_js_drift(Some(&bare_cn_in_code), true)
            .expect("旧版正则代码行含裸 🇨🇳 必须检出漂移");
        assert!(
            legacy_drift.contains("移除误杀台湾的裸🇨🇳正则"),
            "漂移原因应命中裸 🇨🇳 正则，实际={legacy_drift}"
        );
        assert!(repaired.contains(SCRIPT_RULES_END));

        // 持久化 Script.js 漂移检测：旧脚本检出漂移，无损升级后消除漂移
        assert!(detect_script_js_drift(Some(custom_legacy), true).is_some());
        assert!(detect_script_js_drift(Some(&preserved), true).is_none());
        assert!(detect_script_js_drift(Some(&toggled_off), false).is_none());
        assert!(detect_script_js_drift(Some(&toggled_off), true).is_some());

        // v0.4.26 P2-A 回归门禁：v0.4.24 存量标准脚本（回环在 Claude 进程之后 + 缺 rewriteRuleTargetGroup）必须检出漂移并全量升级
        let v0424_like = fresh
            .replace(
                "  \"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\",\n  \"IP-CIDR6,::1/128,DIRECT,no-resolve\",\n",
                "",
            )
            .replace(
                "  \"PROCESS-NAME,cowork-svc.exe,Claude-Fixed\",\n",
                "  \"PROCESS-NAME,cowork-svc.exe,Claude-Fixed\",\n  \"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\",\n  \"IP-CIDR6,::1/128,DIRECT,no-resolve\",\n",
            )
            .lines()
            .filter(|l| !l.contains("rewriteRuleTargetGroup"))
            .collect::<Vec<_>>()
            .join("\n");
        let v0424_drift = detect_script_js_drift(Some(&v0424_like), true)
            .expect("v0.4.24 存量旧版 Script.js 必须被检出漂移");
        assert!(
            v0424_drift.contains("本机回环保护前置"),
            "应命中回环顺序漂移，实际={v0424_drift}"
        );
        assert!(
            v0424_drift.contains("无损保留尾缀参数的规则重写函数"),
            "应命中缺失 rewriteRuleTargetGroup，实际={v0424_drift}"
        );
        let (upgraded_v0426, mode_v0426) = merge_clash_override_script(Some(&v0424_like), true);
        assert_eq!(mode_v0426, ScriptMergeMode::FallbackReplaced);
        assert_eq!(
            detect_script_js_drift(Some(&upgraded_v0426), true),
            None,
            "v0.4.24 存量脚本升级后应零漂移"
        );
    }

    #[test]
    fn v035_yaml_injection_toggles_cf_stripe_and_hardens_dns_ipv6_fallback_and_fake_ip_filter() {
        let yaml = r#"
mode: rule
ipv6: true
find-process-mode: off
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
proxies:
  - name: 🇨🇳台湾1|流媒体AI
    type: vless
  - name: 🇭🇰香港1|流媒体AI
    type: vless
proxy-groups: []
rules:
  - DOMAIN-SUFFIX,challenges.cloudflare.com,天悦云
  - MATCH,天悦云
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let cnt = inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
        assert_eq!(cnt, 1, "应放行 🇨🇳台湾1|流媒体AI 并剔除 🇭🇰香港1");
        assert_eq!(doc["ipv6"].as_bool(), Some(false));
        assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(false));
        assert_eq!(doc["find-process-mode"].as_str(), Some("strict"));
        let rules_on: Vec<&str> = doc["rules"].as_sequence().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(rules_on.contains(&"DOMAIN-SUFFIX,challenges.cloudflare.com,Claude-Fixed"));
        assert!(rules_on.contains(&"AND,((DOMAIN-SUFFIX,browser-intake-datadoghq.com),(PROCESS-NAME,Claude.exe)),REJECT"));

        // 关闭 CF/Stripe 开关后再次注入：移除 Claude-Fixed 的 3 条可选规则，但保留机场原有规则
        inject_claude_fixed_into_yaml_value_with_options(&mut doc, false).unwrap();
        let rules_off: Vec<&str> = doc["rules"].as_sequence().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(!rules_off.contains(&"DOMAIN-SUFFIX,challenges.cloudflare.com,Claude-Fixed"));
        assert!(rules_off.contains(&"DOMAIN-SUFFIX,challenges.cloudflare.com,天悦云"));
        assert!(rules_off.contains(&"DOMAIN-SUFFIX,withpersona.com,Claude-Fixed"));

        // DNS 深度加固：保留用户原有 nameserver，补全 dns.ipv6:false 与 fake-ip-filter，绝不强行注入海外 DoH fallback 导致 DNS 死锁
        inject_fake_ip_dns_into_yaml_value(&mut doc).unwrap();
        assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(false));
        assert_eq!(doc["dns"]["nameserver"][0].as_str(), Some("223.5.5.5"));
        assert!(
            doc["dns"].get("fallback").is_none(),
            "原订阅无 fallback 时绝不得强行注入海外 DoH fallback"
        );
        assert!(doc["dns"]["fake-ip-filter"].as_sequence().is_some_and(|s| s.iter().any(|x| x.as_str() == Some("time.windows.com"))));
    }

    #[test]
    fn v047_dns_deadlock_root_fix_sanitizes_legacy_fallback_and_upgrades_v2_script() {
        // 1) 真实机场订阅形态（带 fallback-filter: CN 但刻意不配 fallback）：注入 Claude-Fixed 与 Fake-IP 后绝不能凭空塞入 fallback
        let clean_sub = r#"
mode: rule
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  fallback-filter:
    geoip: true
    geoip-code: CN
proxies:
  - name: 🇺🇸美国1|流媒体AI
    type: vless
  - name: 🇸🇬中国移动|广电专用 新加坡|流媒体AI
    type: hysteria2
  - name: 🇺🇸中国移动|广电专用 美国|流媒体AI
    type: hysteria2
  - name: 🇨🇳台湾1|流媒体AI
    type: anytls
  - name: 🇭🇰香港1|流媒体AI
    type: vless
proxy-groups:
  - name: 天悦云
    type: select
    proxies: [🇺🇸美国1|流媒体AI, 🇭🇰香港1|流媒体AI]
rules:
  - MATCH,天悦云
"#;
        let mut clean_doc: serde_yaml::Value = serde_yaml::from_str(clean_sub).unwrap();
        let cnt = inject_claude_fixed_into_yaml_value_with_options(&mut clean_doc, true).unwrap();
        assert_eq!(cnt, 4, "应纳入 US + 2 个移动海外专线 + TW 共 4 节点，仅剔除 HK");
        assert!(clean_doc["dns"].get("fallback").is_none());
        inject_fake_ip_dns_into_yaml_value(&mut clean_doc).unwrap();
        assert!(clean_doc["dns"].get("fallback").is_none());

        // 2) 模拟旧版 v0.4.5 已污染的 clash-verge.yaml（带 1.1.1.1/8.8.8.8 DoH fallback 且无 proxy-server-nameserver）
        let poisoned_yaml = r#"
mode: rule
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver:
    - https://dns.alidns.com/dns-query
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  fallback-filter:
    geoip: true
    geoip-code: CN
proxies:
  - name: 🇺🇸美国1|流媒体AI
    type: vless
proxy-groups: []
rules:
  - MATCH,DIRECT
"#;
        assert!(
            detect_clash_yaml_dns_deadlock(poisoned_yaml),
            "必须精准检出旧版毒瘤海外 DoH fallback 死锁"
        );
        let mut poisoned_doc: serde_yaml::Value = serde_yaml::from_str(poisoned_yaml).unwrap();
        let _ = inject_claude_fixed_into_yaml_value_with_options(&mut poisoned_doc, true).unwrap();
        assert!(
            poisoned_doc["dns"].get("fallback").is_none(),
            "热重载注入时必须自动排雷旧版毒瘤 fallback"
        );
        let sanitized_str = serde_yaml::to_string(&poisoned_doc).unwrap();
        assert!(!detect_clash_yaml_dns_deadlock(&sanitized_str));

        // 3) 若用户/机场自己配置了自定义 fallback 但漏配 proxy-server-nameserver：保留自定义 fallback 并自动补齐国内直连 proxy-server-nameserver
        let custom_fb_yaml = r#"
dns:
  enable: true
  nameserver:
    - 223.5.5.5
  fallback:
    - tls://dns.quad9.net
"#;
        let mut custom_doc: serde_yaml::Value = serde_yaml::from_str(custom_fb_yaml).unwrap();
        assert!(sanitize_clash_dns_deadlock_in_yaml_value(&mut custom_doc, true));
        assert_eq!(custom_doc["dns"]["fallback"][0].as_str(), Some("tls://dns.quad9.net"));
        assert_eq!(
            custom_doc["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("223.5.5.5"),
            "自有 fallback 必须自动补齐 proxy-server-nameserver 防节点域名解析死锁"
        );

        // 4) 旧版 v2 标准 Script.js 含海外 DoH fallback 注入：必须检出漂移与死锁，并自动整模板升级到 v3
        let legacy_v2_script = format!(
            "/**\n * // FD-CLAUDE-GUARD-SCHEMA: v2\n */\n{}\n{}\nfunction main(config) {{\n  if (!Array.isArray(config.dns.fallback) || config.dns.fallback.length === 0) {{\n    config.dns.fallback = [\"https://1.1.1.1/dns-query\", \"https://8.8.8.8/dns-query\"];\n  }}\n  return config;\n}}\n",
            render_blocked_region_js_block(),
            render_claude_rules_js_block(true)
        );
        assert!(detect_script_js_dns_deadlock(&legacy_v2_script));
        assert!(detect_script_js_drift(Some(&legacy_v2_script), true).is_some());
        let (upgraded, mode) = merge_clash_override_script(Some(&legacy_v2_script), true);
        assert_eq!(mode, ScriptMergeMode::FallbackReplaced);
        assert!(!detect_script_js_dns_deadlock(&upgraded));
        assert_eq!(detect_script_js_drift(Some(&upgraded), true), None);
    }

    #[tokio::test]
    #[ignore = "Gate 2 真机双向闭环实测：旧规则态检出异常 -> 一键无损升级并验证保留 AGY/Google 自定义段 -> 开关热同步 -> 反向撤回 100% 干净还原"]
    async fn live_v035_bidirectional_clash_hardening_and_rollback_audit() {
        let running_claude = crate::process::list_claude_processes();
        assert!(
            running_claude.is_empty(),
            "安全守卫拦截：检测到本机仍有 {} 个运行中的 Claude 进程，严禁在 Claude 运行时执行真机 Clash 双向闭环测试，以免触发宿主热熔断。",
            running_claude.len()
        );
        let dir = clash_verge_config_dir().expect("必须能定位本机 Clash Verge 配置目录");
        let ep = discover_endpoint().await.expect("本机 Clash Verge Mihomo 必须在线");
        let script_path = dir.join("profiles").join("Script.js");
        let runtime_yaml_path = dir.join("clash-verge.yaml");
        let profiles_yaml_path = dir.join("profiles.yaml");
        let baseline_path = crate::rollback::baseline_file_path();

        // 完整记录测试前原始状态，并注册 RAII Drop 守卫确保即使中途断言失败也无条件还原宿主机文件
        let orig_script = fs::read_to_string(&script_path).ok();
        let orig_runtime_yaml = fs::read_to_string(&runtime_yaml_path).expect("read clash-verge.yaml");
        let orig_profiles_yaml = fs::read_to_string(&profiles_yaml_path).ok();
        let orig_baseline = fs::read_to_string(&baseline_path).ok();
        // 记录测试前运行态策略组选择，收尾热重载后精准恢复 GLOBAL 与 Claude-Fixed 指针，避免测试留尾脱离保护
        let orig_proxies_snapshot = fetch_proxies_raw(&ep).await.ok();
        let orig_global_now = orig_proxies_snapshot
            .as_ref()
            .and_then(|p| p.get("GLOBAL"))
            .and_then(|g| g.get("now"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let orig_claude_fixed_now = orig_proxies_snapshot
            .as_ref()
            .and_then(|p| p.get("Claude-Fixed"))
            .and_then(|g| g.get("now"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let profiles_dir = dir.join("profiles");
        let before_baks: std::collections::HashSet<String> = fs::read_dir(&profiles_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();

        struct HostClashRestoreGuard {
            script_path: std::path::PathBuf,
            runtime_yaml_path: std::path::PathBuf,
            profiles_yaml_path: std::path::PathBuf,
            baseline_path: std::path::PathBuf,
            profiles_dir: std::path::PathBuf,
            orig_script: Option<String>,
            orig_runtime_yaml: String,
            orig_profiles_yaml: Option<String>,
            orig_baseline: Option<String>,
            before_baks: std::collections::HashSet<String>,
        }
        impl Drop for HostClashRestoreGuard {
            fn drop(&mut self) {
                match &self.orig_script {
                    Some(s) => {
                        let _ = fs::write(&self.script_path, s);
                    }
                    None => {
                        let _ = fs::remove_file(&self.script_path);
                    }
                }
                let _ = fs::write(&self.runtime_yaml_path, &self.orig_runtime_yaml);
                if let Some(orig_p) = &self.orig_profiles_yaml {
                    let _ = fs::write(&self.profiles_yaml_path, orig_p);
                }
                match &self.orig_baseline {
                    Some(b) => {
                        let _ = fs::write(&self.baseline_path, b);
                    }
                    None => {
                        let _ = fs::remove_file(&self.baseline_path);
                    }
                }
                if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
                    for e in entries.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        if name.starts_with("Script.js.bak-") && !self.before_baks.contains(&name) {
                            let _ = fs::remove_file(e.path());
                        }
                    }
                }
            }
        }
        let _restore_guard = HostClashRestoreGuard {
            script_path: script_path.clone(),
            runtime_yaml_path: runtime_yaml_path.clone(),
            profiles_yaml_path: profiles_yaml_path.clone(),
            baseline_path: baseline_path.clone(),
            profiles_dir: profiles_dir.clone(),
            orig_script: orig_script.clone(),
            orig_runtime_yaml: orig_runtime_yaml.clone(),
            orig_profiles_yaml: orig_profiles_yaml.clone(),
            orig_baseline: orig_baseline.clone(),
            before_baks: before_baks.clone(),
        };

        // 清空历史 clash_rules 基线，确保本次正向注入严格捕获“阶段 1A 写入的 v2 样本”作为 First-Write-Wins 基线
        let mut bl_clean = crate::rollback::load_baseline_from(&baseline_path);
        bl_clean.clash_rules = None;
        let _ = crate::rollback::save_baseline_to(&baseline_path, &bl_clean);

        // 阶段 1A：先主动写入一份 v2 旧版 Script.js 样本（不依赖宿主机当前是否已升至 v3），验证必检出脚本漂移
        let has_custom_agy = orig_script
            .as_deref()
            .map(|s| s.contains("AGY_TELEMETRY_RULES"))
            .unwrap_or(false);
        let seeded_v2_script = if has_custom_agy {
            format!(
                "/**\n * // FD-CLAUDE-GUARD-SCHEMA: v2\n */\nconst AGY_TELEMETRY_RULES = [];\nfunction resolveMainProxyGroup(config) {{ return \"PROXY\"; }}\n{}\n{}\nconst CLAUDE_RULES = [\n  \"DOMAIN-SUFFIX,claude.ai,Claude-Fixed\",\n];\n{}\nfunction main(config) {{\n  return config;\n}}\n",
                render_blocked_region_js_block(),
                SCRIPT_RULES_BEGIN,
                SCRIPT_RULES_END
            )
        } else {
            format!(
                "/**\n * // FD-CLAUDE-GUARD-SCHEMA: v2\n */\n{}\n{}\nfunction main(config) {{\n  if (!Array.isArray(config.dns?.fallback) || config.dns.fallback.length === 0) {{\n    config.dns = config.dns || {{}};\n    config.dns.fallback = [\"https://1.1.1.1/dns-query\", \"https://8.8.8.8/dns-query\"];\n  }}\n  return config;\n}}\n",
                render_blocked_region_js_block(),
                render_claude_rules_js_block(true)
            )
        };
        fs::write(&script_path, &seeded_v2_script).expect("write seeded v2 Script.js");

        let cfg_on = AppConfig::default();
        let real_before_bundle = run_all_preflight_checks(&cfg_on, 0).await;
        let real_before_group = real_before_bundle
            .report
            .items
            .iter()
            .find(|i| i.id == "node_group")
            .unwrap();
        println!(
            "[LIVE-1A 写入 v2 旧样本] status={:?} summary={} | script_drift={:?}",
            real_before_group.status,
            real_before_group.summary,
            real_before_bundle.rule_audit.script_drift_reason
        );
        assert_ne!(
            real_before_group.status,
            CheckStatus::Ok,
            "持久化 Script.js 为 v2 旧版时，node_group 必须检出脚本漂移预警"
        );
        assert!(
            real_before_bundle.rule_audit.script_drift_reason.is_some(),
            "必须精准识别 v2 旧版 Script.js 漂移"
        );

        // 阶段 1B：将运行态 clash-verge.yaml 模拟回退为旧规则（剥离新遥测/KYC/CF盾规则）并热重载，验证运行态体检同样精准抓出逃逸
        let mut legacy_doc: serde_yaml::Value =
            serde_yaml::from_str(&orig_runtime_yaml).expect("parse orig yaml");
        if let Some(rules_seq) = legacy_doc.get_mut("rules").and_then(|v| v.as_sequence_mut()) {
            rules_seq.retain(|r| {
                let s = r.as_str().unwrap_or("");
                !s.contains("browser-intake-datadoghq.com")
                    && !s.contains("withpersona.com,Claude-Fixed")
                    && !s.contains("challenges.cloudflare.com,Claude-Fixed")
                    && !s.contains("chrome-native-host.exe,Claude-Fixed")
            });
        }
        let legacy_yaml = serde_yaml::to_string(&legacy_doc).expect("serialize legacy yaml");
        reload_config_via_payload(&ep, &legacy_yaml)
            .await
            .expect("reload legacy yaml");
        tokio::time::sleep(Duration::from_millis(250)).await;

        let before_bundle = run_all_preflight_checks(&cfg_on, 0).await;
        let before_group = before_bundle
            .report
            .items
            .iter()
            .find(|i| i.id == "node_group")
            .unwrap();
        println!(
            "[LIVE-1B 模拟旧运行态] status={:?} summary={} | gaps={:?}",
            before_group.status,
            before_group.summary,
            before_bundle.rule_audit.required_gap_messages()
        );
        assert_ne!(
            before_group.status,
            CheckStatus::Ok,
            "旧规则态下 node_group 必须检出隐患，绝不得报假绿灯"
        );
        assert!(
            before_bundle
                .rule_audit
                .telemetry_escape_items
                .iter()
                .any(|(d, _)| d == "browser-intake-datadoghq.com"),
            "必须精准检出 browser-intake-datadoghq.com 遥测逃逸"
        );

        // 阶段 2：一键正向升级（无损更新 Script.js + 热重载 Mihomo）
        let fix = execute_fix_item("node_group", &cfg_on, 0)
            .await
            .expect("execute_fix_item node_group must succeed");
        let after_group = fix
            .report
            .items
            .iter()
            .find(|i| i.id == "node_group")
            .unwrap();
        println!(
            "[LIVE-2 正向升级] success={} status={:?} msg={}",
            fix.success, after_group.status, fix.message
        );
        assert!(fix.success, "正向一键升级必须一次变绿: {}", fix.message);
        assert_eq!(after_group.status, CheckStatus::Ok);

        // 验证 2A：Script.js 既升级了新规则与标记块，又 100% 保留了用户原有的 AGY/Google 自定义扩展段
        let upgraded_script = fs::read_to_string(&script_path).expect("read upgraded Script.js");
        assert!(upgraded_script.contains("browser-intake-datadoghq.com"));
        assert!(upgraded_script.contains("withpersona.com"));
        assert!(upgraded_script.contains("chrome-native-host.exe"));
        if orig_script
            .as_deref()
            .map(|s| s.contains("AGY_TELEMETRY_RULES"))
            .unwrap_or(false)
        {
            assert!(
                upgraded_script.contains("AGY_TELEMETRY_RULES"),
                "无损升级必须 100% 保留用户自定义 AGY_TELEMETRY_RULES"
            );
            assert!(
                upgraded_script.contains("resolveMainProxyGroup"),
                "无损升级必须 100% 保留用户自定义 Google/主组函数"
            );
        }

        // 验证 2B：运行态 Mihomo /rules 审计全绿，且 statsig.anthropic.com 走 Claude-Fixed（不被 REJECT）
        let rules_now = fetch_rules_raw(&ep).await.expect("fetch_rules_raw");
        let proxies_now = fetch_proxies_raw(&ep).await.expect("fetch_proxies_raw");
        let mcfg_now = fetch_configs(&ep).await.expect("fetch_configs");
        let audit_ok = audit_claude_rules(&rules_now, Some(&proxies_now), Some(&mcfg_now), true);
        assert!(
            !audit_ok.has_required_upgrade_gap(),
            "升级后运行态审计应 0 缺口: {:?}",
            audit_ok.required_gap_messages()
        );
        assert_eq!(
            crate::mihomo::resolve_first_matching_rule_proxy(&rules_now, "statsig.anthropic.com").as_deref(),
            Some("Claude-Fixed")
        );

        // 阶段 3：测试守卫配置关闭 CF/Stripe 开关后的热同步
        let cfg_off = AppConfig {
            lock_cf_and_stripe_to_claude: false,
            ..Default::default()
        };
        let sync_note = sync_clash_rules_for_config(&cfg_off)
            .await
            .expect("sync off must succeed")
            .expect("should return sync note");
        println!("[LIVE-3 关闭CF/Stripe热同步] {sync_note}");
        let rules_off = fetch_rules_raw(&ep).await.expect("fetch_rules_raw off");
        let cf_proxy_off =
            crate::mihomo::resolve_first_matching_rule_proxy(&rules_off, "challenges.cloudflare.com");
        assert_ne!(
            cf_proxy_off.as_deref(),
            Some("Claude-Fixed"),
            "关闭开关热同步后 challenges.cloudflare.com 不应再强锁 Claude-Fixed"
        );

        // 阶段 4：反向撤回并验证 100% 干净还原（含 E1 遥测 REJECT 清理 + 阶段 1A 样本 Script.js 字节级一致）
        let rb = crate::rollback::rollback_single_item("clash_rules").await;
        println!("[LIVE-4 反向撤回] ok={} msg={}", rb.ok, rb.message);
        assert!(rb.ok, "撤回必须成功: {}", rb.message);
        let restored_script = fs::read_to_string(&script_path).expect("read restored Script.js");
        assert_eq!(
            restored_script, seeded_v2_script,
            "撤回后 Script.js 必须 100% 字节级还原至注入前基线样本"
        );
        let yaml_after_rb = fs::read_to_string(&runtime_yaml_path).expect("read yaml after rollback");
        assert!(!yaml_after_rb.contains("Claude-Fixed"), "撤回后 clash-verge.yaml 不得残留 Claude-Fixed");
        assert!(
            !yaml_after_rb.contains("browser-intake-datadoghq.com,REJECT")
                && !yaml_after_rb.contains("(DOMAIN-SUFFIX,browser-intake-datadoghq.com)"),
            "E1 回归：撤回后 clash-verge.yaml 不得残留本工具注入的 REJECT 遥测规则"
        );

        // 收尾：先同步恢复运行态配置并热重载，再精准还原测试前 GLOBAL 与 Claude-Fixed 运行态指针，最后由 _restore_guard 还原文件
        let _ = fs::write(&runtime_yaml_path, &orig_runtime_yaml);
        let _ = reload_config_via_payload(&ep, &orig_runtime_yaml).await;
        if let Some(ref orig_cf) = orig_claude_fixed_now {
            let _ = crate::mihomo::select_proxy_in_group(&ep, "Claude-Fixed", orig_cf).await;
        }
        if let Some(ref orig_gl) = orig_global_now {
            let _ = crate::mihomo::select_proxy_in_group(&ep, "GLOBAL", orig_gl).await;
        }
        drop(_restore_guard);
    }

    #[test]
    fn v041_m103_identity_verify_confirmed_blocks_and_fuzzy_164_never_blocks() {
        assert!(scan_text_for_identity_verify_confirmed("redirect to https://portal.anthropic.com/verify").contains(&"portal_verification"));
        assert!(scan_text_for_identity_verify_confirmed("withpersona inquiry kyc_required").contains(&"persona_kyc_verification"));
        assert!(scan_text_for_identity_verify_confirmed("oauth failed: permission_error len=164").is_empty());
        assert!(scan_text_for_kyc_or_perm_notice("oauth failed: permission_error len=164"));

        // 1) 实锤 Persona/Portal -> Fail，并提示清理+换节点
        let (fail_item, fail_flag) = evaluate_local_ban_contamination(
            4,
            &[],
            &["portal_verification".into()],
            false,
            "US-Node-01",
            None,
        );
        assert!(fail_flag);
        assert_eq!(fail_item.status, CheckStatus::Fail);
        assert_eq!(fail_item.fix_label.as_deref(), Some("清理账户记录（备份）"));

        // 2) 已清记录但未换旧节点 -> 直接通过 Ok，仅建议换节点（绝不阻断启动）
        let (node_advisory_ok, node_advisory_flag) = evaluate_local_ban_contamination(
            0,
            &[],
            &[],
            false,
            "US-Node-01",
            Some("US-Node-01"),
        );
        assert!(!node_advisory_flag);
        assert_eq!(node_advisory_ok.status, CheckStatus::Ok);
        assert!(node_advisory_ok.summary.contains("已清理通过"));
        assert!(node_advisory_ok.guide.contains("非强制建议项"));

        // 3) 换了不同节点 -> Ok
        let (switched_ok, _) = evaluate_local_ban_contamination(
            0,
            &[],
            &[],
            false,
            "US-Node-02",
            None,
        );
        assert_eq!(switched_ok.status, CheckStatus::Ok);

        // 4) 模糊 len=164 -> 绝不拦截，保持 Ok，仅在说明中提示
        let (fuzzy_ok, fuzzy_flag) = evaluate_local_ban_contamination(
            3,
            &[],
            &[],
            true,
            "US-Node-02",
            None,
        );
        assert!(!fuzzy_flag);
        assert_eq!(fuzzy_ok.status, CheckStatus::Ok);
        assert!(fuzzy_ok.guide.contains("不拦截启动"));
    }

    #[test]
    fn v041_m104_single_account_lock_three_states_and_zero_org_id() {
        let mut known = HashMap::new();
        known.insert(
            "0ffb0302".to_string(),
            crate::account_audit::KnownAccountMeta {
                org_prefix8: "0ffb0302".into(),
                email_masked: Some("star***at@outlook.com".into()),
                plan: Some("Free".into()),
                source: "云端核验".into(),
                updated_at_ms: 1_700_000_000_000,
            },
        );
        known.insert(
            "a4722ea6".to_string(),
            crate::account_audit::KnownAccountMeta {
                org_prefix8: "a4722ea6".into(),
                email_masked: Some("jaso***11@gmail.com".into()),
                plan: Some("Pro".into()),
                source: "云端核验".into(),
                updated_at_ms: 1_700_000_000_000,
            },
        );

        let assert_no_org_or_primary = |item: &PreflightItem| {
            let joined = format!(
                "{}\n{}\n{}\n{}\n{}",
                item.title,
                item.summary,
                item.evidence,
                item.guide,
                item.fix_label.as_deref().unwrap_or("")
            );
            assert!(!joined.contains("0ffb0302"), "控制台严禁出现组织号: {joined}");
            assert!(!joined.contains("a4722ea6"), "控制台严禁出现组织号: {joined}");
            assert!(!joined.contains("orgId"), "控制台严禁出现 orgId: {joined}");
            assert!(!joined.contains("主号"), "控制台严禁出现主号: {joined}");
        };

        // 1) 0 账号 -> Ok
        let empty_audit = crate::watchdog::AccountLogAudit::default();
        let empty_local = crate::account_audit::local_scan::LocalAccountAudit::default();
        let (zero_item, zero_conflict, zero_org) =
            evaluate_single_account_lock(&empty_audit, &empty_local, &known, None);
        assert!(!zero_conflict);
        assert!(zero_org.is_none());
        assert_eq!(zero_item.status, CheckStatus::Ok);
        assert_no_org_or_primary(&zero_item);

        // 1b) 默认清理完成后：桌面端与 CLI 均未登录，仅保留受防误删保护的 Claude-Data 历史会话目录 -> 必须直接返回 Ok（绝不死锁 Warn）
        let mut protected_sessions_only = crate::account_audit::local_scan::LocalAccountAudit::default();
        protected_sessions_only.desktop.session_dir_org_prefixes =
            vec!["0ffb0302".into(), "a4722ea6".into()];
        let (clean_ok, clean_conflict, clean_org) =
            evaluate_single_account_lock(&empty_audit, &protected_sessions_only, &known, None);
        assert!(!clean_conflict);
        assert!(clean_org.is_none());
        assert_eq!(clean_ok.status, CheckStatus::Ok);
        assert!(clean_ok.guide.contains("不阻断启动"));
        assert_no_org_or_primary(&clean_ok);

        // 2) 1 账号未确认 -> Warn，引导确认继续使用当前号
        let mut one_local = crate::account_audit::local_scan::LocalAccountAudit::default();
        one_local.desktop.org_id_prefixes = vec!["0ffb0302".into()];
        one_local.desktop.latest_active_org_prefix = Some("0ffb0302".into());
        let (one_warn, one_conflict, one_org) =
            evaluate_single_account_lock(&empty_audit, &one_local, &known, None);
        assert!(!one_conflict);
        assert_eq!(one_org.as_deref(), Some("0ffb0302"));
        assert_eq!(one_warn.status, CheckStatus::Warn);
        assert_eq!(one_warn.fix_label.as_deref(), Some("确认继续使用当前号"));
        assert!(one_warn.summary.contains("star***at@outlook.com"));
        assert_no_org_or_primary(&one_warn);

        // 3) 1 账号在本次会话确认后 -> Ok
        let (one_ok, one_ok_conflict, _) =
            evaluate_single_account_lock(&empty_audit, &one_local, &known, Some("0ffb0302"));
        assert!(!one_ok_conflict);
        assert_eq!(one_ok.status, CheckStatus::Ok);
        assert_no_org_or_primary(&one_ok);

        // 4) 2 账号遗留 -> Fail，只能清理登录状态
        let mut two_local = one_local.clone();
        two_local.claude_json.org_uuid_prefix8 = Some("a4722ea6".into());
        two_local.claude_json.email_masked = Some("jaso***11@gmail.com".into());
        two_local.cross_client_org_mismatch = true;
        let (two_fail, two_conflict, _) =
            evaluate_single_account_lock(&empty_audit, &two_local, &known, Some("0ffb0302"));
        assert!(two_conflict);
        assert_eq!(two_fail.status, CheckStatus::Fail);
        assert_eq!(two_fail.fix_label.as_deref(), Some("清理登录状态（先备份）"));
        assert_no_org_or_primary(&two_fail);
    }

    #[test]
    fn reset_console_session_on_cleanup_clears_confirmed_and_clean_launch_flags() {
        reset_all_console_session_for_test();
        mark_clean_empty_launch_in_session();
        confirm_current_account_in_session("0ffb0302");
        mark_clean_empty_launch_in_session();
        assert!(is_current_account_confirmed_in_session("0ffb0302"));
        assert!(console_guard_session()
            .read()
            .expect("read session")
            .launched_clean_empty_in_session);

        reset_console_session_on_cleanup();

        assert!(!is_current_account_confirmed_in_session("0ffb0302"));
        assert!(!console_guard_session()
            .read()
            .expect("read session")
            .launched_clean_empty_in_session);
    }

    #[test]
    fn nd01_nd05_custom_domains_inject_and_remove_cleanly() {
        let base_yaml = r#"
proxies:
  - name: "🇺🇸美国1|原生"
    type: vless
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - "🇺🇸美国1|原生"
rules:
  - MATCH,PROXY
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(base_yaml).unwrap();
        let custom_c = vec!["relay.new-claude.dev".to_string()];
        let custom_r = vec!["fp.thirdparty-telemetry.net".to_string()];
        inject_claude_fixed_into_yaml_value_with_custom(&mut doc, true, &custom_c, &custom_r, &[])
            .unwrap();
        let rules: Vec<String> = doc
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(
            rules.iter().any(|r| r == "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT"),
            "必须前置注入 ND-01 QUIC UDP 443 禁用规则"
        );
        assert!(rules.iter().any(|r| r == "DOMAIN-SUFFIX,relay.new-claude.dev,Claude-Fixed"));
        assert!(rules.iter().any(|r| r == "DOMAIN-SUFFIX,fp.thirdparty-telemetry.net,REJECT"));

        // 移除自定义域后应同步从 YAML 清理，无残留
        inject_claude_fixed_into_yaml_value_with_custom(
            &mut doc,
            true,
            &[],
            &[],
            &[
                "DOMAIN-SUFFIX,relay.new-claude.dev,Claude-Fixed".into(),
                "DOMAIN-SUFFIX,fp.thirdparty-telemetry.net,REJECT".into(),
            ],
        )
        .unwrap();
        let rules_after: Vec<String> = doc
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        assert!(!rules_after.iter().any(|r| r.contains("relay.new-claude.dev")));
        assert!(!rules_after.iter().any(|r| r.contains("fp.thirdparty-telemetry.net")));
    }

    #[test]
    fn r2_p0_2_v3_standard_script_upgrades_cleanly_to_v4_without_loop_and_merges_google_fixed() {
        // 1) 存量 v3 标准模板（带新标记块、无 config.sniffer 且无 v4 schema）必须走 FallbackReplaced 整模板升级，彻底消灭升级死循环
        let legacy_v3 = format!(
            "/**\n * FD-CLAUDE-GUARD-SCHEMA: v3\n */\n{}\n{}\nfunction main(config) {{\n  claudeGroup.proxies = [\"DIRECT\"];\n  return config;\n}}\n",
            render_blocked_region_js_block(),
            render_claude_rules_js_block(true)
        );
        assert!(
            detect_script_js_drift(Some(&legacy_v3), true).is_some(),
            "旧版 v3 模板缺 sniffer 且含 DIRECT 回退必须被漂移检测捕获"
        );
        let (upgraded, mode) = merge_clash_override_script(Some(&legacy_v3), true);
        assert_eq!(mode, ScriptMergeMode::FallbackReplaced);
        assert!(upgraded.contains("FD-CLAUDE-GUARD-SCHEMA: v6"));
        assert!(upgraded.contains("config.sniffer"));
        assert!(!upgraded.contains("claudeGroup.proxies = [\"DIRECT\"]"));
        assert_eq!(
            detect_script_js_drift(Some(&upgraded), true),
            None,
            "升级至 v6 后漂移必须彻底归零，杜绝死循环"
        );
        assert!(
            !is_custom_user_override_script(&upgraded),
            "v6 标准模板绝不能被误判为用户自定义脚本"
        );

        // 2) Google-Fixed 组与旧规则必须平滑并入 Claude-Fixed，且 fake-ip-filter 彻底清洗危险绕过项
        let yaml = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter:
    - "*.lan"
    - "+"
    - "+.com"
    - "+.ai"
    - "*.clau.de"
    - "accounts.google.com"
    - "geosite:geolocation-!cn"
sniffer:
  enable: false
  sniff:
    TLS:
      ports: [8443]
  skip-domain:
    - "Mijia Cloud"
    - "*.claude.ai"
    - "+"
proxies:
  - name: "🇺🇸 美国 CN2 GIA"
    type: vless
  - name: "HK01"
    type: vless
  - name: "HK-TW"
    type: vless
proxy-groups:
  - name: Google-Fixed
    type: select
    proxies:
      - "🇺🇸 美国 CN2 GIA"
rules:
  - DOMAIN-SUFFIX,mail.google.com,Google-Fixed
  - DOMAIN-SUFFIX,demo.example.com,天悦云
  - MATCH,🐟 漏网之鱼
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let cnt = inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
        assert_eq!(cnt, 1, "必须放行 🇺🇸 美国 CN2 GIA 并剔除 HK01 与 HK-TW");
        let groups = doc["proxy-groups"].as_sequence().unwrap();
        assert!(
            !groups
                .iter()
                .any(|g| g.get("name").and_then(|n| n.as_str()) == Some("Google-Fixed")),
            "无其他策略组引用时，冗余的旧 Google-Fixed 组必须被干净合并移除"
        );
        let rules: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(rules.contains(&"DOMAIN-SUFFIX,mail.google.com,Claude-Fixed"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,accounts.google.com,Claude-Fixed"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,oauth2.googleapis.com,Claude-Fixed"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,appleid.apple.com,Claude-Fixed"));

        inject_fake_ip_dns_into_yaml_value(&mut doc).unwrap();
        let fip: Vec<&str> = doc["dns"]["fake-ip-filter"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(fip, vec!["*.lan"]);
        let tls_ports: Vec<u64> = doc["sniffer"]["sniff"]["TLS"]["ports"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_u64())
            .collect();
        assert!(tls_ports.contains(&443), "TLS 嗅探端口必须强制包含 443");
        let skip: Vec<&str> = doc["sniffer"]["skip-domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(skip, vec!["Mijia Cloud"]);
    }

    #[test]
    fn v0423_chromium_doh_mode_detects_missing_default_and_ignores_explicit_off() {
        assert_eq!(
            classify_chromium_doh_mode(&serde_json::json!({})),
            Some("automatic-default"),
            "全新 Chrome/Edge 缺失 dns_over_https 字段时默认启用自动 DoH"
        );
        assert_eq!(
            classify_chromium_doh_mode(&serde_json::json!({ "dns_over_https": {} })),
            Some("automatic-default")
        );
        assert_eq!(
            classify_chromium_doh_mode(&serde_json::json!({ "dns_over_https": { "mode": "automatic" } })),
            Some("automatic")
        );
        assert_eq!(
            classify_chromium_doh_mode(&serde_json::json!({ "dns_over_https": { "mode": "secure" } })),
            Some("secure")
        );
        assert_eq!(
            classify_chromium_doh_mode(&serde_json::json!({ "dns_over_https": { "mode": "off" } })),
            None,
            "显式关闭 DoH 时必须放行不误报"
        );
    }

    #[test]
    fn v0424_google_agy_merge_and_binance_isolation_priority_audit() {
        let yaml = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter:
    - "*.lan"
    - "+.stun.*.*"
    - "stun.l.google.com"
  fallback-filter:
    geoip: true
    domain:
      - "+.github.com"
proxies:
  - name: "🇺🇸美国1|流媒体AI"
    type: ss
  - name: "🇨🇳台湾3|流媒体AI"
    type: ss
  - name: "🇸🇬中国移动|广电专用 新加坡|流媒体AI"
    type: ss
  - name: "🇭🇰香港1"
    type: ss
proxy-groups:
  - name: "天悦云"
    type: select
    proxies: ["🇺🇸美国1|流媒体AI", "🇨🇳台湾3|流媒体AI", "🇭🇰香港1"]
  - name: "Binance-Proxy"
    type: select
    proxies: ["🇨🇳台湾3|流媒体AI", "🇸🇬中国移动|广电专用 新加坡|流媒体AI"]
  - name: "Google-Fixed"
    type: select
    proxies: ["🇺🇸美国1|流媒体AI"]
rules:
  - DOMAIN-SUFFIX,binance.com,Binance-Proxy
  - PROCESS-NAME,Binance.exe,Binance-Proxy
  - DOMAIN,mtalk.google.com,DIRECT
  - DOMAIN-SUFFIX,lens.l.google.com,DIRECT
  - DOMAIN-SUFFIX,google.com,Google-Fixed
  - MATCH,天悦云
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let cnt = inject_claude_fixed_into_yaml_value_full(&mut doc, true, &[], &[], &[], true)
            .unwrap();
        assert_eq!(cnt, 3, "必须保留美国/台湾/中国移动新加坡，仅剔除香港");

        let groups = doc["proxy-groups"].as_sequence().unwrap();
        let group_names: Vec<&str> = groups
            .iter()
            .filter_map(|g| g.get("name").and_then(|v| v.as_str()))
            .collect();
        assert!(group_names.contains(&"Claude-Fixed"));
        assert!(group_names.contains(&"Binance-Proxy"), "严禁触碰或删除 Binance-Proxy");
        assert!(group_names.contains(&"天悦云"), "严禁触碰原订阅主策略组");
        assert!(!group_names.contains(&"Google-Fixed"), "无引用旧 Google-Fixed 应自动并入移除");

        let rules: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // 1. 优先级铁律：Claude 核心规则必须严格排在 AGY 遥测拦截与 Google 全系之前
        let pos_claude_ai = rules.iter().position(|&r| r == "DOMAIN-SUFFIX,claude.ai,Claude-Fixed").unwrap();
        let pos_claude_proc = rules.iter().position(|&r| r == "PROCESS-NAME,Claude.exe,Claude-Fixed").unwrap();
        let pos_agy_tel = rules
            .iter()
            .position(|&r| r == "AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT")
            .unwrap();
        let pos_google = rules.iter().position(|&r| r == "DOMAIN-SUFFIX,google.com,Claude-Fixed").unwrap();
        let pos_loopback = rules.iter().position(|&r| r == "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve").unwrap();
        let pos_agy_proc = rules.iter().position(|&r| r == "PROCESS-NAME,Antigravity.exe,Claude-Fixed").unwrap();
        let pos_geosite = rules.iter().position(|&r| r == "GEOSITE,google,Claude-Fixed").unwrap();
        assert!(pos_claude_ai < pos_loopback && pos_loopback < pos_claude_proc && pos_claude_proc < pos_agy_tel);
        assert!(pos_agy_tel < pos_google && pos_google < pos_agy_proc && pos_agy_proc < pos_geosite);

        // 2. 清理原订阅 DIRECT 冲突，保留 Binance-Proxy 零冲突
        assert!(!rules.contains(&"DOMAIN,mtalk.google.com,DIRECT"));
        assert!(!rules.contains(&"DOMAIN-SUFFIX,lens.l.google.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,binance.com,Binance-Proxy"));
        assert!(rules.contains(&"PROCESS-NAME,Binance.exe,Binance-Proxy"));

        // 3. DNS 加固：移除 stun.*、补齐 fallback-filter、绝不凭空注入 fallback
        let fip: Vec<&str> = doc["dns"]["fake-ip-filter"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(fip, vec!["*.lan"]);
        assert!(doc["dns"].get("fallback").is_none(), "严禁凭空创建 dns.fallback");
        let ff_dom: Vec<&str> = doc["dns"]["fallback-filter"]["domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(ff_dom.contains(&"+.goog") && ff_dom.contains(&"+.googleapis.com") && ff_dom.contains(&"+.gstatic.cn"));
    }

    #[test]
    fn v0425_redteam_no_resolve_google_merge_fake_ip_cleanup_geosite_guard_and_script_identity() {
        // 1. 标准 Script.js 模板绝不可被误判为自定义脚本
        let std_script = include_str!("../../../clash-scripts/claude-verge-override.js");
        assert!(
            !is_custom_user_override_script(std_script),
            "标准 v5 Script.js 模板绝不可被 is_custom_user_override_script 误判为自定义脚本"
        );

        // 2. 含 ,no-resolve / 空格的旧 Google-Fixed 规则改写后无残留引用，且安全移除 Google-Fixed 组
        let yaml = r#"
proxies:
  - name: "🇺🇸 美国原生"
    type: vmess
proxy-groups:
  - name: "Google-Fixed"
    type: select
    proxies:
      - "🇺🇸 美国原生"
  - name: "Binance-Proxy"
    type: select
    proxies:
      - "🇺🇸 美国原生"
dns:
  enable: true
  fake-ip-filter:
    - "*.lan"
    - "mtalk.google.com"
    - "+.gstatic.com"
    - "+.l.google.com"
    - "services.googleapis.cn"
    - "antigravity.google"
    - "stun.*"
sniffer:
  enable: true
  skip-domain:
    - "Mijia Cloud"
    - "mtalk.google.com"
    - "+.gstatic.com"
    - "antigravity.google"
rules:
  - "IP-CIDR,142.250.0.0/15,Google-Fixed,no-resolve"
  - "GEOIP,google,Google-Fixed,no-resolve"
  - "DOMAIN-SUFFIX,custom-google.example, Google-Fixed"
  - "DOMAIN-SUFFIX,binance.com,Binance-Proxy"
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        inject_claude_fixed_into_yaml_value_full(&mut doc, true, &[], &[], &[], false).unwrap();
        let groups = doc["proxy-groups"].as_sequence().unwrap();
        assert!(!groups.iter().any(|g| g["name"].as_str() == Some("Google-Fixed")));
        assert!(groups.iter().any(|g| g["name"].as_str() == Some("Binance-Proxy")));
        let rules: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(rules.contains(&"IP-CIDR,142.250.0.0/15,Claude-Fixed,no-resolve"));
        assert!(rules.contains(&"GEOIP,google,Claude-Fixed,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,custom-google.example, Claude-Fixed"));
        assert!(!rules.iter().any(|r| crate::mihomo::rule_references_group(r, "Google-Fixed")));

        // 3. fake-ip-filter 与 sniffer.skip-domain 均彻底清洗高频 Google/AGY 绕过项
        let fip: Vec<&str> = doc["dns"]["fake-ip-filter"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(fip, vec!["*.lan"]);
        let skip: Vec<&str> = doc["sniffer"]["skip-domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(skip, vec!["Mijia Cloud"]);

        // 4. geosite.dat 校验拦截 0 字节损坏文件与 geodata-mode: false
        let td = tempfile::tempdir().unwrap();
        fs::write(td.path().join("geosite.dat"), b"").unwrap();
        assert!(!has_valid_geosite_dat(td.path(), None), "0 字节损坏 geosite.dat 必须被拦截");
        fs::write(td.path().join("geosite.dat"), vec![0u8; 70 * 1024]).unwrap();
        assert!(has_valid_geosite_dat(td.path(), None));
        let disabled_geo: serde_yaml::Value = serde_yaml::from_str("geodata-mode: false\n").unwrap();
        assert!(!has_valid_geosite_dat(td.path(), Some(&disabled_geo)));
    }

    #[test]
    #[ignore = "真机只读端到端验收：动态读取本机当前激活订阅 YAML -> 可选订阅专属脚本 -> 全局 Script.js，验证 Claude/Google/AGY 优先级与首匹配"]
    fn live_v0424_real_subscription_chain_e2e_audit() {
        let dir = clash_verge_config_dir().expect("定位 Clash Verge 配置目录");
        let profiles_dir = dir.join("profiles");
        let profiles_yaml_path = dir.join("profiles.yaml");
        let global_js = profiles_dir.join("Script.js");
        assert!(profiles_yaml_path.exists(), "缺少 profiles.yaml");
        assert!(global_js.exists(), "缺少全局 Script.js: {}", global_js.display());

        // 动态从 profiles.yaml 定位当前激活的 remote 订阅文件及其可选专属脚本（不硬编码旧订阅文件名）
        let p_doc: serde_yaml::Value =
            serde_yaml::from_str(&fs::read_to_string(&profiles_yaml_path).expect("read profiles.yaml"))
                .expect("parse profiles.yaml");
        let current_uid = p_doc
            .get("current")
            .and_then(|v| v.as_str())
            .expect("profiles.yaml 缺少 current 订阅 uid");
        let items = p_doc
            .get("items")
            .and_then(|v| v.as_sequence())
            .expect("profiles.yaml 缺少 items");
        let cur_item = items
            .iter()
            .find(|it| it.get("uid").and_then(|v| v.as_str()) == Some(current_uid))
            .expect("未在 items 中找到 current 订阅");
        let sub_file = cur_item
            .get("file")
            .and_then(|v| v.as_str())
            .expect("current 订阅缺少 file 字段");
        let sub_yaml = profiles_dir.join(sub_file);
        assert!(sub_yaml.exists(), "缺少当前订阅文件: {}", sub_yaml.display());

        let sub_script_opt: Option<PathBuf> = cur_item
            .get("option")
            .and_then(|o| o.get("script"))
            .and_then(|v| v.as_str())
            .and_then(|uid| {
                items.iter().find_map(|it| {
                    if it.get("uid").and_then(|v| v.as_str()) == Some(uid) {
                        it.get("file")
                            .and_then(|f| f.as_str())
                            .map(|f| profiles_dir.join(f))
                            .filter(|p| p.exists())
                    } else {
                        None
                    }
                })
            });

        let raw_yaml = fs::read_to_string(&sub_yaml).expect("read sub yaml");
        let yaml_val: serde_yaml::Value =
            serde_yaml::from_str(raw_yaml.trim_start_matches('\u{feff}')).expect("parse sub yaml");
        let json_val: serde_json::Value =
            serde_json::to_value(&yaml_val).expect("convert yaml to json");
        let tmp_dir = tempfile::tempdir().expect("tempdir");
        let sub_json_path = tmp_dir.path().join("sub.json");
        let runner_path = tmp_dir.path().join("verify.mjs");
        fs::write(&sub_json_path, serde_json::to_string(&json_val).unwrap()).unwrap();

        let runner_js = r#"
import fs from "node:fs";
import vm from "node:vm";

const [subJsonPath, subJsPath, globalJsPath] = process.argv.slice(2);
const subConfig = JSON.parse(fs.readFileSync(subJsonPath, "utf8"));
const globalScript = fs.readFileSync(globalJsPath, "utf8");

function runOverride(jsCode, cfg) {
  const ctx = vm.createContext({ console });
  vm.runInContext(jsCode, ctx);
  if (typeof ctx.main !== "function") throw new Error("main() not found");
  return ctx.main(cfg);
}

let curCfg = subConfig;
let hasSubBinance = false;
if (subJsPath && subJsPath !== "__NONE__" && fs.existsSync(subJsPath)) {
  const subScript = fs.readFileSync(subJsPath, "utf8");
  hasSubBinance = subScript.includes("Binance-Proxy");
  curCfg = runOverride(subScript, curCfg);
}
const finalCfg = runOverride(globalScript, curCfg);

const groups = finalCfg["proxy-groups"] || [];
const groupMap = new Map(groups.map((g) => [g.name, g]));
const groupNames = groups.map((g) => g.name);
const claudeGroup = groupMap.get("Claude-Fixed");
const binanceGroup = groupMap.get("Binance-Proxy");

function matchRule(rules, { domain = "", proc = "", ip = "", network = "TCP", port = 443 }) {
  const dLow = domain.toLowerCase();
  const pLow = proc.toLowerCase();
  function matchAtom(type, val) {
    const t = type.trim().toUpperCase();
    const v = val.trim().toLowerCase();
    if (t === "DOMAIN") return dLow === v;
    if (t === "DOMAIN-SUFFIX") return dLow === v || dLow.endsWith("." + v);
    if (t === "DOMAIN-KEYWORD") return dLow.includes(v);
    if (t === "PROCESS-NAME") return pLow === v;
    if (t === "NETWORK") return network.toLowerCase() === v;
    if (t === "DST-PORT") return String(port) === v;
    if (t === "IP-CIDR") return v === "127.0.0.0/8" && ip.startsWith("127.");
    if (t === "IP-CIDR6") return v === "::1/128" && ip === "::1";
    return false;
  }
  for (let i = 0; i < rules.length; i++) {
    const r = String(rules[i]).trim();
    if (r.startsWith("AND,")) {
      const lastComma = r.lastIndexOf(",");
      const target = r.slice(lastComma + 1).trim();
      const expr = r.slice(4, lastComma).trim();
      const atoms = [...expr.matchAll(/\(([^(),]+),([^(),]+)\)/g)];
      if (atoms.length > 0 && atoms.every((m) => matchAtom(m[1], m[2]))) {
        return { index: i, rule: r, target };
      }
      continue;
    }
    const parts = r.split(",");
    const type = parts[0].trim().toUpperCase();
    if (type === "MATCH") return { index: i, rule: r, target: parts[1].trim() };
    if (parts.length >= 3 && matchAtom(type, parts[1])) {
      return { index: i, rule: r, target: parts[2].trim() };
    }
  }
  return { index: -1, rule: null, target: null };
}

const rules = finalCfg.rules || [];
const probes = [
  { name: "claude.ai (Chrome)", q: { domain: "claude.ai", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "claude.ai (UDP 443 QUIC)", q: { domain: "claude.ai", proc: "chrome.exe", network: "UDP", port: 443 }, expect: "REJECT" },
  { name: "browser-intake-datadoghq.com", q: { domain: "browser-intake-datadoghq.com", proc: "Claude.exe" }, expect: "REJECT" },
  { name: "play.googleapis.com (Antigravity.exe)", q: { domain: "play.googleapis.com", proc: "Antigravity.exe" }, expect: "REJECT" },
  { name: "play.googleapis.com (language_server_windows_x64.exe)", q: { domain: "play.googleapis.com", proc: "language_server_windows_x64.exe" }, expect: "REJECT" },
  { name: "csp.withgoogle.com (Antigravity.exe)", q: { domain: "csp.withgoogle.com", proc: "Antigravity.exe" }, expect: "REJECT" },
  { name: "businessaicode.googleapis.com (agy.exe)", q: { domain: "businessaicode.googleapis.com", proc: "agy.exe" }, expect: "REJECT" },
  { name: "play.googleapis.com (Chrome 正常服务不误伤)", q: { domain: "play.googleapis.com", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "google.com", q: { domain: "google.com", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "youtube.com", q: { domain: "youtube.com", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "gemini.google.com", q: { domain: "gemini.google.com", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "antigravity.google", q: { domain: "antigravity.google", proc: "Antigravity.exe" }, expect: "Claude-Fixed" },
  { name: "lens.l.google.com (覆写原 DIRECT)", q: { domain: "lens.l.google.com", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "mtalk.google.com (覆写原 DIRECT)", q: { domain: "mtalk.google.com", proc: "chrome.exe" }, expect: "Claude-Fixed" },
  { name: "Antigravity.exe 外网进程兜底", q: { domain: "unknown-endpoint.example.org", proc: "Antigravity.exe" }, expect: "Claude-Fixed" },
  { name: "Antigravity.exe 本地回环 127.0.0.1", q: { ip: "127.0.0.1", proc: "Antigravity.exe" }, expect: "DIRECT" }
];
if (hasSubBinance) {
  probes.push(
    { name: "binance.com", q: { domain: "binance.com", proc: "chrome.exe" }, expect: "Binance-Proxy" },
    { name: "api.binance.com", q: { domain: "api.binance.com", proc: "chrome.exe" }, expect: "Binance-Proxy" },
    { name: "bnbstatic.com", q: { domain: "bnbstatic.com", proc: "chrome.exe" }, expect: "Binance-Proxy" },
    { name: "Binance.exe 进程兜底", q: { domain: "some-exchange-cdn.test", proc: "Binance.exe" }, expect: "Binance-Proxy" }
  );
}

const results = probes.map((p) => {
  const m = matchRule(rules, p.q);
  return { name: p.name, pass: m.target === p.expect, got: m.target, expect: p.expect, index: m.index, rule: m.rule };
});
const failedProbes = results.filter((r) => !r.pass);
const fip = finalCfg.dns?.["fake-ip-filter"] || [];
const ffDomain = finalCfg.dns?.["fallback-filter"]?.domain || [];
const claudeNodes = claudeGroup?.proxies || [];
const checks = {
  subFile: subJsonPath,
  hasSubBinance,
  groupNames,
  hasClaudeFixed: Boolean(claudeGroup),
  binanceOk: !hasSubBinance || Boolean(binanceGroup),
  noRedundantGoogleFixed: !groupMap.has("Google-Fixed"),
  claudeNodeCount: claudeNodes.length,
  keepsTaiwan: claudeNodes.some((n) => n.includes("台湾")),
  keepsChinaMobileSG: claudeNodes.some((n) => n.includes("中国移动") && n.includes("新加坡")),
  excludesHK: !claudeNodes.some((n) => n.includes("香港")),
  ipv6False: finalCfg.ipv6 === false && finalCfg.dns?.ipv6 === false,
  enhancedFakeIp: finalCfg.dns?.["enhanced-mode"] === "fake-ip",
  noStunInFakeIpFilter: !fip.some((x) => typeof x === "string" && x.toLowerCase().includes("stun.")),
  noInjectedFallback: !finalCfg.dns?.fallback,
  fallbackFilterHasGoogle: ["+.goog", "+.googleapis.com", "+.gstatic.com", "+.gstatic.cn"].every((d) => ffDomain.includes(d)),
  hasGeositeGoogle: rules.includes("GEOSITE,google,Claude-Fixed"),
  hasGeositeYoutube: rules.includes("GEOSITE,youtube,Claude-Fixed"),
  claudeBeforeGoogleAndAgy:
    rules.indexOf("DOMAIN-SUFFIX,claude.ai,Claude-Fixed") <
    rules.indexOf("AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT") &&
    rules.indexOf("AND,((DOMAIN,play.googleapis.com),(PROCESS-NAME,Antigravity.exe)),REJECT") <
    rules.indexOf("DOMAIN-SUFFIX,google.com,Claude-Fixed"),
  totalRules: rules.length,
  probePassed: results.filter((r) => r.pass).length,
  probeTotal: results.length
};
console.log(JSON.stringify({ checks, failedProbes }, null, 2));
if (
  failedProbes.length > 0 ||
  !checks.hasClaudeFixed ||
  !checks.binanceOk ||
  !checks.noRedundantGoogleFixed ||
  !checks.keepsTaiwan ||
  !checks.keepsChinaMobileSG ||
  !checks.excludesHK ||
  !checks.ipv6False ||
  !checks.enhancedFakeIp ||
  !checks.noStunInFakeIpFilter ||
  !checks.noInjectedFallback ||
  !checks.claudeBeforeGoogleAndAgy
) {
  process.exit(2);
}
"#;
        fs::write(&runner_path, runner_js).unwrap();
        let sub_script_arg = sub_script_opt
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "__NONE__".to_string());
        let out = std::process::Command::new("node")
            .arg(&runner_path)
            .arg(&sub_json_path)
            .arg(&sub_script_arg)
            .arg(&global_js)
            .output()
            .expect("invoke node");
        println!("{}", String::from_utf8_lossy(&out.stdout));
        if !out.status.success() {
            panic!(
                "真实订阅端到端串联校验失败: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn script_v5_upgrades_to_v6_with_tun_harden_and_custom_neutralize_roundtrips() {
        // 1) 旧版 SCHEMA v5（无 TUN-HARDEN）标准脚本升级必须注入 TUN-HARDEN 与 v6
        let full_v6 = render_full_override_script_with_custom_and_geosite(true, &[], &[], false);
        let simulated_v5 = replace_marker_block(
            &full_v6.replace("FD-CLAUDE-GUARD-SCHEMA: v6", "FD-CLAUDE-GUARD-SCHEMA: v5"),
            SCRIPT_TUN_HARDEN_BEGIN,
            SCRIPT_TUN_HARDEN_END,
            "// legacy v5 without tun harden",
        )
        .unwrap()
        .replace(SCRIPT_TUN_HARDEN_BEGIN, "")
        .replace(SCRIPT_TUN_HARDEN_END, "");
        assert!(detect_script_js_drift(Some(&simulated_v5), true).is_some());
        let (upgraded, mode) = merge_clash_override_script(Some(&simulated_v5), true);
        assert_eq!(mode, ScriptMergeMode::FallbackReplaced);
        assert!(upgraded.contains("FD-CLAUDE-GUARD-SCHEMA: v6"));
        assert!(upgraded.contains("isSafePrivateOrReservedCidr"));

        // 2) 含用户自定义扩展的 Script.js 经撤回中立化后再执行合并修复，100% 保留自定义代码并恢复建组与 TUN-HARDEN
        let custom_script = format!("{full_v6}\nconst USER_CUSTOM_CORP_RULE = \"10.88.0.0/16\";\n");
        assert!(is_custom_user_override_script(&custom_script));
        let dir = tempfile::tempdir().unwrap();
        let sp = dir.path().join("Script.js");
        fs::write(&sp, &custom_script).unwrap();
        let _ = crate::rollback::safe_rollback_script_js_file(&sp, None).unwrap();
        let neutralized = fs::read_to_string(&sp).unwrap();
        assert!(neutralized.starts_with("// [FD-CLAUDE-GUARD-NEUTRALIZED]"));
        assert!(neutralized.contains("USER_CUSTOM_CORP_RULE"));

        let (remerged, rmode) = merge_clash_override_script(Some(&neutralized), true);
        assert_eq!(rmode, ScriptMergeMode::MarkerUpdated);
        assert!(!remerged.starts_with("// [FD-CLAUDE-GUARD-NEUTRALIZED]"));
        assert!(remerged.contains("USER_CUSTOM_CORP_RULE"));
        assert!(remerged.contains("isSafePrivateOrReservedCidr"));
        assert!(remerged.contains("config[\"proxy-groups\"].unshift(claudeGroup)"));
    }

    #[test]
    fn parse_netsh_teredo_active_ignores_client_header_rows_and_detects_real_active() {
        // 1) 已禁用但包含 Client Refresh Interval / Client Port 字段绝不误报
        let disabled_out = "\
Teredo Parameters
---------------------------------------------
Type                    : disabled
Server Name             : win1910.ipv6.microsoft.com.
Client Refresh Interval : 30 seconds
Client Port             : unspecified
State                   : offline
Error                   : none
";
        assert!(!parse_netsh_teredo_active(disabled_out));

        // 2) Type=disabled 但 State 为过渡态/非英文时仍应判为未启用
        let disabled_weird_state = "\
Type                    : disabled
Client Refresh Interval : 30 seconds
State                   : probe
";
        assert!(!parse_netsh_teredo_active(disabled_weird_state));

        // 3) 默认 natawareclient 但 State=offline / dormant 判为未活跃
        let offline_client = "\
Type                    : natawareclient
Client Refresh Interval : 30 seconds
State                   : offline
";
        assert!(!parse_netsh_teredo_active(offline_client));

        // 4) 真实活跃态（Type=enterpriseclient + State=qualified）必须检出
        let active_qualified = "\
Type                    : enterpriseclient
Client Refresh Interval : 30 seconds
State                   : qualified
";
        assert!(parse_netsh_teredo_active(active_qualified));

        // 5) 中文键名与中文状态兼容
        let zh_disabled = "类型 : 禁用\n状态 : 脱机\n";
        assert!(!parse_netsh_teredo_active(zh_disabled));
        let zh_active = "类型 : 客户端\n状态 : 已限定\n";
        assert!(parse_netsh_teredo_active(zh_active));

        // 6) PowerShell Get-NetTeredoConfiguration / Get-NetTeredoState 英文属性主路径
        assert_eq!(parse_ps_teredo_active("Disabled", ""), Some(false));
        assert_eq!(parse_ps_teredo_active("Disabled", "offline"), Some(false));
        assert_eq!(parse_ps_teredo_active("Client", "qualified"), Some(true));
        assert_eq!(
            parse_ps_teredo_active("EnterpriseClient", "probe"),
            Some(true)
        );
        assert_eq!(parse_ps_teredo_active("Client", "offline"), Some(false));
        assert_eq!(parse_ps_teredo_active("Default", "dormant"), Some(false));
        // Get-NetTeredoState 在禁用/无对象时 State 为空且 Type=Default，需返回 None 交由 netsh 回退确认
        assert_eq!(parse_ps_teredo_active("Default", ""), None);
        assert_eq!(parse_ps_teredo_active("", ""), None);
    }

    #[cfg(windows)]
    #[test]
    fn parse_netsh_teredo_active_decodes_real_cp936_gbk_bytes_without_fail_open() {
        // 真实中文 Windows (CP936 / GBK) 下 `netsh interface teredo show state` 原始字节夹具：
        // - "Teredo 参数" -> b"Teredo " + [0xB2, 0xCE, 0xCA, 0xFD]
        // - "类型" -> [0xC0, 0xE0, 0xD0, 0xCD]
        // - "客户端刷新间隔" -> [0xBF, 0xCD, 0xBB, 0xA7, 0xB6, 0xCB, 0xCB, 0xA2, 0xD0, 0xC2, 0xBC, 0xE4, 0xB8, 0xF4]
        // - "状态" -> [0xD7, 0xB4, 0xCC, 0xAC]
        // 注意：中文版 Windows 的键名为 GBK 中文，而枚举值仍常为英文 disabled / client / qualified / offline
        fn build_gbk_teredo_sample(type_val: &str, state_val: &str) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"Teredo ");
            buf.extend_from_slice(&[0xB2, 0xCE, 0xCA, 0xFD]); // 参数
            buf.extend_from_slice(b"\r\n---------------------------------------------\r\n");
            buf.extend_from_slice(&[0xC0, 0xE0, 0xD0, 0xCD]); // 类型
            buf.extend_from_slice(format!("                    : {type_val}\r\n").as_bytes());
            buf.extend_from_slice(&[
                0xBF, 0xCD, 0xBB, 0xA7, 0xB6, 0xCB, 0xCB, 0xA2, 0xD0, 0xC2, 0xBC, 0xE4, 0xB8, 0xF4,
            ]); // 客户端刷新间隔
            buf.extend_from_slice(b"          : 30 seconds\r\n");
            buf.extend_from_slice(&[0xD7, 0xB4, 0xCC, 0xAC]); // 状态
            buf.extend_from_slice(format!("                    : {state_val}\r\n").as_bytes());
            buf
        }

        // 1) 已禁用：类型=disabled, 状态=offline -> 必须返回 false
        let gbk_disabled = build_gbk_teredo_sample("disabled", "offline");
        let decoded_disabled =
            crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_disabled, 936);
        assert!(decoded_disabled.contains("类型"));
        assert!(decoded_disabled.contains("状态"));
        assert!(!parse_netsh_teredo_active(&decoded_disabled));

        // 2) 真实活跃态：类型=client, 状态=qualified -> 必须返回 true；
        //    同步反向证伪：旧的 from_utf8_lossy 会把 GBK 键名解成 U+FFFD 乱码，错误返回 false（fail-open）！
        let gbk_active = build_gbk_teredo_sample("client", "qualified");
        assert!(
            !parse_netsh_teredo_active(&String::from_utf8_lossy(&gbk_active)),
            "证伪：直接 from_utf8_lossy 解码 GBK 字节必然丢失“类型/状态”键导致漏报"
        );
        let decoded_active =
            crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_active, 936);
        assert!(decoded_active.contains("类型"));
        assert!(decoded_active.contains("状态"));
        assert!(
            parse_netsh_teredo_active(&decoded_active),
            "按 CP936 解码 GBK 字节后必须检出 client+qualified 活跃 Teredo"
        );

        // 3) 未连接态：类型=client, 状态=offline -> 必须返回 false
        let gbk_offline = build_gbk_teredo_sample("client", "offline");
        let decoded_offline =
            crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_offline, 936);
        assert!(!parse_netsh_teredo_active(&decoded_offline));

        // 4) 若当前宿主机 OEM 代码页本身为 CP936（中文 Windows），端到端验证默认 OEM 解码入口同样命中
        let oem_cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() };
        if oem_cp == 936 {
            assert!(!parse_netsh_teredo_active_bytes(&gbk_disabled));
            assert!(parse_netsh_teredo_active_bytes(&gbk_active));
            assert!(!parse_netsh_teredo_active_bytes(&gbk_offline));
        }
    }

    #[test]
    fn post_fix_recheck_failure_message_appends_real_reason_and_ipv6_probe_hint() {
        let base_msg = "已禁用 Windows 物理网卡 ms_tcpip6 绑定与 Teredo/6to4/ISATAP 隧道，并写入 DisabledComponents=0x21。";
        let ipv6_probe_fail = PreflightItem {
            id: "sys_ipv6".into(),
            part: CheckPart::Must,
            cat: "2. Windows 系统环境（改系统）".into(),
            icon: "ipv6".into(),
            mode: "管理员一键 + 实测".into(),
            title: "Windows 网卡 IPv6 禁用".into(),
            status: CheckStatus::Fail,
            summary: "[FD_ERR_4649] 严重：真实外网 IPv6 探针可直连出网，存在真实本地 IP 泄漏风险！".into(),
            evidence: String::new(),
            guide: String::new(),
            fix_label: None,
            is_kill_item: true,
            is_failover: false,
        };
        let out = format_post_fix_recheck_failure_message("sys_ipv6", base_msg, Some(&ipv6_probe_fail));
        assert!(out.contains("但复测仍未通过：[FD_ERR_4649]"));
        assert!(out.contains("ipv6: false"));
        assert!(out.contains("Tailscale"));

        // 非 IPv6 项仅附带真实复测摘要，不误附 IPv6 提示
        let mut generic_fail = ipv6_probe_fail.clone();
        generic_fail.id = "node_dns".into();
        generic_fail.is_kill_item = false;
        generic_fail.summary = "DNS 仍未落入 Fake-IP 网段".into();
        let out_dns = format_post_fix_recheck_failure_message("node_dns", "已尝试写入 Fake-IP。", Some(&generic_fail));
        assert!(out_dns.contains("但复测仍未通过：DNS 仍未落入 Fake-IP 网段"));
        assert!(!out_dns.contains("Tailscale"));
    }

    #[tokio::test]
    #[ignore = "真机只读 preflight 分项耗时基准测试（连续 5 轮打印每一项毫秒耗时与中位数）"]
    async fn live_preflight_timing_breakdown() {
        let cfg = crate::config::load_config(&crate::config::default_config_path());
        let mut totals = Vec::new();
        for round in 1..=5 {
            let bundle = run_all_preflight_checks(&cfg, 0).await;
            totals.push(bundle.timings.total_ms);
            println!(
                "[ROUND {round}] total={}ms | must={}/{} opt={}/{} | {}",
                bundle.timings.total_ms,
                bundle.snapshot.must_passed,
                bundle.snapshot.must_total,
                bundle.snapshot.opt_passed,
                bundle.snapshot.opt_total,
                serde_json::to_string(&bundle.timings).unwrap()
            );
        }
        totals.sort_unstable();
        let med = totals[totals.len() / 2];
        println!("[SUMMARY] totals={totals:?} median={med}ms");
    }
}

#[cfg(test)]
mod tests_config_honesty;
