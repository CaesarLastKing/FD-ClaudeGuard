pub mod ai_platform;
mod conn_parse;
mod conn_close;
pub use conn_close::{close_stale_google_agy_connections_except_node_on, try_close_all_live_claude_connections_except_node_on, try_close_all_live_claude_connections_on};
mod live_conns;
pub mod recent_history;
pub use live_conns::*;
mod snap_sync;
pub use snap_sync::*;
pub(crate) mod obs;
mod rule_match;
pub(crate) use rule_match::{decode_reg_sz_utf16le, matches_guard_firewall_rule_record};
pub(crate) mod safety;
pub use conn_parse::{
    mihomo_connections_need_local_port_lookup, mihomo_connections_value_need_local_port_lookup,
    parse_claude_connections_value_with_options, parse_claude_connections_with_options,
};

use crate::mihomo::{mihomo_request, MihomoEndpoint};
use crate::process::{
    kill_claude_process_tree, resolve_all_claude_firewall_targets, resolve_claude_exe_path,
};
pub use crate::process::surface::classify_connection_client_surface;
use crate::process::surface::is_browser_process_name;
use crate::protocol::FD_ERR_KILL_SWITCH;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};

/// 全进程热熔断并发抢占锁，防止 2s 哨兵、500ms 雷达与预检三条路径同时重复落锁
static KILLSWITCH_TRIGGERING: AtomicBool = AtomicBool::new(false);

/// RAII 抢占锁守卫：离开作用域自动释放并发标志
pub struct KillSwitchTriggerGuard;

impl Drop for KillSwitchTriggerGuard {
    fn drop(&mut self) {
        KILLSWITCH_TRIGGERING.store(false, Ordering::SeqCst);
    }
}

/// 尝试以原子 CAS 抢占全进程熔断执行权；若已有路径正在执行熔断，返回 None
pub fn try_acquire_killswitch_trigger_lock() -> Option<KillSwitchTriggerGuard> {
    let guard = KILLSWITCH_TRIGGERING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| KillSwitchTriggerGuard);
    if guard.is_none() {
        obs::note("INFO", "killswitch", "killswitch_trigger_skipped", "busy", None, "已有路径正在执行熔断，本次触发被并发锁挡下", None);
    }
    guard
}

/// M-01：查询全进程热熔断锁是否正处于执行中（供手动触发命令有界轮询等待终态）
pub fn is_killswitch_triggering() -> bool {
    KILLSWITCH_TRIGGERING.load(Ordering::SeqCst)
}

/// 增量 15 + ND-04：本工具写入的全部 Windows Defender 防火墙规则统一固定前缀
pub const FIREWALL_RULE_PREFIX: &str = "FDClaudeGuard_KillSwitch_";
pub const FIREWALL_RULE_NAME: &str = "FDClaudeGuard_KillSwitch_BlockOut";
pub const FIREWALL_RULE_NATIVE_HOST_NAME: &str = "FDClaudeGuard_KillSwitch_BlockOut_NativeHost";
pub const FIREWALL_RULE_CLI_NAME: &str = "FDClaudeGuard_KillSwitch_BlockOut_Cli";
pub const FIREWALL_RULE_COWORK_SVC_NAME: &str = "FDClaudeGuard_KillSwitch_BlockOut_CoworkSvc";
pub const FIREWALL_RULE_HELPER_NAME: &str = "FDClaudeGuard_KillSwitch_BlockOut_Helper";
pub const FIREWALL_RULE_ANTHROPIC_CIDR_NAME: &str =
    "FDClaudeGuard_KillSwitch_BlockOut_AnthropicCIDR";
pub const FIREWALL_WAKE_RULE_NAME: &str = "FDClaudeGuard_KillSwitch_WakeWindow";
pub const FIREWALL_WAKE_RULE_NATIVE_HOST_NAME: &str =
    "FDClaudeGuard_KillSwitch_WakeWindow_NativeHost";
pub const FIREWALL_WAKE_RULE_CLI_NAME: &str = "FDClaudeGuard_KillSwitch_WakeWindow_Cli";
pub const FIREWALL_WAKE_RULE_COWORK_SVC_NAME: &str =
    "FDClaudeGuard_KillSwitch_WakeWindow_CoworkSvc";
pub const FIREWALL_WAKE_RULE_HELPER_NAME: &str = "FDClaudeGuard_KillSwitch_WakeWindow_Helper";
pub const FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME: &str =
    "FDClaudeGuard_KillSwitch_WakeWindow_AnthropicCIDR";
/// Anthropic 官方自有直属 ASN (AS399358) 公网 IPv4/IPv6 CIDR：
/// 在 BlockOut / WakeWindow 期间作为第二层目标地址级 WFP 防火墙阻断兜底，
/// 封死 node.exe CLI、浏览器 DoH 直连、IDE 插件及 Cowork Hyper-V vmwp.exe NAT 绕过进程级规则的直连逃逸（正常经代理节点发往机场服务器 IP 的探活与连接不受影响）。
pub const ANTHROPIC_DIRECT_BLOCK_CIDRS: &str = "160.79.104.0/23,2607:6bc0::/48";
pub const FIREWALL_PROBE_RULE_NAME: &str = "FDClaudeGuard_KillSwitch_Probe";
pub const FIREWALL_HELPER_TASK_NAME: &str = "FDClaudeGuard_FirewallHelper";
/// 兼容旧版本可能遗留的规则名，清理时一并清除
const LEGACY_FIREWALL_RULE_NAME: &str = "FDGuard_Block_Claude_Out";
const LEGACY_WAKE_HELPER_RULE_NAME: &str = "FDClaudeGuard_KillSwitch_WakePreBlock_Helper";

/// ND-04：需要检测与全量清理的全部本工具阻断防火墙规则清单（保持 100% 统一前缀与可逆清除）
pub const ALL_ACTIVE_BLOCK_RULE_NAMES: &[&str] = &[
    FIREWALL_RULE_NAME,
    FIREWALL_RULE_NATIVE_HOST_NAME,
    FIREWALL_RULE_CLI_NAME,
    FIREWALL_RULE_COWORK_SVC_NAME,
    FIREWALL_RULE_HELPER_NAME,
    FIREWALL_RULE_ANTHROPIC_CIDR_NAME,
    FIREWALL_WAKE_RULE_NAME,
    FIREWALL_WAKE_RULE_NATIVE_HOST_NAME,
    FIREWALL_WAKE_RULE_CLI_NAME,
    FIREWALL_WAKE_RULE_COWORK_SVC_NAME,
    FIREWALL_WAKE_RULE_HELPER_NAME,
    FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME,
    LEGACY_WAKE_HELPER_RULE_NAME,
    LEGACY_FIREWALL_RULE_NAME,
];

/// 单条 Claude 实时连接流记录（来自 Mihomo GET /connections）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeConn {
    pub id: String,
    pub anomaly: bool,
    pub process: String,
    pub host: String,
    pub rule: String,
    pub chain: String,
    pub action: String,
    pub time: String,
    /// 建连 Unix 毫秒时间戳（由 Mihomo RFC3339 `start` 解析，供前端实时计算连接持续时长）
    #[serde(default)]
    pub started_at_ms: Option<i64>,
    pub bytes_label: String,
    /// 连接累计字节数（upload + download，仅后端内部用于网页端真实流量增长判定，不序列化给前端）
    #[serde(skip)]
    pub total_bytes: u64,
    /// 域名业务分类（core_api / web_chat / feature_flag / asset_cdn / kyc_verify / cf_shield / payment / telemetry / update_status / oauth / local_ip / unknown_new）
    #[serde(default)]
    pub domain_category: String,
    /// 域大类："core"（Claude 核心域/OAuth/KYC/已收编业务）| "aux"（GitHub 等附属工具域或第三方遥测）
    #[serde(default)]
    pub domain_kind: String,
    /// 紧凑中文用途徽标（如 "核心 API" / "主站与会话" / "功能开关" / "遥测 · 行为监控" / "未收录新域"）
    #[serde(default)]
    pub purpose_label: String,
    /// 一句话大白话用途说明（供实时连接副文与悬停解释）
    #[serde(default)]
    pub purpose_detail: String,
    /// 是否为仅靠 PROCESS-NAME 兜底发现的未收录新域名（方案 B 纯自动只读雷达，零用户配置）
    #[serde(default)]
    pub is_unlisted_domain: bool,
    /// 连接来源端类型："desktop"（桌面客户端）| "orca"（Orca/Orca CLI）| "cli"（独立 CLI/终端）| "web"（浏览器网页端）| "unknown"（未识别）
    #[serde(default)]
    pub client_surface: String,
    /// 连接来源端紧凑中文标签："客户端" | "Orca" | "Orca CLI" | "CLI" | "网页端" | "未识别"
    #[serde(default)]
    pub client_surface_label: String,
    /// 若为 15 分钟短连接历史留痕记录，保存连接结束时的 Unix 毫秒时间戳；`None` 表示当前仍在活跃
    #[serde(default)]
    pub ended_at_ms: Option<i64>,
    /// 是否已被用户确认处理（与后端 state.acked_flow_ids 严格同步）
    #[serde(default)]
    pub acked: bool,
    /// 是否属于高危直连/禁区泄漏（命中 DIRECT 或 HK/MO/CN/RU 等禁区节点且未被 REJECT，用于毫秒级自动掐断）
    #[serde(default)]
    pub severe_leak: bool,
    /// 连接归属 AI 平台（"claude" | "gemini" | "gpt"，默认 "claude" 兼容旧数据）
    #[serde(default = "ai_platform::default_ai_platform")]
    pub ai_platform: String,
}

use ai_platform::{host_matches_suffix, is_ip_or_local_host};

/// 区分每个 Claude 相关连接域名的具体用途（唯一真源），并自动识别未收录新域（方案 B 自动雷达）
pub fn classify_claude_domain_purpose(
    host_raw: &str,
    is_rejected: bool,
    via_claude_fixed: bool,
) -> (&'static str, &'static str, &'static str, bool) {
    let trimmed_raw = host_raw.trim();
    let host_no_port = if let Some(rest) = trimmed_raw.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if trimmed_raw.matches(':').count() > 1 {
        // 纯 IPv6 字面量（含多个冒号，绝不按冒号截断）
        trimmed_raw
    } else {
        trimmed_raw.split(':').next().unwrap_or("")
    };
    let h = host_no_port.trim_end_matches('.').to_ascii_lowercase();

    // 1. 第 3 层第三方遥测与埋点域
    if host_matches_suffix(&h, "sentry.io") {
        return (
            "telemetry",
            "遥测 · 崩溃上报",
            "Sentry 错误堆栈与异常遥测上报（建议 REJECT 拦截）",
            false,
        );
    }
    if host_matches_suffix(&h, "browser-intake-datadoghq.com")
        || host_matches_suffix(&h, "datadoghq.com")
        || host_matches_suffix(&h, "datadoghq.eu")
    {
        return (
            "telemetry",
            "遥测 · 行为监控",
            "Datadog 客户端/网页指纹与性能事件上报（建议 REJECT 拦截）",
            false,
        );
    }
    if host_matches_suffix(&h, "statsigapi.net")
        || host_matches_suffix(&h, "statsig.com")
        || host_matches_suffix(&h, "statsigcdn.com")
        || host_matches_suffix(&h, "featureassets.org")
        || host_matches_suffix(&h, "prodregistryv2.org")
    {
        return (
            "telemetry",
            "遥测 · 埋点配置",
            "第三方 Statsig 通用埋点与事件上报（建议 REJECT 拦截）",
            false,
        );
    }
    if host_matches_suffix(&h, "intercom.io") || host_matches_suffix(&h, "intercomcdn.com") {
        return (
            "telemetry",
            "客服与追踪",
            "Intercom 在线客服组件与会话埋点（建议 REJECT 拦截）",
            false,
        );
    }
    if host_matches_suffix(&h, "segment.io")
        || host_matches_suffix(&h, "api.segment.com")
        || host_matches_suffix(&h, "honeycomb.io")
    {
        return (
            "telemetry",
            "遥测 · 链路追踪",
            "Segment / Honeycomb 事件追踪与埋点（建议 REJECT 拦截）",
            false,
        );
    }

    // 2. Anthropic / Claude 官方细分业务域
    if h == "statsig.anthropic.com" {
        return (
            "feature_flag",
            "功能开关",
            "Claude 模型列表、Artifacts 与新特性灰度开关（刻意保留不拦截）",
            false,
        );
    }
    if h == "api.anthropic.com" || h == "a-api.anthropic.com" || h.ends_with("-api.anthropic.com") {
        return (
            "core_api",
            "核心 API",
            "Anthropic 官方模型推理、桌面端与 Claude Code 核心接口",
            false,
        );
    }
    if h == "portal.anthropic.com"
        || host_matches_suffix(&h, "withpersona.com")
        || host_matches_suffix(&h, "persona.co")
    {
        return (
            "kyc_verify",
            "KYC 身份核验",
            "Anthropic 风控复审与 Persona 身份验证接口（需与主站同节点）",
            false,
        );
    }
    if h == "status.anthropic.com" {
        return (
            "update_status",
            "官方状态页",
            "Anthropic 服务可用性与宕机公告监测接口",
            false,
        );
    }
    if h == "console.anthropic.com" || h == "platform.anthropic.com" {
        return (
            "core_api",
            "开发者控制台",
            "Anthropic API 密钥、额度与组织管理控制台",
            false,
        );
    }
    if h == "downloads.claude.ai"
        || h == "assets.claude.ai"
        || h == "s-cdn.anthropic.com"
        || h == "assets-proxy.anthropic.com"
        || host_matches_suffix(&h, "servd-anthropic-website.b-cdn.net")
        || host_matches_suffix(&h, "claudeusercontent.com")
    {
        return (
            "asset_cdn",
            "资源 / 沙箱",
            "Artifacts 沙箱预览、客户端更新包与官方静态资源分发",
            false,
        );
    }
    if host_matches_suffix(&h, "mail.anthropic.com") {
        return (
            "web_chat",
            "官方邮件验证",
            "Anthropic 官方登录验证邮件与账号安全链接跳转",
            false,
        );
    }
    if host_matches_suffix(&h, "claude.ai")
        || host_matches_suffix(&h, "claude.com")
        || host_matches_suffix(&h, "clau.de")
        || host_matches_suffix(&h, "claude.gg")
    {
        return (
            "web_chat",
            "主站与会话",
            "Claude 网页端 / 桌面端主界面、账号鉴权与对话通信",
            false,
        );
    }
    if host_matches_suffix(&h, "anthropic.com")
        || host_matches_suffix(&h, "anthropic.ai")
        || host_matches_suffix(&h, "anthropic.org")
    {
        return (
            "web_chat",
            "官方站点",
            "Anthropic 官方主站、文档与认证关联服务",
            false,
        );
    }

    // 3. 关联基础设施（人机盾 / 支付 / OAuth / 出口探测）
    if host_matches_suffix(&h, "challenges.cloudflare.com") {
        return (
            "cf_shield",
            "CF 人机盾",
            "Cloudflare Turnstile 人机校验（与主站同节点可避免反复弹盾）",
            false,
        );
    }
    if host_matches_suffix(&h, "hcaptcha.com") || host_matches_suffix(&h, "hcaptcha.net") {
        return (
            "cf_shield",
            "hCaptcha 人机盾",
            "hCaptcha 登录与风控人机验证（需与 Claude 主站同节点防止双 IP 串线）",
            false,
        );
    }
    if host_matches_suffix(&h, "stripe.com")
        || host_matches_suffix(&h, "stripe.network")
        || host_matches_suffix(&h, "stripecdn.com")
        || host_matches_suffix(&h, "link.com")
    {
        return (
            "payment",
            "Stripe 支付",
            "Pro / Max 订阅绑卡与扣款反欺诈校验接口",
            false,
        );
    }
    if host_matches_suffix(&h, "accounts.google.com")
        || host_matches_suffix(&h, "oauth2.googleapis.com")
        || host_matches_suffix(&h, "appleid.apple.com")
    {
        return (
            "oauth",
            "OAuth 登录同源",
            "Google / Apple OAuth 授权登录（已与 Claude 主站同源锁定，防回调双 IP 分裂）",
            false,
        );
    }
    if host_matches_suffix(&h, "ip-api.com")
        || host_matches_suffix(&h, "ipapi.is")
        || host_matches_suffix(&h, "ipinfo.io")
    {
        return (
            "update_status",
            "出口 IP 探测",
            "本工具出口合规性与 IP 纯净度实时自检探针",
            false,
        );
    }

    // 4. 纯 IP 或局域网地址
    if is_ip_or_local_host(&h) {
        return (
            "local_ip",
            "直连 IP / 本地",
            "按 IP 直连或本机回环通信（无域名 SNI）",
            false,
        );
    }

    // 5. 未收录新域名自动雷达（Claude 进程发出但不在已知业务/遥测清单中的外部域名）
    if is_rejected {
        (
            "unknown_new",
            "未收录新域",
            "Claude 进程访问的未收录外部域名（当前已被规则拦截）",
            true,
        )
    } else if via_claude_fixed {
        (
            "unknown_new",
            "未收录新域",
            "Claude 进程访问的新外部域名，已由进程规则兜底走 Claude-Fixed",
            true,
        )
    } else {
        (
            "unknown_new",
            "未收录新域",
            "Claude 进程访问的新外部域名且未走 Claude-Fixed，请排查逃逸风险",
            true,
        )
    }
}
/// 4 层紧急防回传 / 防火墙熔断状态
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchState {
    pub active: bool,
    pub rule_name: String,
    pub target_exe: Option<String>,
    pub firewall_applied: bool,
    pub claude_connections_closed: usize,
    pub killed_processes: u32,
    pub telemetry_cleared_bytes: u64,
    pub reason: String,
    pub updated_at: String,
    /// M-01：标记本次熔断态是否携带明确的防火墙写入实测结论（残留恢复路径为 false -> GuardSnapshot 透传 None）
    #[serde(default)]
    pub firewall_evidence_known: bool,
}

impl Default for KillSwitchState {
    fn default() -> Self {
        Self {
            active: false,
            rule_name: FIREWALL_RULE_NAME.to_string(),
            target_exe: None,
            firewall_applied: false,
            claude_connections_closed: 0,
            killed_processes: 0,
            telemetry_cleared_bytes: 0,
            reason: String::new(),
            updated_at: String::new(),
            firewall_evidence_known: false,
        }
    }
}

fn is_self_guard_process_name(proc_name: &str) -> bool {
    let lower = proc_name.trim().to_ascii_lowercase();
    lower.contains("fd-claude-guard")
        || lower.contains("fd claude guard")
        || lower.contains("fd_claude_guard")
}

/// 格式化并规范化实时连接展示的来源进程（严禁在进程为空时假冒为 "Claude"）
/// 返回 None 表示属于本安全启动器自身进程应予以剔除
pub fn format_resolved_connection_process(
    raw_proc: &str,
    resolved_proc: Option<&str>,
) -> Option<String> {
    let chosen = if raw_proc.trim().is_empty() {
        resolved_proc.unwrap_or("").trim()
    } else {
        raw_proc.trim()
    };

    if is_self_guard_process_name(chosen) {
        return None;
    }
    if chosen.is_empty() {
        return Some("网页端 / 系统连接".into());
    }
    if is_browser_process_name(chosen) && !chosen.contains("网页端") {
        return Some(format!("{chosen} (网页端)"));
    }
    Some(chosen.to_string())
}

/// Windows 原生零子进程端口反查 PID/进程名映射（覆盖 AF_INET + AF_INET6 的 TCP/UDP 套接字表）
#[cfg(windows)]
pub fn build_local_port_process_map(
) -> (std::collections::HashMap<u16, String>, std::collections::HashMap<u16, String>) {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut pid_names: HashMap<u32, String> = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    if !exe.is_empty() {
                        pid_names.insert(entry.th32ProcessID, exe);
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
    }

    let mut tcp_map: HashMap<u16, String> = HashMap::new();
    unsafe {
        // TCP IPv4
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        for _ in 0..3 {
            if size < 4 {
                break;
            }
            let mut buf = vec![0u8; size as usize];
            let rc1 = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc1 == ERROR_INSUFFICIENT_BUFFER {
                size = size.saturating_add(4096);
                continue;
            }
            if rc1 == NO_ERROR {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                let rows_ptr = buf.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID;
                let max_fit = buf.len().saturating_sub(4) / row_size;
                for i in 0..count.min(max_fit) {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port > 0 {
                        if let Some(name) = pid_names.get(&row.dwOwningPid) {
                            tcp_map.entry(port).or_insert_with(|| name.clone());
                        }
                    }
                }
            }
            break;
        }
        // TCP IPv6（NET-P1-1：补齐双栈/IPv6 套接字端口归属反查）
        let mut size6: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        for _ in 0..3 {
            if size6 < 4 {
                break;
            }
            let mut buf = vec![0u8; size6 as usize];
            let rc1 = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size6,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc1 == ERROR_INSUFFICIENT_BUFFER {
                size6 = size6.saturating_add(4096);
                continue;
            }
            if rc1 == NO_ERROR {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                let rows_ptr = buf.as_ptr().add(4) as *const MIB_TCP6ROW_OWNER_PID;
                let max_fit = buf.len().saturating_sub(4) / row_size;
                for i in 0..count.min(max_fit) {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port > 0 {
                        if let Some(name) = pid_names.get(&row.dwOwningPid) {
                            tcp_map.entry(port).or_insert_with(|| name.clone());
                        }
                    }
                }
            }
            break;
        }
    }

    let mut udp_map: HashMap<u16, String> = HashMap::new();
    unsafe {
        // UDP IPv4
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        for _ in 0..3 {
            if size < 4 {
                break;
            }
            let mut buf = vec![0u8; size as usize];
            let rc1 = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc1 == ERROR_INSUFFICIENT_BUFFER {
                size = size.saturating_add(4096);
                continue;
            }
            if rc1 == NO_ERROR {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                let rows_ptr = buf.as_ptr().add(4) as *const MIB_UDPROW_OWNER_PID;
                let max_fit = buf.len().saturating_sub(4) / row_size;
                for i in 0..count.min(max_fit) {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port > 0 {
                        if let Some(name) = pid_names.get(&row.dwOwningPid) {
                            udp_map.entry(port).or_insert_with(|| name.clone());
                        }
                    }
                }
            }
            break;
        }
        // UDP IPv6
        let mut size6: u32 = 0;
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        for _ in 0..3 {
            if size6 < 4 {
                break;
            }
            let mut buf = vec![0u8; size6 as usize];
            let rc1 = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size6,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc1 == ERROR_INSUFFICIENT_BUFFER {
                size6 = size6.saturating_add(4096);
                continue;
            }
            if rc1 == NO_ERROR {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                let rows_ptr = buf.as_ptr().add(4) as *const MIB_UDP6ROW_OWNER_PID;
                let max_fit = buf.len().saturating_sub(4) / row_size;
                for i in 0..count.min(max_fit) {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    if port > 0 {
                        if let Some(name) = pid_names.get(&row.dwOwningPid) {
                            udp_map.entry(port).or_insert_with(|| name.clone());
                        }
                    }
                }
            }
            break;
        }
    }

    (tcp_map, udp_map)
}

#[cfg(not(windows))]
pub fn build_local_port_process_map(
) -> (std::collections::HashMap<u16, String>, std::collections::HashMap<u16, String>) {
    (
        std::collections::HashMap::new(),
        std::collections::HashMap::new(),
    )
}

/// 解析 Mihomo /connections JSON，筛选所有 Claude 相关或 Anthropic 域名连接并标记异常流量
pub fn parse_claude_connections(raw_json: &str) -> Vec<ClaudeConn> {
    let empty = std::collections::HashMap::new();
    parse_claude_connections_with_port_lookup(raw_json, &empty, &empty)
}

/// 带本机 TCP/UDP 源端口反查表的 Mihomo 连接解析器（解决 TUN 模式下 metadata.process 为空问题）
pub fn parse_claude_connections_with_port_lookup(
    raw_json: &str,
    tcp_port_procs: &std::collections::HashMap<u16, String>,
    udp_port_procs: &std::collections::HashMap<u16, String>,
) -> Vec<ClaudeConn> {
    parse_claude_connections_with_custom(raw_json, tcp_port_procs, udp_port_procs, &[], &[])
}

/// ND-05 扩展版 Mihomo 连接解析器：支持识别用户已收编的自定义 Claude 业务域与自定义遥测拦截域（默认开启 CF/hCaptcha/Stripe 同源逃逸审计）
pub fn parse_claude_connections_with_custom(
    raw_json: &str,
    tcp_port_procs: &std::collections::HashMap<u16, String>,
    udp_port_procs: &std::collections::HashMap<u16, String>,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
) -> Vec<ClaudeConn> {
    parse_claude_connections_with_options(
        raw_json,
        tcp_port_procs,
        udp_port_procs,
        custom_claude_domains,
        custom_reject_domains,
        true,
    )
}

/// P0-4：精准提取主机名（正确剥离 IPv4:port 与 `[IPv6]:port`，不误截裸 IPv6 `::1`）并判断是否本机回环地址
fn extract_host_without_port(host_raw: &str) -> String {
    let trimmed = host_raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    // 含单个冒号视为 host:port；含多个冒号为裸 IPv6（如 ::1 或 fe80::1），保留原样不按冒号截断
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        trimmed.split(':').next().unwrap_or(&trimmed).to_string()
    } else {
        trimmed
    }
}

fn is_loopback_host(host_only: &str) -> bool {
    let h = host_only.trim().trim_end_matches('.');
    if h.eq_ignore_ascii_case("localhost") || h.ends_with(".localhost") || h == "::1" {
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

/// 解析 Mihomo /connections 的 RFC3339 `start` 字段为 Unix 毫秒时间戳（解析失败返回 None，不 panic）
pub fn parse_rfc3339_start_ms(start_raw: &str) -> Option<i64> {
    let trimmed = start_raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// 毫秒级自动掐断明确直连（DIRECT）或命中禁区节点（HK/MO/CN/RU 等）的高危泄漏连接，先止血再预警。
/// 安全防误伤原则：Claude 进程自身及 Claude 核心/KYC 专属域始终自动掐断；
/// 浏览器访问的共享基础设施域（Apple ID / Google / CF / Stripe）仅在检测到存在活跃 Claude 会话或进程时才自动掐断，
/// 杜绝 Claude 空闲态误掐用户正常第三方网站连接。
pub async fn auto_cut_severe_leaks_on(
    ep: &MihomoEndpoint,
    conns: &[ClaudeConn],
) -> (Vec<String>, std::collections::HashSet<String>) {
    let targets = ai_platform::select_auto_cut_severe_leak_targets(conns);
    let mut cut_summaries = Vec::new();
    let mut cut_ids = std::collections::HashSet::new();
    let mut join_set = tokio::task::JoinSet::new();
    for c in targets {
        let ep_c = ep.clone();
        let id_c = c.id.clone();
        let summary_c = format!("{} ({} -> {})", c.host, c.process, c.chain);
        join_set.spawn(async move {
            let path = format!("/connections/{}", urlencoding::encode(&id_c));
            let ok = mihomo_request(&ep_c, "DELETE", &path, None)
                .await
                .map(|(status, _)| (200..300).contains(&status))
                .unwrap_or(false);
            (ok, id_c, summary_c)
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Ok((true, id_c, summary_c)) = res {
            cut_ids.insert(id_c);
            cut_summaries.push(summary_c);
        }
    }
    (cut_summaries, cut_ids)
}

/// R2-P1-12 / P1-A6 / P1-6 / P1-7：切节点前后单轮合并并发掐断旧 Claude 与 Google/AGY 活跃长连接：
/// - 单次 `GET /connections` 合并去重，共享同一个 5s 整批硬上限；
/// - `exclude_node = None`（切前全量清）连带清理非 `REJECT`/`DIRECT` 的 Google/AGY 旧长连接；
/// - `exclude_node = Some(new_node)`（切后清理）严格排除 `chains` 已含 `new_node` 的新连接。
pub async fn close_all_live_claude_connections_except_node_on(
    ep: &MihomoEndpoint,
    exclude_node: Option<&str>,
) -> usize {
    conn_close::close_all_live_claude_and_google_agy_connections_except_node_on(ep, exclude_node)
        .await
}

/// R2-P1-12：切节点后主动掐断所有已建立的 Claude 活跃 TCP/HTTP2/WebSocket/SSE 长连接，根治同会话双 IP 并发
pub async fn close_all_live_claude_connections_on(ep: &MihomoEndpoint) -> usize {
    close_all_live_claude_connections_except_node_on(ep, None).await
}

/// 计算稳定 8 位 hex 哈希（用于同槽位多路径防火墙规则命名，防止经典+MSIX/多 CLI 互相覆盖）
fn short_path_hash8(path_str: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for b in path_str.to_ascii_lowercase().bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

/// 记录本进程写入过的全部动态多路径防火墙规则名，确保解除与清理 100% 零残留
static DYNAMIC_GUARD_RULES: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn remember_dynamic_guard_rule(rule_name: &str) {
    let lock = DYNAMIC_GUARD_RULES.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut set = safety::lock_mutex_recover(lock, "killswitch", "DYNAMIC_GUARD_RULES");
    set.insert(rule_name.to_string());
}

fn slot_base_rule_name(slot: &str, is_wake: bool) -> String {
    if is_wake {
        match slot {
            "native_host" => FIREWALL_WAKE_RULE_NATIVE_HOST_NAME.to_string(),
            "cli" => FIREWALL_WAKE_RULE_CLI_NAME.to_string(),
            "cowork_svc" => FIREWALL_WAKE_RULE_COWORK_SVC_NAME.to_string(),
            "helper" => FIREWALL_WAKE_RULE_HELPER_NAME.to_string(),
            _ => FIREWALL_WAKE_RULE_NAME.to_string(),
        }
    } else {
        match slot {
            "native_host" => FIREWALL_RULE_NATIVE_HOST_NAME.to_string(),
            "cli" => FIREWALL_RULE_CLI_NAME.to_string(),
            "cowork_svc" => FIREWALL_RULE_COWORK_SVC_NAME.to_string(),
            "helper" => FIREWALL_RULE_HELPER_NAME.to_string(),
            _ => FIREWALL_RULE_NAME.to_string(),
        }
    }
}

/// 为每个 `(slot, path)` 分配唯一且稳定的防火墙规则名（同槽位首个复用标准规则名兼容卸载钩子，其余追加路径哈希防覆盖）
fn allocate_block_rule_names(targets: &[(String, std::path::PathBuf)], is_wake: bool) -> Vec<(String, String)> {
    let mut used_base = std::collections::HashSet::<String>::new();
    let mut out = Vec::with_capacity(targets.len());
    for (slot, path) in targets {
        let base = slot_base_rule_name(slot, is_wake);
        let p_str = path.to_string_lossy().to_string();
        let rule_name = if used_base.insert(base.clone()) {
            base
        } else {
            format!("{base}_{}", short_path_hash8(&p_str))
        };
        remember_dynamic_guard_rule(&rule_name);
        out.push((rule_name, p_str));
    }
    out
}

type FirewallRuleAlloc = Vec<(String, String)>;

/// R4-P0-2 唯一增量分配原语：两阶段立墙（先快路径、后全量补齐）共用同一套 `used_base` 与 `seen_paths`，
/// 保证第 2 轮增量路径即使在 `all_targets` 中排在同槽位前面，也绝不会抢占第 1 轮已立好的基础规则名造成反向删除覆写。
fn allocate_incremental_block_rule_names(
    initial_targets: &[(String, std::path::PathBuf)],
    all_targets: &[(String, std::path::PathBuf)],
    is_wake: bool,
) -> (FirewallRuleAlloc, FirewallRuleAlloc) {
    let mut used_base = std::collections::HashSet::<String>::new();
    let mut seen_paths_lower = std::collections::HashSet::<String>::new();

    let mut alloc_one = |slot: &str, path: &std::path::Path| -> Option<(String, String)> {
        let p_str = path.to_string_lossy().to_string();
        let norm = p_str.trim().replace('/', "\\").to_ascii_lowercase();
        if norm.is_empty() || !seen_paths_lower.insert(norm) {
            return None;
        }
        let base = slot_base_rule_name(slot, is_wake);
        let rule_name = if used_base.insert(base.clone()) {
            base
        } else {
            format!("{base}_{}", short_path_hash8(&p_str))
        };
        remember_dynamic_guard_rule(&rule_name);
        Some((rule_name, p_str))
    };

    let mut phase1 = Vec::with_capacity(initial_targets.len());
    for (slot, path) in initial_targets {
        if let Some(pair) = alloc_one(slot, path) {
            phase1.push(pair);
        }
    }
    let mut phase2 = Vec::new();
    for (slot, path) in all_targets {
        if let Some(pair) = alloc_one(slot, path) {
            phase2.push(pair);
        }
    }
    (phase1, phase2)
}

/// 执行 4 层紧急防回传与熔断（NET-P1-1：先 Win32 <2ms 急杀完整进程树 + 停 Cowork 服务 → 再并行掐流与全量多路径防火墙封锁 → 最后复查清遥测）
pub async fn trigger_four_layer_killswitch(
    reason: &str,
    anti_upload_flush: bool,
) -> KillSwitchState {
    let started = std::time::Instant::now();
    obs::trigger_begin(reason, anti_upload_flush, crate::rollback::is_current_process_elevated());

    // 第 1 层（<2ms 瞬间断源）：先用 Win32 TerminateProcess 急杀完整 Claude 进程树，避免慢速 netsh 期间存活进程疯狂重连；
    // 提权态同步停止 CoworkVMService 系统服务（拍板 3）
    let mut fast_killed = 0u32;
    if anti_upload_flush {
        let (before_fast, after_fast) = tokio::task::spawn_blocking(|| {
            let res = crate::process::terminate_claude_processes_fast();
            let cowork = crate::process::stop_cowork_vm_service_if_elevated();
            (res, cowork)
        })
        .await
        .map(|(res, cowork)| {
            obs::layer1_done(res.0, res.1, cowork, started.elapsed().as_millis() as u64);
            res
        })
        .unwrap_or_else(|e| {
            obs::join_failed("killswitch", "layer1_join", &e);
            (0, 0)
        });
        fast_killed = before_fast.saturating_sub(after_fast);
    }

    // 第 2 层（并发并行）：同时执行「Mihomo 并发掐断全部 Claude 活跃连接」与「全量多路径 Windows Defender 出站封锁」
    let close_conns_fut = conn_close::close_all_claude_conns();

    let apply_fw_fut = tokio::task::spawn_blocking(|| {
        // FW-01 第一顺位：先立 Anthropic 官方直属 IP CIDR 出站兜底阻断（覆盖 node.exe CLI / 浏览器 / Cowork Hyper-V NAT 直连逃逸）
        let mut firewall_applied = false;
        let mut applied_rule_count = 0usize;
        if apply_defender_remote_ip_block_rule(
            FIREWALL_RULE_ANTHROPIC_CIDR_NAME,
            ANTHROPIC_DIRECT_BLOCK_CIDRS,
        ) {
            firewall_applied = true;
            applied_rule_count += 1;
        }

        // 安全红队 P0-3 + R4-P0-2 修复：再用零 PowerShell 的内存预热缓存+实时运行路径毫秒级立墙，
        // 随后复用同一份 used_base / seen_paths 增量补齐新路径，彻底杜绝两轮独立命名冲突覆写已立规则
        let fast_targets = crate::process::resolve_claude_firewall_targets_fast_no_ps();
        let (phase1_rules, _) =
            allocate_incremental_block_rule_names(&fast_targets, &[], false);
        for (rule_name, p_str) in &phase1_rules {
            if apply_defender_block_rule(rule_name, Some(p_str.as_str())) {
                firewall_applied = true;
                applied_rule_count += 1;
            }
        }

        let all_targets = resolve_all_claude_firewall_targets();
        let target_exe = all_targets
            .iter()
            .find(|(slot, _)| slot == "main")
            .or_else(|| all_targets.first())
            .map(|(_, p)| p.to_string_lossy().to_string())
            .or_else(|| resolve_claude_exe_path().map(|p| p.to_string_lossy().to_string()));
        if all_targets.is_empty() && !firewall_applied {
            firewall_applied = apply_defender_block_rule(FIREWALL_RULE_NAME, target_exe.as_deref());
            if firewall_applied {
                applied_rule_count = 1;
            }
        } else {
            let (_, phase2_rules) =
                allocate_incremental_block_rule_names(&fast_targets, &all_targets, false);
            for (rule_name, p_str) in phase2_rules {
                if apply_defender_block_rule(&rule_name, Some(p_str.as_str())) {
                    firewall_applied = true;
                    applied_rule_count += 1;
                }
            }
        }
        (target_exe, firewall_applied, applied_rule_count)
    });

    let (closed, fw_res) = tokio::join!(close_conns_fut, apply_fw_fut);
    let (target_exe, firewall_applied, applied_rule_count) = fw_res.unwrap_or_else(|e| {
        obs::join_failed("killswitch", "layer2_fw_join", &e);
        (None, false, 0)
    });
    obs::layer2_done(closed, firewall_applied, applied_rule_count, started.elapsed().as_millis() as u64);

    if firewall_applied {
        crate::rollback::mark_firewall_touched(false, true);
    }

    // 第 3 层（复查补刀 + 清扫离线遥测队列）
    let (killed_processes, telemetry_cleared_bytes) = if anti_upload_flush {
        let mut total_killed = fast_killed;
        let mut total_cleared = 0u64;
        for attempt in 0..5 {
            let rep = tokio::task::spawn_blocking(move || kill_claude_process_tree(attempt == 0))
                .await
                .unwrap_or_else(|e| {
                    obs::join_failed("killswitch", "layer3_join", &e);
                    crate::KillReport {
                    before_count: 0,
                    after_count: 0,
                    telemetry_cleared_bytes: 0,
                    kill_hold_active: false,
                    kill_hold_remaining_secs: 0,
                    message: String::new(),
                    }
                });
            total_killed = total_killed.saturating_add(rep.before_count.saturating_sub(rep.after_count));
            total_cleared = total_cleared.saturating_add(rep.telemetry_cleared_bytes);
            if crate::process::list_claude_processes().is_empty() {
                break;
            }
            if attempt < 4 {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
        obs::layer3_done(total_killed, total_cleared, started.elapsed().as_millis() as u64);
        (total_killed, total_cleared)
    } else {
        (0, 0)
    };

    let final_reason = if firewall_applied {
        reason.to_string()
    } else {
        obs::fw_not_applied(crate::rollback::is_current_process_elevated());
        format!("{reason}（提示：当前未获取到防火墙写入权限 fw=false，请以管理员身份运行；已先执行毫秒级强杀与掐流）")
    };

    crate::rollback::invalidate_rollback_overview_cache();
    crate::logger::log_event(
        "WARN",
        "killswitch",
        "killswitch_triggered",
        Some(started.elapsed().as_millis() as u64),
        format!(
            "[{FD_ERR_KILL_SWITCH}] 触发 4 层熔断: {final_reason} | closed={closed} killed={killed_processes} fw={firewall_applied} (rules={applied_rule_count})"
        ),
        Some(serde_json::json!({
            "rule": FIREWALL_RULE_NAME,
            "firewallApplied": firewall_applied,
            "closedConnections": closed,
            "killedProcesses": killed_processes,
            "telemetryClearedBytes": telemetry_cleared_bytes
        })),
    );

    KillSwitchState {
        active: true,
        rule_name: FIREWALL_RULE_NAME.to_string(),
        target_exe,
        firewall_applied,
        claude_connections_closed: closed,
        killed_processes,
        telemetry_cleared_bytes,
        reason: final_reason,
        updated_at: chrono::Local::now().format("%H:%M:%S").to_string(),
        firewall_evidence_known: true,
    }
}

static WAKE_RULE_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static WAKE_SUSPEND_ALL_APPLIED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static WAKE_RULE_OP_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
static WAKE_RECOVERY_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_wake_recovery_active(active: bool) {
    WAKE_RECOVERY_ACTIVE.store(active, std::sync::atomic::Ordering::SeqCst);
}

pub fn is_wake_recovery_active() -> bool {
    WAKE_RECOVERY_ACTIVE.load(std::sync::atomic::Ordering::SeqCst)
}

/// R2-P0-3 / P0-5：系统唤醒瞬间递增世代号，立即中止任何卡在睡前窗口里解冻的残留防火墙写入，并隔离旧唤醒恢复协程
pub fn bump_wake_rule_generation() -> u64 {
    WAKE_RULE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

/// 读取当前唤醒规则世代号（供恢复协程判断自身是否已被新一轮休眠/唤醒取代）
pub fn current_wake_rule_generation() -> u64 {
    WAKE_RULE_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
}

/// 校验睡前预挂唤醒锁是否已 100% 写完全部目标且当前系统中真实存在唤醒规则（在 WAKE_RULE_OP_LOCK 临界区内原子检查，杜绝释放中途假阳性）
pub fn is_wake_suspend_lock_complete() -> bool {
    let lock = WAKE_RULE_OP_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _guard = safety::lock_mutex_recover(lock, "killswitch", "WAKE_RULE_OP_LOCK");
    WAKE_SUSPEND_ALL_APPLIED.load(std::sync::atomic::Ordering::Acquire) && has_active_wake_rules()
}

static WAKE_PHASE1_TARGETS: std::sync::OnceLock<
    std::sync::Mutex<Vec<(String, std::path::PathBuf)>>,
> = std::sync::OnceLock::new();

/// R2-P0-3 + R5-P1-1 + R6-P1-1：供 `PBT_APMSUSPEND` 2 秒窗口与 800ms 瞬断缓冲盾使用的极速挂锁（仅写阶段 1 快路径，绝不提前置 WAKE_SUSPEND_ALL_APPLIED=true 跳过阶段 2 MSIX 补齐）
pub fn set_wake_preblock_rule_fast_for_suspend_with_gen() -> (bool, u64) {
    let my_gen = bump_wake_rule_generation();
    WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
    let targets = crate::process::resolve_claude_firewall_targets_fast_no_ps();
    let (any_ok, _all_ok) =
        apply_wake_preblock_rules_for_targets(&targets, my_gen, false, true, false);
    (any_ok, my_gen)
}

pub fn set_wake_preblock_rule_fast_for_suspend() -> bool {
    set_wake_preblock_rule_fast_for_suspend_with_gen().0
}

/// 唤醒/切网后幂等补齐全部目标的唤醒预锁（阶段 1 零 PowerShell 毫秒级立墙，阶段 2 增量补齐 MSIX 路径后在锁内原子置 WAKE_SUSPEND_ALL_APPLIED=true）
pub fn ensure_wake_preblock_rules_all_targets_for_gen(expected_gen: u64) -> bool {
    let mut fast_any_ok = false;
    if !is_wake_suspend_lock_complete() {
        let fast_targets = crate::process::resolve_claude_firewall_targets_fast_no_ps();
        let (p1_any, _p1_all) =
            apply_wake_preblock_rules_for_targets(&fast_targets, expected_gen, false, true, false);
        fast_any_ok = p1_any;
    }
    if current_wake_rule_generation() != expected_gen {
        return fast_any_ok;
    }
    let targets = resolve_all_claude_firewall_targets();
    let (any_ok, _all_ok) =
        apply_wake_preblock_rules_for_targets(&targets, expected_gen, true, false, true);
    fast_any_ok || any_ok
}

pub fn ensure_wake_preblock_rules_all_targets() -> bool {
    ensure_wake_preblock_rules_all_targets_for_gen(current_wake_rule_generation())
}

/// 唤醒预阻断写入的可观测包装：记录世代 / 目标数 / 结果 / 耗时（行为全部委托 inner）
fn apply_wake_preblock_rules_for_targets(
    targets: &[(String, std::path::PathBuf)],
    expected_gen: u64,
    skip_existing: bool,
    fast_no_ps_window: bool,
    mark_all_applied_on_success: bool,
) -> (bool, bool) {
    let t0 = std::time::Instant::now();
    let res = apply_wake_preblock_rules_inner(targets, expected_gen, skip_existing, fast_no_ps_window, mark_all_applied_on_success);
    let superseded = current_wake_rule_generation() != expected_gen;
    obs::wake_preblock_applied(expected_gen, targets.len(), res, superseded, fast_no_ps_window, t0.elapsed().as_millis() as u64);
    res
}

fn apply_wake_preblock_rules_inner(
    targets: &[(String, std::path::PathBuf)],
    expected_gen: u64,
    skip_existing: bool,
    fast_no_ps_window: bool,
    mark_all_applied_on_success: bool,
) -> (bool, bool) {
    let lock = WAKE_RULE_OP_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _guard = safety::lock_mutex_recover(lock, "killswitch", "WAKE_RULE_OP_LOCK");
    let gen_aborted = || !safety::should_allow_gen_gated_release(Some(expected_gen), current_wake_rule_generation());
    if gen_aborted() {
        return (false, false);
    }
    if !skip_existing {
        WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
    }
    // R6-P1-1：WAKE_PHASE1_TARGETS 的读/写/清全部严格收口在 WAKE_RULE_OP_LOCK 临界区内，杜绝锁外读写与旧释放清空竞态
    let phase1_lock = WAKE_PHASE1_TARGETS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let prior_phase1_targets = if skip_existing {
        safety::lock_mutex_recover(phase1_lock, "killswitch", "WAKE_PHASE1_TARGETS").clone()
    } else {
        *safety::lock_mutex_recover(phase1_lock, "killswitch", "WAKE_PHASE1_TARGETS") =
            targets.to_vec();
        Vec::new()
    };
    if targets.is_empty() && prior_phase1_targets.is_empty() {
        let cidr_ok = apply_defender_remote_ip_block_rule(
            FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME,
            ANTHROPIC_DIRECT_BLOCK_CIDRS,
        );
        // 睡前 2 秒硬超时窗口内严禁同步调用含 PowerShell 的 resolve_claude_exe_path
        if fast_no_ps_window && !skip_existing {
            return (cidr_ok, cidr_ok);
        }
        let target_exe = resolve_claude_exe_path().map(|p| p.to_string_lossy().to_string());
        if gen_aborted() {
            return (cidr_ok, false);
        }
        let exe_ok = apply_defender_block_rule(FIREWALL_WAKE_RULE_NAME, target_exe.as_deref());
        let done_all = cidr_ok && exe_ok;
        if mark_all_applied_on_success && done_all && !gen_aborted() {
            WAKE_SUSPEND_ALL_APPLIED.store(true, std::sync::atomic::Ordering::Release);
        }
        return (cidr_ok || exe_ok, done_all);
    }
    let existing_snapshot = if skip_existing {
        list_existing_wake_rule_names()
    } else {
        std::collections::HashSet::new()
    };
    let mut any_ok = false;
    let mut all_ok = true;
    // FW-01：唤醒/切网安全窗第一顺位挂起 Anthropic 官方直属 IP CIDR 出站兜底锁（封死 node.exe CLI / 浏览器 / Cowork VM 唤醒直连）
    if (skip_existing && existing_snapshot.contains(FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME))
        || apply_defender_remote_ip_block_rule(
            FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME,
            ANTHROPIC_DIRECT_BLOCK_CIDRS,
        )
    {
        any_ok = true;
    } else {
        all_ok = false;
    }
    // R5-P1-1：若存在睡前阶段 1 快路径目标，统一用增量规则名原语，确保阶段 2 新增路径（即便排在同槽位首位）分配独立规则名不被 skip_existing 误跳过
    let allocated = if prior_phase1_targets.is_empty() {
        allocate_block_rule_names(targets, true)
    } else {
        let (p1, p2) = allocate_incremental_block_rule_names(&prior_phase1_targets, targets, true);
        let mut combined = Vec::with_capacity(p1.len() + p2.len());
        combined.extend(p1);
        combined.extend(p2);
        combined
    };
    for (rule_name, p_str) in allocated {
        if gen_aborted() {
            return (any_ok, false);
        }
        if skip_existing && existing_snapshot.contains(&rule_name) {
            any_ok = true;
            continue;
        }
        if apply_defender_block_rule(&rule_name, Some(p_str.as_str())) {
            any_ok = true;
        } else {
            all_ok = false;
        }
    }
    let final_all = any_ok && all_ok;
    if mark_all_applied_on_success && final_all && !gen_aborted() {
        WAKE_SUSPEND_ALL_APPLIED.store(true, std::sync::atomic::Ordering::Release);
    }
    (any_ok, final_all)
}

/// 纯函数：块级解析 `netsh advfirewall firewall show rule name=all` 文本，仅收集处于启用态（`Enabled: Yes` / `已启用: 是`）的唤醒预阻断规则名，避免已禁用规则造成唤醒预锁假阳性
fn parse_enabled_wake_rule_names_from_netsh(text: &str) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    let mut current_name: Option<String> = None;
    let mut current_enabled: Option<bool> = None;
    let flush = |name: &mut Option<String>,
                 enabled: &mut Option<bool>,
                 out: &mut std::collections::HashSet<String>| {
        if let (Some(n), Some(true)) = (name.take(), enabled.take()) {
            if n.starts_with("FDClaudeGuard_KillSwitch_WakeWindow")
                || n.starts_with("FDClaudeGuard_KillSwitch_WakePreBlock")
            {
                out.insert(n);
            }
        } else {
            *name = None;
            *enabled = None;
        }
    };
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(&mut current_name, &mut current_enabled, &mut set);
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Rule Name") || key == "规则名称" {
                flush(&mut current_name, &mut current_enabled, &mut set);
                current_name = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("Enabled") || key == "已启用" {
                if val.eq_ignore_ascii_case("yes") || val == "是" {
                    current_enabled = Some(true);
                } else if val.eq_ignore_ascii_case("no") || val == "否" {
                    current_enabled = Some(false);
                }
            }
        }
    }
    flush(&mut current_name, &mut current_enabled, &mut set);
    set
}

#[cfg(windows)]
fn list_existing_wake_rule_names() -> std::collections::HashSet<String> {
    // 优先直读防火墙注册表（已严格过滤 Active=FALSE），仅在注册表不可读时回退 netsh 块级解析
    if let Some(active) = list_active_wake_rule_names_from_registry() {
        return active.into_iter().collect();
    }
    if let Some(text) = obs::netsh_show_all_rules("wake_rule_list_failed") {
        return parse_enabled_wake_rule_names_from_netsh(&text);
    }
    std::collections::HashSet::new()
}

#[cfg(not(windows))]
fn list_existing_wake_rule_names() -> std::collections::HashSet<String> {
    std::collections::HashSet::new()
}

/// 仅当当前世代号仍等于 `expected_gen` 时才释放唤醒预阻断规则（彻底杜绝连续休眠旧恢复协程误解新锁），
/// 返回 `Ok(true)` 表示已确认彻底释放、`Ok(false)` 表示世代已变更放弃释放、`Err(msg)` 表示释放后仍有规则残余！
pub fn set_wake_preblock_rule_release_if_gen(expected_gen: u64) -> Result<bool, String> {
    if current_wake_rule_generation() != expected_gen {
        return Ok(false);
    }
    for attempt in 0..2 {
        if current_wake_rule_generation() != expected_gen {
            return Ok(false);
        }
        let ok = set_wake_preblock_rule_inner_release(safety::WakeReleasePolicy::IfGen(expected_gen));
        if ok {
            return Ok(true);
        }
        if attempt == 0 {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    if current_wake_rule_generation() != expected_gen {
        return Ok(false);
    }
    obs::fw_failure("wake_release_failed", "WakeWindow*", "residual_rules", format!("唤醒预阻断规则释放 2 次后仍有残留 gen={expected_gen}"));
    Err("唤醒预阻断防火墙规则释放失败（可能因非管理员权限不足），请前往「系统设置 → 清理恢复 → 一键网络急救」清理。".into())
}

/// 毫秒级直读 Windows 防火墙注册表，提取当前真实存在的唤醒预阻断规则名（避免对不存在的静态规则空跑 netsh/PowerShell）
#[cfg(windows)]
fn list_active_wake_rule_names_from_registry() -> Option<Vec<String>> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, REG_EXPAND_SZ, REG_SZ};
    use winreg::RegKey;
    let fw_key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules")
        .ok()?;
    let mut decoded_rules = 0usize;
    let mut names = Vec::new();
    for (_val_name, val) in fw_key.enum_values().flatten() {
        if !matches!(val.vtype, REG_SZ | REG_EXPAND_SZ) {
            continue;
        }
        let record = decode_reg_sz_utf16le(&val.bytes);
        if !record.contains("|Name=") {
            continue;
        }
        decoded_rules += 1;
        if matches_guard_firewall_rule_record(&record, true) {
            if let Some(name) = record
                .split('|')
                .find_map(|p| p.strip_prefix("Name="))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !names.iter().any(|x| x == name) {
                    names.push(name.to_string());
                }
            }
        }
    }
    if decoded_rules > 0 {
        Some(names)
    } else {
        None
    }
}

fn set_wake_preblock_rule_inner_release(policy: safety::WakeReleasePolicy) -> bool {
    let lock = WAKE_RULE_OP_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _guard = safety::lock_mutex_recover(lock, "killswitch", "WAKE_RULE_OP_LOCK");
    let effective_gen = match policy {
        safety::WakeReleasePolicy::IfGen(g) => {
            if !safety::should_allow_gen_gated_release(Some(g), current_wake_rule_generation()) {
                return false;
            }
            Some(g)
        }
        safety::WakeReleasePolicy::ForceReleaseAll => Some(bump_wake_rule_generation()),
    };
    let still_valid = || safety::should_allow_gen_gated_release(effective_gen, current_wake_rule_generation());
    // 优先毫秒级从注册表精准找出真实存在的唤醒规则，仅当注册表不可读时回退全量静态表（消除 6 次无意义 netsh 进程创建）
    #[cfg(windows)]
    let reg_active = list_active_wake_rule_names_from_registry();
    #[cfg(not(windows))]
    let reg_active: Option<Vec<String>> = None;

    let mut to_remove: Vec<String> = match reg_active {
        Some(active) => active,
        None => vec![
            FIREWALL_WAKE_RULE_NAME.to_string(),
            FIREWALL_WAKE_RULE_NATIVE_HOST_NAME.to_string(),
            FIREWALL_WAKE_RULE_CLI_NAME.to_string(),
            FIREWALL_WAKE_RULE_COWORK_SVC_NAME.to_string(),
            FIREWALL_WAKE_RULE_HELPER_NAME.to_string(),
            FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME.to_string(),
            LEGACY_WAKE_HELPER_RULE_NAME.to_string(),
        ],
    };
    if let Some(dlock) = DYNAMIC_GUARD_RULES.get() {
        let set = safety::lock_mutex_recover(dlock, "killswitch", "DYNAMIC_GUARD_RULES");
        for name in set.iter().filter(|n| n.contains("WakeWindow") || n.contains("WakePreBlock")) {
            if !to_remove.contains(name) {
                to_remove.push(name.clone());
            }
        }
    }
    for rule in &to_remove {
        if !still_valid() {
            WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
            return false;
        }
        if remove_defender_rule_by_name(rule) {
            if let Some(dlock) = DYNAMIC_GUARD_RULES.get() {
                safety::lock_mutex_recover(dlock, "killswitch", "DYNAMIC_GUARD_RULES").remove(rule);
            }
        }
    }
    // 仅当精准 netsh 删除后仍存在残留唤醒规则时才启 PowerShell 兜底，且受世代号 25ms 轮询可中断守卫保护，绝不阻塞睡前 2s 硬窗口与 800ms 缓冲盾
    #[cfg(windows)]
    if crate::rollback::is_current_process_elevated() && has_active_wake_rules() {
        if !still_valid() {
            WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
            return false;
        }
        use std::os::windows::process::CommandExt;
        let mut ps_cmd = crate::config::system_command("powershell");
        ps_cmd.creation_flags(0x0800_0000).args([
            "-NoProfile",
            "-Command",
            &format!(
                "Get-NetFirewallRule -DisplayName '{FIREWALL_RULE_PREFIX}Wake*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
            ),
        ]);
        // 返回 false = 被新世代打断或失败（spawn 失败已在 safety 记录）；随后由 has_active_wake_rules() 复核真实残留
        let _ = safety::run_interruptible_command(
            &mut ps_cmd,
            still_valid,
            std::time::Duration::from_millis(25),
        );
    }
    if !still_valid() {
        WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
        return false;
    }
    WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
    safety::lock_mutex_recover(
        WAKE_PHASE1_TARGETS.get_or_init(|| std::sync::Mutex::new(Vec::new())),
        "killswitch",
        "WAKE_PHASE1_TARGETS",
    )
    .clear();
    !has_active_wake_rules()
}

/// 增量 13 + ND-04 + R2-P0-1：休眠唤醒 / 切网临时预阻断规则挂起与释放（同步覆盖全量经典+MSIX+多 CLI+Cowork 路径及动态哈希规则）
pub fn set_wake_preblock_rule(enable: bool) -> bool {
    if enable {
        let my_gen = bump_wake_rule_generation();
        WAKE_SUSPEND_ALL_APPLIED.store(false, std::sync::atomic::Ordering::Release);
        let targets = resolve_all_claude_firewall_targets();
        apply_wake_preblock_rules_for_targets(&targets, my_gen, false, false, true).0
    } else {
        set_wake_preblock_rule_inner_release(safety::WakeReleasePolicy::ForceReleaseAll)
    }
}

/// R2-P0-1 & PERF-02：优先毫秒级直读 Windows 防火墙注册表规则库（<5ms，与 netsh 同源，覆盖全部动态 `_<hash8>` 与跨重启残留）；
/// 注册表键不可读、或一条规则都没解出来（系统默认就有数百条规则，0 条必属异常）时，回退至
/// `netsh advfirewall firewall show rule name=all`，绝不降低检测严格度。
#[cfg(windows)]
fn scan_guard_firewall_rules_by_prefix(wake_only: bool) -> bool {
    use winreg::enums::{HKEY_LOCAL_MACHINE, REG_EXPAND_SZ, REG_SZ};
    use winreg::RegKey;

    if let Ok(fw_key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules")
        .inspect_err(|e| obs::swallow("killswitch", "firewall_registry_open_failed", "io_error", e))
    {
        let mut decoded_rules = 0usize;
        for (_val_name, val) in fw_key.enum_values().flatten() {
            if !matches!(val.vtype, REG_SZ | REG_EXPAND_SZ) {
                continue;
            }
            let record = decode_reg_sz_utf16le(&val.bytes);
            if !record.contains("|Name=") {
                continue;
            }
            decoded_rules += 1;
            if matches_guard_firewall_rule_record(&record, wake_only) {
                return true;
            }
        }
        if decoded_rules > 0 {
            return false;
        }
        crate::logger::log_event(
            "WARN",
            "killswitch",
            "firewall_registry_scan_empty",
            None,
            "防火墙注册表规则库未解析出任何规则，回退 netsh 全量扫描",
            Some(serde_json::json!({ "wakeOnly": wake_only })),
        );
    }

    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if let Some(text) = obs::netsh_show_all_rules("firewall_scan_netsh_failed") {
        for line in text.lines() {
            if wake_only {
                if line.contains("FDClaudeGuard_KillSwitch_WakeWindow")
                    || line.contains("FDClaudeGuard_KillSwitch_WakePreBlock")
                {
                    return true;
                }
            } else if (line.contains(FIREWALL_RULE_PREFIX)
                && !line.contains(FIREWALL_PROBE_RULE_NAME))
                || line.contains(LEGACY_FIREWALL_RULE_NAME)
            {
                return true;
            }
        }
        return false;
    }
    // 极少数异常回退到逐条静态+动态名检查
    let mut candidates: Vec<String> = if wake_only {
        vec![
            FIREWALL_WAKE_RULE_NAME.to_string(),
            FIREWALL_WAKE_RULE_NATIVE_HOST_NAME.to_string(),
            FIREWALL_WAKE_RULE_CLI_NAME.to_string(),
            FIREWALL_WAKE_RULE_COWORK_SVC_NAME.to_string(),
            FIREWALL_WAKE_RULE_HELPER_NAME.to_string(),
            FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME.to_string(),
            LEGACY_WAKE_HELPER_RULE_NAME.to_string(),
        ]
    } else {
        ALL_ACTIVE_BLOCK_RULE_NAMES
            .iter()
            .map(|s| s.to_string())
            .collect()
    };
    if let Some(dlock) = DYNAMIC_GUARD_RULES.get() {
        let set = safety::lock_mutex_recover(dlock, "killswitch", "DYNAMIC_GUARD_RULES");
        for rule in set.iter() {
            let match_kind = if wake_only {
                rule.contains("WakeWindow") || rule.contains("WakePreBlock")
            } else {
                true
            };
            if match_kind && !candidates.contains(rule) {
                candidates.push(rule.clone());
            }
        }
    }
    for rule in candidates {
        let exists = crate::config::system_command("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                &format!("name={rule}"),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            return true;
        }
    }
    false
}

/// 仅从 `Rule Name:` / `规则名称:` 键名行提取本工具防火墙规则名（防止 `Description`/`Program` 等其他字段含前缀造成误匹配）
fn parse_guard_firewall_rule_names_from_netsh(text: &str) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    for line in text.lines() {
        if let Some((raw_key, val)) = line.split_once(':') {
            let key = raw_key.trim();
            if key.eq_ignore_ascii_case("Rule Name") || key == "规则名称" {
                let name = val.trim();
                if name.starts_with(FIREWALL_RULE_PREFIX) || name == LEGACY_FIREWALL_RULE_NAME {
                    set.insert(name.to_string());
                }
            }
        }
    }
    set
}

#[cfg(windows)]
fn list_existing_guard_firewall_rule_names_by_netsh() -> std::collections::HashSet<String> {
    obs::netsh_show_all_rules("guard_rule_list_failed")
        .map(|text| parse_guard_firewall_rule_names_from_netsh(&text))
        .unwrap_or_default()
}

/// P1-7：仅扫描永久熔断阻断规则（`BlockOut*` 与旧版 `FDGuard_Block_Claude_Out`），排除临时 `WakeWindow*` / `WakePreBlock*`
/// 供冷启动残留熔断同步专用，彻底根治 NTP 墙钟跳变/唤醒窗口期误置永久假熔断死锁
#[cfg(windows)]
pub fn has_active_permanent_block_firewall_rules() -> bool {
    list_existing_guard_firewall_rule_names_by_netsh()
        .iter()
        .any(|name| {
            name.starts_with("FDClaudeGuard_KillSwitch_BlockOut")
                || name == LEGACY_FIREWALL_RULE_NAME
        })
}

#[cfg(not(windows))]
pub fn has_active_permanent_block_firewall_rules() -> bool {
    false
}

#[cfg(windows)]
pub fn has_active_wake_rules() -> bool {
    scan_guard_firewall_rules_by_prefix(true)
}

#[cfg(not(windows))]
pub fn has_active_wake_rules() -> bool {
    false
}

/// 按风险确认解除 Windows 防火墙阻断规则
pub fn release_killswitch(confirmed: bool, bg_procs: u32) -> Result<KillSwitchState, String> {
    if !confirmed {
        return Err("必须先二次确认风险才允许解除防火墙熔断。".into());
    }
    cleanup_all_guard_firewall_rules()?;
    // 返回 false = 本次熔断未停过服务（无需恢复）或非提权，均为正常分支；真正拉起失败无从区分，仅在 process 内留痕
    let _ = crate::process::start_cowork_vm_service_if_elevated();
    let note = if bg_procs > 0 {
        format!("已强制解除熔断（注意：当前仍有 {bg_procs} 个 Claude 进程运行，请勿在禁区节点继续操作）")
    } else {
        format!("已解除防火墙熔断规则 {FIREWALL_RULE_PREFIX}*。")
    };

    crate::rollback::invalidate_rollback_overview_cache();
    crate::logger::log_event(
        "INFO",
        "killswitch",
        "killswitch_released",
        None,
        &note,
        Some(serde_json::json!({ "bgProcs": bg_procs })),
    );

    Ok(KillSwitchState {
        active: false,
        rule_name: FIREWALL_RULE_NAME.to_string(),
        target_exe: resolve_claude_exe_path().map(|p| p.to_string_lossy().to_string()),
        firewall_applied: false,
        claude_connections_closed: 0,
        killed_processes: 0,
        telemetry_cleared_bytes: 0,
        reason: note,
        updated_at: chrono::Local::now().format("%H:%M:%S").to_string(),
        firewall_evidence_known: false,
    })
}

/// 增量 15：清除本工具写入的全部 `FDClaudeGuard_KillSwitch_*` 防火墙规则（防自锁救援 + 退出自愈）
/// 删除后真实复查是否仍有规则残留，权限不足无法删除时如实返回错误绝不报假成功
pub fn cleanup_all_guard_firewall_rules() -> Result<String, String> {
    #[cfg(windows)]
    {
        // 以下 remove_defender_rule_by_name 返回 bool（false 多为规则本就不存在），结果由后面 has_active_guard_firewall_rules() 真实复查，故忽略
        for rule in ALL_ACTIVE_BLOCK_RULE_NAMES {
            let _ = remove_defender_rule_by_name(rule);
        }
        let _ = remove_defender_rule_by_name(&format!("{FIREWALL_RULE_PREFIX}BlockOut_Helper"));
        let _ = remove_defender_rule_by_name(&format!("{FIREWALL_RULE_PREFIX}WakePreBlock_Helper"));
        let _ = remove_defender_rule_by_name(FIREWALL_PROBE_RULE_NAME);
        // 清理全部动态多路径哈希规则，并按前缀兜底扫描一次防止跨重启残留自锁
        if let Some(lock) = DYNAMIC_GUARD_RULES.get() {
            let mut set = safety::lock_mutex_recover(lock, "killswitch", "DYNAMIC_GUARD_RULES");
            for rule in set.drain() {
                let _ = remove_defender_rule_by_name(&rule);
            }
        }
        // P1-9：先通过纯 netsh 枚举并删除全部跨重启残留动态哈希规则（摆脱对 PowerShell NetSecurity 模块的单点依赖）
        for discovered in list_existing_guard_firewall_rule_names_by_netsh() {
            let _ = remove_defender_rule_by_name(&discovered);
        }
        if crate::rollback::is_current_process_elevated() {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if let Err(e) = crate::config::system_command("powershell")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!(
                        "Get-NetFirewallRule -DisplayName '{FIREWALL_RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
                    ),
                ])
                .output()
            {
                obs::fw_failure("fw_cleanup_ps_failed", "*", "spawn_failed", format!("PowerShell 兜底清理拉起失败: {e}"));
            }
        }
        if has_active_guard_firewall_rules() {
            let msg = format!(
                "[{FD_ERR_KILL_SWITCH}] 检测到仍有 {FIREWALL_RULE_PREFIX}* 防火墙规则未能移除（当前非管理员权限不足），请前往「系统设置 → 清理恢复 → 一键网络急救（提权）」或以管理员身份运行本工具后重试。"
            );
            crate::logger::log_warn("killswitch", &msg);
            return Err(msg);
        }
    }
    crate::logger::log_event(
        "INFO",
        "killswitch",
        "firewall_cleanup_all",
        None,
        format!("已执行防自锁救援：清空全部 {FIREWALL_RULE_PREFIX}* 防火墙规则"),
        None,
    );
    Ok(format!(
        "已清空全部 {FIREWALL_RULE_PREFIX}* 防火墙规则，Claude 出站连接已彻底恢复放行。"
    ))
}

/// 供「一键网络急救」与「撤回防火墙」调用的提权版全量防火墙规则清理：
/// 常规清理因非管理员权限不足失败时自动触发一次 UAC 提权按前缀通配清除，彻底打破非管理员自锁死循环。
pub fn cleanup_all_guard_firewall_rules_elevated() -> Result<String, String> {
    match cleanup_all_guard_firewall_rules() {
        Ok(msg) => Ok(msg),
        Err(first_err) => {
            #[cfg(windows)]
            {
                if !crate::rollback::is_current_process_elevated() {
                    let ps = format!(
                        "Get-NetFirewallRule -DisplayName '{FIREWALL_RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; \
                         Get-NetFirewallRule -DisplayName '{LEGACY_FIREWALL_RULE_NAME}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
                    );
                    let t0 = std::time::Instant::now();
                    crate::rollback::run_ps_elevated_checked(&ps, "提权清除本工具残留防火墙规则").inspect_err(|e| {
                        obs::cleanup_failed("fw_cleanup_elevated_failed", e, t0.elapsed().as_millis() as u64);
                    })?;
                    if let Some(lock) = DYNAMIC_GUARD_RULES.get() {
                        safety::lock_mutex_recover(lock, "killswitch", "DYNAMIC_GUARD_RULES").clear();
                    }
                    if !has_active_guard_firewall_rules() {
                        crate::rollback::invalidate_rollback_overview_cache();
                        return Ok(format!(
                            "已通过 UAC 提权彻底清除全部 {FIREWALL_RULE_PREFIX}* 防火墙规则。"
                        ));
                    }
                }
            }
            Err(first_err)
        }
    }
}

/// 快速检测当前系统是否存在任何活跃的 `FDClaudeGuard_KillSwitch_*` 阻断规则（含动态多路径 `_<hash8>` 规则与跨重启残留）
pub fn has_active_guard_firewall_rules() -> bool {
    #[cfg(windows)]
    {
        scan_guard_firewall_rules_by_prefix(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

type FwHelperCacheEntry = (std::time::Instant, (bool, bool, String));

static FW_HELPER_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<FwHelperCacheEntry>>> =
    std::sync::OnceLock::new();

/// 增量 16（opt_fw）：实测免 UAC 守护计划任务是否已安装且具备读写 FDClaudeGuard_KillSwitch_* 规则能力
/// 60 秒缓存复用结果，避免每轮体检重复向 Windows 防火墙增删探针规则（安装守护任务后自动失效缓存）
pub fn check_firewall_helper_ready() -> (bool, bool, String) {
    let lock = FW_HELPER_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((ts, ref cached)) = *guard {
            if ts.elapsed() < std::time::Duration::from_secs(60) {
                return cached.clone();
            }
        }
    }
    let result = check_firewall_helper_ready_uncached();
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((std::time::Instant::now(), result.clone()));
    }
    result
}

pub fn invalidate_firewall_helper_cache() {
    if let Some(lock) = FW_HELPER_CACHE.get() {
        if let Ok(mut guard) = lock.lock() {
            *guard = None;
        }
    }
}

fn check_firewall_helper_ready_uncached() -> (bool, bool, String) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let task_installed = crate::config::system_command("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Query", "/TN", FIREWALL_HELPER_TASK_NAME])
            .output()
            .inspect_err(|e| obs::swallow("killswitch", "helper_task_query_failed", "spawn_failed", e))
            .map(|o| o.status.success())
            .unwrap_or(false);

        // 轻量实测读写一条临时探针规则后立即删除（验证当前权限是否可直接写 Defender 规则）
        let probe_add = crate::config::system_command("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={FIREWALL_PROBE_RULE_NAME}"),
                "dir=out",
                "action=allow",
                "enable=no",
            ])
            .output()
            .inspect_err(|e| obs::swallow("killswitch", "helper_probe_add_failed", "spawn_failed", e))
            .map(|o| o.status.success())
            .unwrap_or(false);
        if probe_add {
            let _ = remove_defender_rule_by_name(FIREWALL_PROBE_RULE_NAME);
        }

        let helper_status = if probe_add && task_installed {
            "Active (管理员直写就绪 + 计划任务已注册)"
        } else if probe_add {
            "管理员直写就绪（无需额外任务）"
        } else if task_installed {
            "计划任务已注册，但当前进程为普通权限（无法直写防火墙，请以管理员身份运行）"
        } else {
            "Not Installed"
        };
        let detail = format!(
            "Elevated Helper Task: {helper_status}\nRule Probe ({FIREWALL_RULE_PREFIX}*): {}",
            if probe_add { "Writable" } else { "Requires Admin Elevation" }
        );
        (task_installed, probe_add, detail)
    }
    #[cfg(not(windows))]
    {
        (false, false, "Non-Windows environment".into())
    }
}

/// 校验拟注册高权限计划任务的可执行文件是否位于受系统 ACL 保护的 Program Files 目录且无路径穿越/重解析点/脚本注入字符
pub fn is_protected_program_files_exe(exe_path: &str) -> bool {
    let trimmed = exe_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(r"\\")
        || trimmed.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '"' | '\'' | ';' | '$' | '`' | '\r' | '\n' | '|' | '&'
                        | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}'
                )
        })
    {
        return false;
    }
    let raw_path = std::path::Path::new(trimmed);
    // 严格拒绝任何 `..` 路径穿越组件（防止 `C:\Program Files\..\Users\attacker\evil.exe` 绕过）
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    // 若磁盘实体存在，校验非重解析点/符号链接并 canonicalize 归一化
    let effective_str = if raw_path.exists() {
        if crate::config::ensure_no_reparse_point_in_path(raw_path, "校验受保护目录").is_err() {
            return false;
        }
        match std::fs::canonicalize(raw_path) {
            Ok(canon) => {
                let s = canon.to_string_lossy().into_owned();
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
            }
            Err(_) => trimmed.to_string(),
        }
    } else {
        trimmed.to_string()
    };

    let normalized = effective_str.replace('/', "\\").to_ascii_lowercase();
    if !normalized.ends_with(".exe") {
        return false;
    }
    // 优先读取 HKLM 权威 ProgramFilesDir / ProgramFilesDir (x86)（普通用户只读，免疫进程 ProgramFiles 环境变量投毒）
    let (pf, pf86) = {
        #[cfg(windows)]
        {
            use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
            use winreg::RegKey;
            let key = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion", KEY_READ)
                .ok();
            let dir64: String = key
                .as_ref()
                .and_then(|k| k.get_value("ProgramFilesDir").ok())
                .unwrap_or_else(|| r"C:\Program Files".into());
            let dir86: String = key
                .as_ref()
                .and_then(|k| k.get_value("ProgramFilesDir (x86)").ok())
                .unwrap_or_else(|| r"C:\Program Files (x86)".into());
            (
                dir64.replace('/', "\\").to_ascii_lowercase(),
                dir86.replace('/', "\\").to_ascii_lowercase(),
            )
        }
        #[cfg(not(windows))]
        {
            (
                r"c:\program files".to_string(),
                r"c:\program files (x86)".to_string(),
            )
        }
    };
    let pf_prefix = format!("{}\\", pf.trim_end_matches('\\'));
    let pf86_prefix = format!("{}\\", pf86.trim_end_matches('\\'));
    normalized.starts_with(&pf_prefix) || normalized.starts_with(&pf86_prefix)
}

/// 增量 16（opt_fw）：实测提权写入并清理一条探针规则，验证当前环境防火墙规则可写（兼容任意自定义安装目录，不再硬锁 Program Files 或依赖空壳 EventID=0 计划任务）
pub fn install_firewall_helper_task() -> Result<String, String> {
    #[cfg(windows)]
    {
        invalidate_firewall_helper_cache();
        let inner_cmd = format!(
            "netsh advfirewall firewall add rule name={FIREWALL_PROBE_RULE_NAME} dir=out action=allow enable=no; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}; netsh advfirewall firewall delete rule name={FIREWALL_PROBE_RULE_NAME}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}"
        );
        match crate::rollback::run_ps_elevated_checked(&inner_cmd, "验证 Windows 防火墙规则读写能力") {
            Ok(_) => {
                crate::rollback::mark_firewall_touched(true, false);
                if crate::rollback::is_current_process_elevated() {
                    Ok("已实测通过 Windows Defender 防火墙规则读写探针验证（当前管理员直写就绪）。".into())
                } else {
                    Ok("已通过 UAC 提权验证防火墙规则可写；当前进程仍为普通权限，建议以管理员身份运行本程序以实现无感热熔断直写。".into())
                }
            }
            Err(err) => Err(format!(
                "[{FD_ERR_KILL_SWITCH}] 防火墙读写探针验证未完成: {err}"
            )),
        }
    }
    #[cfg(not(windows))]
    {
        Err("仅 Windows 支持防火墙读写验证".into())
    }
}

/// P1-C5：零 Fail-Open 真空期防火墙规则原子交接状态机：
/// - 旧规则不存在时直接新增 `rule_name`；
/// - 旧规则已存在时，先新增带 `_SwapTmp` 后缀的保护盾新规则（失败则原样保留旧规则并返回 `Err`），
///   确认新规则在线后再删旧规则并写回正式 `rule_name`（写回失败时保留 `_SwapTmp` 持续阻断并返回 `Err`），
///   最后删除 `_SwapTmp`，确保任意微秒阻断墙都不出现空档期且规则名 100% 兼容 `FDClaudeGuard_KillSwitch_` 前缀。
fn apply_defender_rule_zero_gap_with<FExists, FAdd, FRemove>(
    rule_name: &str,
    mut exists_fn: FExists,
    mut add_fn: FAdd,
    mut remove_fn: FRemove,
) -> Result<(), String>
where
    FExists: FnMut(&str) -> bool,
    FAdd: FnMut(&str) -> Result<(), String>,
    FRemove: FnMut(&str) -> bool,
{
    if !exists_fn(rule_name) {
        return add_fn(rule_name);
    }
    let shadow_name = format!("{rule_name}_SwapTmp");
    let _ = remove_fn(&shadow_name); // swallow-ok: 清理可能残留的旧临时名，不影响当前在线的正式旧规则
    add_fn(&shadow_name)?;
    let _ = remove_fn(rule_name); // swallow-ok: 此时 shadow_name 已生效托底，尝试清除旧同名规则
    add_fn(rule_name)?;
    let _ = remove_fn(&shadow_name); // swallow-ok: 正式 rule_name 已生效，清理临时盾；即便失败也会被前缀清理回收
    Ok(())
}

#[cfg(windows)]
fn defender_rule_exists(rule_name: &str) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    crate::config::system_command("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={rule_name}")])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn add_defender_block_rule_raw(rule_name: &str, extra_arg: &str, context_label: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = crate::config::system_command("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "advfirewall", "firewall", "add", "rule",
            &format!("name={rule_name}"), "dir=out", "action=block", extra_arg, "enable=yes",
        ])
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let msg = crate::startup_audit::decode_windows_cmd_output(&o.stdout).trim().to_string();
            let err = crate::startup_audit::decode_windows_cmd_output(&o.stderr).trim().to_string();
            let detail = format!("netsh 写入{context_label}失败 (rule={rule_name}, {extra_arg}): exit={:?} stdout={msg} stderr={err}", o.status.code());
            obs::fw_failure("fw_rule_add_failed", rule_name, "nonzero_exit", &detail);
            Err(detail)
        }
        Err(e) => {
            let detail = format!("调用 netsh 写入{context_label}失败 (rule={rule_name}): {e}");
            obs::fw_failure("fw_rule_add_failed", rule_name, "spawn_failed", &detail);
            Err(detail)
        }
    }
}

#[cfg(windows)]
fn apply_defender_block_rule(rule_name: &str, exe_path: Option<&str>) -> bool {
    let Some(program) = exe_path else {
        return false;
    };
    let prog_arg = format!("program={program}");
    apply_defender_rule_zero_gap_with(
        rule_name,
        defender_rule_exists,
        |name| add_defender_block_rule_raw(name, &prog_arg, "防火墙规则"),
        remove_defender_rule_by_name,
    )
    .is_ok()
}

#[cfg(not(windows))]
fn apply_defender_block_rule(_rule_name: &str, _exe_path: Option<&str>) -> bool {
    false
}

/// FW-01：按远端目标 IP CIDR 写入 Windows Defender 防火墙出站阻断规则（不依赖 `program=`，拦截解释器 CLI、浏览器与 VM NAT 直连逃逸）
#[cfg(windows)]
fn apply_defender_remote_ip_block_rule(rule_name: &str, remote_cidrs: &str) -> bool {
    if remote_cidrs.trim().is_empty() {
        return false;
    }
    let ip_arg = format!("remoteip={remote_cidrs}");
    apply_defender_rule_zero_gap_with(
        rule_name,
        defender_rule_exists,
        |name| add_defender_block_rule_raw(name, &ip_arg, "CIDR 阻断规则"),
        remove_defender_rule_by_name,
    )
    .is_ok()
}

#[cfg(not(windows))]
fn apply_defender_remote_ip_block_rule(_rule_name: &str, _remote_cidrs: &str) -> bool {
    false
}

#[cfg(windows)]
fn remove_defender_rule_by_name(rule_name: &str) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    crate::config::system_command("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .output()
        // 非零退出多为「规则本就不存在」属正常（清理会批量删静态名），只记进程拉起失败
        .map(|o| o.status.success())
        .unwrap_or_else(|e| {
            obs::fw_failure("fw_rule_delete_failed", rule_name, "spawn_failed", format!("调用 netsh 失败: {e}"));
            false
        })
}

#[cfg(not(windows))]
fn remove_defender_rule_by_name(_rule_name: &str) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*; use crate::mihomo::discover_endpoint; use serde_json::Value;
    #[test]
    fn firewall_rule_names_use_unified_prefix() {
        assert!(FIREWALL_RULE_NAME.starts_with(FIREWALL_RULE_PREFIX));
        assert!(FIREWALL_WAKE_RULE_NAME.starts_with(FIREWALL_RULE_PREFIX));
        assert!(FIREWALL_PROBE_RULE_NAME.starts_with(FIREWALL_RULE_PREFIX));
        assert_eq!(FIREWALL_RULE_PREFIX, "FDClaudeGuard_KillSwitch_");
    }
    #[tokio::test]
    #[ignore = "真机管理员权限实测 Defender 防火墙熔断规则真实写入与防自锁彻底清除"]
    async fn live_firewall_killswitch_write_and_cleanup_audit() {
        let ks = trigger_four_layer_killswitch("v0.2.5 真机防火墙写入与防自锁验收", false).await;
        println!(
            "=== LIVE KILLSWITCH: active={} fw={} target={:?} ===",
            ks.active, ks.firewall_applied, ks.target_exe
        );
        assert!(ks.active, "killswitch must be active");
        assert!(ks.firewall_applied, "Defender firewall rule must apply (fw=true)");
        assert!(has_active_guard_firewall_rules(), "netsh must report active guard rule");

        let rel = release_killswitch(true, 0).expect("release_killswitch must succeed");
        assert!(!rel.active, "killswitch must be released");
        assert!(
            !has_active_guard_firewall_rules(),
            "all FDClaudeGuard_KillSwitch_* rules must be cleaned up (zero self-lock)"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "真机管理员端到端校验：新建无害 FDClaudeGuard_KillSwitch_ 测试规则 -> has_active_guard_firewall_rules() 返回 true -> 删除后返回 false（RAII 必清理）"]
    fn live_firewall_rule_detect_and_cleanup_e2e() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const TEST_RULE: &str = "FDClaudeGuard_KillSwitch_RealMachineE2E_Temp";

        struct TestRuleCleanupGuard(&'static str);
        impl Drop for TestRuleCleanupGuard {
            fn drop(&mut self) {
                let _ = remove_defender_rule_by_name(self.0);
            }
        }

        // 先确保历史同名测试残留已清除，并注册 RAII 守卫：无论中途断言成败或 panic 均无条件删除测试规则
        let _ = remove_defender_rule_by_name(TEST_RULE);
        let _guard = TestRuleCleanupGuard(TEST_RULE);

        assert!(
            !has_active_guard_firewall_rules(),
            "测试前置条件失败：当前系统已存在活跃的 FDClaudeGuard_KillSwitch_* 防火墙规则，请先释放后再运行真机 E2E"
        );

        // 指向 RFC 5737 TEST-NET-1 文档保留地址 192.0.2.254，零业务影响、不碰 Claude/Clash
        let add_out = crate::config::system_command("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={TEST_RULE}"),
                "dir=out",
                "action=block",
                "remoteip=192.0.2.254",
                "enable=yes",
            ])
            .output()
            .expect("调用 netsh 添加测试防火墙规则失败");
        assert!(
            add_out.status.success(),
            "添加测试防火墙规则失败（请在管理员 PowerShell 中运行）: stdout={} stderr={}",
            crate::startup_audit::decode_windows_cmd_output(&add_out.stdout).trim(),
            crate::startup_audit::decode_windows_cmd_output(&add_out.stderr).trim()
        );

        assert!(
            has_active_guard_firewall_rules(),
            "新建 {TEST_RULE} 后 has_active_guard_firewall_rules() 必须返回 true"
        );

        let removed = remove_defender_rule_by_name(TEST_RULE);
        assert!(removed, "删除测试防火墙规则 {TEST_RULE} 必须成功");
        assert!(
            !has_active_guard_firewall_rules(),
            "删除测试防火墙规则 {TEST_RULE} 后 has_active_guard_firewall_rules() 必须返回 false"
        );
    }

    #[test]
    fn identifies_anomalous_and_normal_claude_connections() {
        let sample = r#"{
            "connections": [
                {
                    "id": "conn-1",
                    "upload": 0,
                    "download": 0,
                    "start": "2026-11-23T20:54:02Z",
                    "rule": "MATCH",
                    "chains": ["HK-Edge-03", "PROXY"],
                    "metadata": { "process": "Claude.exe", "host": "api.anthropic.com", "destinationPort": "443" }
                },
                {
                    "id": "conn-2",
                    "upload": 2048,
                    "download": 1048576,
                    "start": "2026-11-23T20:52:18Z",
                    "rule": "DOMAIN-SUFFIX",
                    "chains": ["US-LA-Static-01", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "claude.ai", "destinationPort": "443" }
                },
                {
                    "id": "conn-3",
                    "upload": 100,
                    "download": 100,
                    "start": "2026-11-23T20:50:00Z",
                    "rule": "DIRECT",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "chrome.exe", "host": "example.com", "destinationPort": "443" }
                }
            ]
        }"#;

        let conns = parse_claude_connections(sample);
        assert_eq!(conns.len(), 2);
        assert!(conns[0].anomaly);
        assert_eq!(conns[0].id, "conn-1");
        assert!(!conns[1].anomaly);
        assert_eq!(conns[1].id, "conn-2");
    }

    #[test]
    fn release_requires_explicit_confirmation() {
        assert!(release_killswitch(false, 0).is_err());
    }

    #[test]
    fn v035_e2_detects_escaped_claude_and_kyc_connections_even_on_non_match_rules() {
        let sample = r#"{
            "connections": [
                {
                    "id": "c-kyc-escaped",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-26T10:00:00Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国2", "天悦云"],
                    "metadata": { "process": "chrome.exe", "host": "inquiry.withpersona.com", "destinationPort": "443" }
                },
                {
                    "id": "c-claude-short-escaped",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-26T10:00:01Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国2", "天悦云"],
                    "metadata": { "process": "chrome.exe", "host": "clau.de", "destinationPort": "443" }
                },
                {
                    "id": "c-ok",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-26T10:00:02Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "chrome-native-host.exe", "host": "api.anthropic.com", "destinationPort": "443" }
                },
                {
                    "id": "c-rejected-telemetry",
                    "upload": 0,
                    "download": 0,
                    "start": "2026-11-26T10:00:03Z",
                    "rule": "DomainSuffix",
                    "chains": ["REJECT"],
                    "metadata": { "process": "Claude.exe", "host": "browser-intake-datadoghq.com", "destinationPort": "443" }
                }
            ]
        }"#;
        let conns = parse_claude_connections(sample);
        let by_id = |id: &str| conns.iter().find(|c| c.id == id).unwrap();
        assert!(by_id("c-kyc-escaped").anomaly, "KYC 域命中机场规则走非 Claude-Fixed 必须标异常");
        assert!(by_id("c-claude-short-escaped").anomaly, "clau.de 走非 Claude-Fixed 必须标异常");
        assert!(!by_id("c-ok").anomaly, "走 Claude-Fixed 的正常连接不得误报");
        assert!(!by_id("c-rejected-telemetry").anomaly, "已被 REJECT 拦截的遥测连接不得误报为异常放行");
        assert_eq!(by_id("c-kyc-escaped").purpose_label, "KYC 身份核验");
        assert_eq!(by_id("c-ok").purpose_label, "核心 API");
        assert_eq!(by_id("c-rejected-telemetry").purpose_label, "遥测 · 行为监控");
        assert_eq!(by_id("c-rejected-telemetry").action, "已拦截（防回传）");
    }

    #[test]
    fn v035_classifies_claude_domain_purposes_and_flags_unlisted_new_domains() {
        let sample = r#"{
            "connections": [
                {
                    "id": "c-flag",
                    "upload": 10,
                    "download": 20,
                    "start": "2026-11-26T10:10:00Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "statsig.anthropic.com", "destinationPort": "443" }
                },
                {
                    "id": "c-cdn",
                    "upload": 10,
                    "download": 20,
                    "start": "2026-11-26T10:10:01Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "downloads.claude.ai", "destinationPort": "443" }
                },
                {
                    "id": "c-cf",
                    "upload": 10,
                    "download": 20,
                    "start": "2026-11-26T10:10:02Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "chrome.exe", "host": "challenges.cloudflare.com", "destinationPort": "443" }
                },
                {
                    "id": "c-new-domain",
                    "upload": 10,
                    "download": 20,
                    "start": "2026-11-26T10:10:03Z",
                    "rule": "Process",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "new-agent-relay.anthropic-labs.dev", "destinationPort": "443" }
                },
                {
                    "id": "c-self-ntp",
                    "upload": 48,
                    "download": 48,
                    "start": "2026-11-26T10:10:04Z",
                    "rule": "Match",
                    "chains": ["🇺🇸美国1", "天悦云"],
                    "metadata": { "process": "fd-claude-guard.exe", "host": "time.cloudflare.com", "destinationPort": "123" }
                },
                {
                    "id": "c-mail",
                    "upload": 10,
                    "download": 20,
                    "start": "2026-11-26T10:10:05Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "url8792.mail.anthropic.com", "destinationPort": "443" }
                }
            ]
        }"#;
        let conns = parse_claude_connections(sample);
        let by_id = |id: &str| conns.iter().find(|c| c.id == id).unwrap();

        assert_eq!(by_id("c-flag").purpose_label, "功能开关");
        assert!(!by_id("c-flag").is_unlisted_domain);

        assert_eq!(by_id("c-cdn").purpose_label, "资源 / 沙箱");
        assert!(!by_id("c-cdn").is_unlisted_domain);

        assert_eq!(by_id("c-cf").purpose_label, "CF 人机盾");
        assert!(!by_id("c-cf").is_unlisted_domain);

        assert_eq!(by_id("c-mail").purpose_label, "官方邮件验证");
        assert!(
            conns.iter().all(|c| c.id != "c-self-ntp"),
            "E8 回归：本安全启动器自身进程发起的 NTP 探测绝不得误报为 Claude 风险连接"
        );

        let new_c = by_id("c-new-domain");
        assert!(!new_c.anomaly, "已被 PROCESS-NAME 锁在 Claude-Fixed 的未收录新域不应判为高危异常");
        assert!(new_c.is_unlisted_domain, "未知新域名必须自动触发未收录新域雷达");
        assert_eq!(new_c.purpose_label, "未收录新域");
        assert!(new_c.action.contains("进程兜底"));
    }

    #[test]
    fn v036_parses_rfc3339_start_timestamp_to_ms() {
        // 标准 UTC Z 格式（2026-11-26T10:10:00Z）
        let utc_ms = parse_rfc3339_start_ms("2026-11-26T10:10:00Z");
        assert_eq!(utc_ms, Some(1_795_687_800_000));
        // 带 9 位纳秒小数与 +08:00 时区偏移（与 UTC 10:10:00.123 相同瞬时）
        assert_eq!(
            parse_rfc3339_start_ms("2026-11-26T18:10:00.123456789+08:00"),
            Some(1_795_687_800_123)
        );
        // 畸形或空字符串优雅返回 None
        assert_eq!(parse_rfc3339_start_ms(""), None);
        assert_eq!(parse_rfc3339_start_ms("not-a-timestamp"), None);

        // 端到端 parse_claude_connections 验证 started_at_ms 同步产出且保留向后兼容 time 字段
        let sample = r#"{
            "connections": [
                {
                    "id": "c-ts-1",
                    "upload": 64,
                    "download": 128,
                    "start": "2026-11-26T18:10:05.500123456+08:00",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "api.anthropic.com", "destinationPort": "443" }
                }
            ]
        }"#;
        let conns = parse_claude_connections(sample);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].time, "18:10:05");
        assert_eq!(conns[0].started_at_ms, Some(1_795_687_805_500));
    }

    #[tokio::test]
    #[ignore = "真机只读实测：直连本机 Mihomo 管道拉取 /connections 并验证真实连接域名用途分类"]
    async fn live_v035_real_mihomo_connections_purpose_audit() {
        let ep = discover_endpoint().await.expect("本机 Clash Verge Mihomo 必须在线");
        let (status, raw) = mihomo_request(&ep, "GET", "/connections", None)
            .await
            .expect("GET /connections 必须成功");
        assert_eq!(status, 200);
        let raw_val: Value = serde_json::from_str(&raw).expect("valid connections json");
        let total_all = raw_val
            .get("connections")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let claude_conns = parse_claude_connections(&raw);
        println!(
            "=== LIVE MIHOMO /connections: endpoint={} total_all={} claude_matched={} ===",
            ep.display_label(),
            total_all,
            claude_conns.len()
        );
        for c in &claude_conns {
            println!(
                "  [anom={} unlisted={}] {} -> {} | {} ({}) | rule={} | chain={} | action={}",
                c.anomaly,
                c.is_unlisted_domain,
                c.process,
                c.host,
                c.purpose_label,
                c.domain_category,
                c.rule,
                c.chain,
                c.action
            );
            assert!(!c.purpose_label.is_empty(), "每条真实连接必须产出明确用途标签");
            assert!(!c.purpose_detail.is_empty(), "每条真实连接必须产出中文用途说明");
        }
    }

    #[test]
    fn v041_b6_resolves_empty_tun_process_via_port_lookup_and_never_fakes_claude() {
        let mut tcp = std::collections::HashMap::new();
        tcp.insert(51989u16, "chrome.exe".to_string());
        tcp.insert(52001u16, "fd-claude-guard.exe".to_string());
        let udp = std::collections::HashMap::new();

        let sample = r#"{
            "connections": [
                {
                    "id": "c-browser",
                    "upload": 5332,
                    "download": 2873,
                    "start": "2026-11-27T08:42:42.7916916-07:00",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": { "network": "tcp", "sourcePort": "51989", "process": "", "host": "claude.ai", "destinationPort": "443" }
                },
                {
                    "id": "c-closed",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-27T08:42:45Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": { "network": "tcp", "sourcePort": "59999", "process": "", "host": "claude.ai", "destinationPort": "443" }
                },
                {
                    "id": "c-self",
                    "upload": 10,
                    "download": 10,
                    "start": "2026-11-27T08:42:46Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": { "network": "tcp", "sourcePort": "52001", "process": "", "host": "api.anthropic.com", "destinationPort": "443" }
                }
            ]
        }"#;

        let conns = parse_claude_connections_with_port_lookup(sample, &tcp, &udp);
        assert_eq!(conns.len(), 2, "本工具自身端口连接应被剔除");
        let browser = conns.iter().find(|c| c.id == "c-browser").unwrap();
        assert_eq!(browser.process, "chrome.exe (网页端)");
        let closed = conns.iter().find(|c| c.id == "c-closed").unwrap();
        assert_eq!(closed.process, "网页端 / 系统连接");
        assert_ne!(closed.process, "Claude");
    }

    #[test]
    fn live_conn_classifies_desktop_web_cli_and_unknown_surfaces() {
        let sample = r#"{
            "connections": [
                {
                    "id": "c-desktop",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-28T10:00:00Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": {
                        "process": "Claude.exe",
                        "processPath": "C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-0.9\\Claude.exe",
                        "host": "api.anthropic.com",
                        "destinationPort": "443"
                    }
                },
                {
                    "id": "c-web-edge",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-28T10:00:01Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": {
                        "process": "msedge.exe",
                        "host": "claude.ai",
                        "destinationPort": "443"
                    }
                },
                {
                    "id": "c-cli-bin",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-28T10:00:02Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": {
                        "process": "claude.exe",
                        "processPath": "C:\\Users\\demo\\.local\\bin\\claude.exe",
                        "host": "api.anthropic.com",
                        "destinationPort": "443"
                    }
                },
                {
                    "id": "c-cli-node",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-28T10:00:03Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": {
                        "process": "node.exe",
                        "host": "api.anthropic.com",
                        "destinationPort": "443"
                    }
                },
                {
                    "id": "c-unknown",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-11-28T10:00:04Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1|流媒体AI", "Claude-Fixed"],
                    "metadata": {
                        "process": "",
                        "host": "claude.ai",
                        "destinationPort": "443"
                    }
                }
            ]
        }"#;

        let conns = parse_claude_connections(sample);
        assert_eq!(conns.len(), 5);

        let desktop = conns.iter().find(|c| c.id == "c-desktop").unwrap();
        assert_eq!(desktop.client_surface, "desktop");
        assert_eq!(desktop.client_surface_label, "客户端");

        let web = conns.iter().find(|c| c.id == "c-web-edge").unwrap();
        assert_eq!(web.client_surface, "web");
        assert_eq!(web.client_surface_label, "网页端");

        let cli_bin = conns.iter().find(|c| c.id == "c-cli-bin").unwrap();
        assert_eq!(cli_bin.client_surface, "cli");
        assert_eq!(cli_bin.client_surface_label, "CLI");

        let cli_node = conns.iter().find(|c| c.id == "c-cli-node").unwrap();
        assert_eq!(cli_node.client_surface, "cli");
        assert_eq!(cli_node.client_surface_label, "CLI");

        let unknown = conns.iter().find(|c| c.id == "c-unknown").unwrap();
        assert_eq!(unknown.client_surface, "unknown");
        assert_eq!(unknown.client_surface_label, "未识别");
    }

    #[test]
    fn nd04_all_firewall_rules_share_unified_prefix_and_cleanup_list() {
        for rule in [
            FIREWALL_RULE_NAME,
            FIREWALL_RULE_NATIVE_HOST_NAME,
            FIREWALL_RULE_CLI_NAME,
            FIREWALL_WAKE_RULE_NAME,
            FIREWALL_WAKE_RULE_NATIVE_HOST_NAME,
            FIREWALL_WAKE_RULE_CLI_NAME,
        ] {
            assert!(
                rule.starts_with(FIREWALL_RULE_PREFIX),
                "规则 {rule} 必须使用统一前缀 {FIREWALL_RULE_PREFIX}"
            );
            assert!(
                ALL_ACTIVE_BLOCK_RULE_NAMES.contains(&rule),
                "规则 {rule} 必须包含在全量清理/检测列表中"
            );
        }
    }

    #[test]
    fn nd05_parse_connections_marks_custom_domains_as_listed() {
        let sample = r#"{
            "connections": [
                {
                    "id": "c-biz",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-12-01T10:00:00Z",
                    "rule": "DomainSuffix",
                    "chains": ["🇺🇸美国1", "Claude-Fixed"],
                    "metadata": { "process": "Claude.exe", "host": "sub.new-agent.dev", "destinationPort": "443" }
                },
                {
                    "id": "c-rej",
                    "upload": 0,
                    "download": 0,
                    "start": "2026-12-01T10:00:01Z",
                    "rule": "DomainSuffix",
                    "chains": ["REJECT"],
                    "metadata": { "process": "Claude.exe", "host": "fp.tracker-x.io", "destinationPort": "443" }
                }
            ]
        }"#;
        let empty = std::collections::HashMap::new();
        // 收编前均为未收录新域
        let before = parse_claude_connections_with_custom(sample, &empty, &empty, &[], &[]);
        assert!(before.iter().all(|c| c.is_unlisted_domain));

        // 收编后均自动闭环脱离未收录新域
        let after = parse_claude_connections_with_custom(
            sample,
            &empty,
            &empty,
            &["new-agent.dev".into()],
            &["tracker-x.io".into()],
        );
        let biz = after.iter().find(|c| c.id == "c-biz").unwrap();
        assert!(!biz.is_unlisted_domain);
        assert_eq!(biz.purpose_label, "已收编业务");
        let rej = after.iter().find(|c| c.id == "c-rej").unwrap();
        assert!(!rej.is_unlisted_domain);
        assert_eq!(rej.purpose_label, "自定义拦截");
    }

    #[test]
    fn v0415_ipv6_literal_hosts_are_not_misclassified_as_unlisted_domains() {
        let (cat1, _, _, unlisted1) =
            classify_claude_domain_purpose("2606:4700::1111", false, true);
        assert_eq!(cat1, "local_ip");
        assert!(!unlisted1);

        let (cat2, _, _, unlisted2) =
            classify_claude_domain_purpose("[2606:4700::1111]:443", false, true);
        assert_eq!(cat2, "local_ip");
        assert!(!unlisted2);
    }

    #[test]
    fn v0418_catches_web_hcaptcha_cf_stripe_escape_cowork_svc_and_distinguishes_severe_leak() {
        let sample = r#"{
            "connections": [
                {
                    "id": "c-hcaptcha-hk",
                    "rule": "MATCH",
                    "chains": ["香港 01", "PROXY"],
                    "metadata": { "process": "chrome.exe", "host": "newassets.hcaptcha.com", "destinationPort": "443" }
                },
                {
                    "id": "c-cf-direct",
                    "rule": "MATCH",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "msedge.exe", "host": "challenges.cloudflare.com", "destinationPort": "443" }
                },
                {
                    "id": "c-stripe-other-us",
                    "rule": "DOMAIN-SUFFIX",
                    "chains": ["美国 02", "PROXY"],
                    "metadata": { "process": "chrome.exe", "host": "js.stripe.com", "destinationPort": "443" }
                },
                {
                    "id": "c-cowork-direct",
                    "rule": "MATCH",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "cowork-svc.exe", "host": "api.anthropic.com", "destinationPort": "443" }
                },
                {
                    "id": "c-cowork-ok",
                    "rule": "PROCESS-NAME",
                    "chains": ["美国 01", "Claude-Fixed"],
                    "metadata": { "process": "cowork-svc.exe", "host": "bridge.claudeusercontent.com", "destinationPort": "443" }
                }
            ]
        }"#;
        let empty = std::collections::HashMap::new();
        let locked = parse_claude_connections_with_options(sample, &empty, &empty, &[], &[], true);
        let by_id = |id: &str| locked.iter().find(|c| c.id == id).unwrap();

        assert!(by_id("c-hcaptcha-hk").anomaly);
        assert!(by_id("c-hcaptcha-hk").severe_leak, "网页端 hcaptcha 走香港禁区必须标 severe_leak");
        assert_eq!(by_id("c-hcaptcha-hk").purpose_label, "hCaptcha 人机盾");
        assert_eq!(by_id("c-hcaptcha-hk").client_surface, "web");

        assert!(by_id("c-cf-direct").anomaly);
        assert!(by_id("c-cf-direct").severe_leak, "网页端 CF 盾直连必须标 severe_leak");

        assert!(by_id("c-stripe-other-us").anomaly, "Stripe 走非 Claude-Fixed 必须标异常告警");
        assert!(!by_id("c-stripe-other-us").severe_leak, "走合规海外他组不应触发 severe_leak 自动误杀");

        assert!(by_id("c-cowork-direct").anomaly);
        assert!(by_id("c-cowork-direct").severe_leak);
        assert_eq!(by_id("c-cowork-direct").client_surface, "desktop");

        assert!(!by_id("c-cowork-ok").anomaly);
        assert!(!by_id("c-cowork-ok").severe_leak);

        // 关闭同源开关时，浏览器发往非 Claude-Fixed 的 hcaptcha/stripe 不误报干扰用户
        let unlocked = parse_claude_connections_with_options(sample, &empty, &empty, &[], &[], false);
        assert!(unlocked.iter().all(|c| c.id != "c-hcaptcha-hk" && c.id != "c-cf-direct" && c.id != "c-stripe-other-us"));
        assert!(unlocked.iter().any(|c| c.id == "c-cowork-direct" && c.severe_leak));
    }

    #[test]
    fn rt2_p0_loopback_mcp_and_oauth_callbacks_never_flagged_as_severe_leak() {
        let sample = r#"{
            "connections": [
                {
                    "id": "c-mcp-v4",
                    "rule": "IP-CIDR",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "Claude.exe", "host": "127.0.0.1", "destinationPort": "8787" }
                },
                {
                    "id": "c-oauth-v6",
                    "rule": "IP-CIDR6",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "claude.exe", "host": "::1", "destinationPort": "54321" }
                },
                {
                    "id": "c-mcp-v4mapped",
                    "rule": "IP-CIDR6",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "Claude.exe", "host": "::ffff:127.0.0.1", "destinationPort": "8788" }
                },
                {
                    "id": "c-local-host",
                    "rule": "IP-CIDR",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "cowork-svc.exe", "host": "localhost", "destinationPort": "3000" }
                },
                {
                    "id": "c-real-leak",
                    "rule": "MATCH",
                    "chains": ["DIRECT"],
                    "metadata": { "process": "Claude.exe", "host": "api.anthropic.com", "destinationPort": "443" }
                }
            ]
        }"#;
        let empty = std::collections::HashMap::new();
        let conns = parse_claude_connections_with_options(sample, &empty, &empty, &[], &[], true);
        assert!(
            conns.iter().all(|c| !matches!(c.id.as_str(), "c-mcp-v4" | "c-oauth-v6" | "c-mcp-v4mapped" | "c-local-host")),
            "本地回环 127.0.0.1 / ::1 / ::ffff:127.0.0.1 / localhost 连接绝不能被 1s 防泄漏雷达纳管为泄露秒杀: {:?}",
            conns
        );
        assert!(conns.iter().any(|c| c.id == "c-real-leak" && c.severe_leak));
    }

    #[test]
    fn v0435_incremental_firewall_allocation_never_collides_or_evicts_fast_targets() {
        // 复现 R4-P0-2：fast_targets 先拿到 Path_A，随后 all_targets 同槽位前插了 Path_B
        let path_a = std::path::PathBuf::from(r"C:\Apps\Claude\app-old\claude.exe");
        let path_b = std::path::PathBuf::from(r"C:\Apps\Claude\app-new\claude.exe");
        let fast_targets = vec![("main".to_string(), path_a.clone())];
        let all_targets = vec![
            ("main".to_string(), path_b.clone()),
            ("main".to_string(), path_a.clone()),
        ];

        let (phase1, phase2) =
            allocate_incremental_block_rule_names(&fast_targets, &all_targets, false);
        assert_eq!(phase1.len(), 1);
        assert_eq!(phase2.len(), 1);
        assert_eq!(phase1[0].0, FIREWALL_RULE_NAME);
        assert_eq!(phase1[0].1, path_a.to_string_lossy());
        assert_ne!(
            phase2[0].0, phase1[0].0,
            "第 2 轮前插新路径绝不可抢占第 1 轮已分配的基础规则名造成反向删除"
        );
        assert!(phase2[0].0.starts_with(&format!("{FIREWALL_RULE_NAME}_")));
        assert_eq!(phase2[0].1, path_b.to_string_lossy());

        // 复现 R5-P1-1：唤醒两阶段预锁（is_wake=true）同样确保前插新版主程序分配独立唤醒规则名，不被 skip_existing 跳过
        let (wake_p1, wake_p2) =
            allocate_incremental_block_rule_names(&fast_targets, &all_targets, true);
        assert_eq!(wake_p1[0].0, FIREWALL_WAKE_RULE_NAME);
        assert_ne!(wake_p2[0].0, wake_p1[0].0);
        assert!(wake_p2[0].0.starts_with(&format!("{FIREWALL_WAKE_RULE_NAME}_")));
    }

    #[test]
    fn perf01b_skips_heavy_port_table_lookup_when_mihomo_strict_populates_process() {
        let strict_all_populated = r#"{
            "connections": [
                { "id": "1", "metadata": { "process": "Claude.exe", "sourcePort": "52010", "host": "api.anthropic.com" } },
                { "id": "2", "metadata": { "process": "chrome.exe", "sourcePort": "52011", "host": "claude.ai" } }
            ]
        }"#;
        assert!(
            !mihomo_connections_need_local_port_lookup(strict_all_populated),
            "Mihomo 已填满 metadata.process 时必须跳过 Win32 全机端口/进程表构建"
        );

        let missing_process = r#"{
            "connections": [
                { "id": "1", "metadata": { "process": "", "sourcePort": "52010", "host": "api.anthropic.com" } }
            ]
        }"#;
        assert!(
            mihomo_connections_need_local_port_lookup(missing_process),
            "存在 process 为空且带 sourcePort 的连接时才按需加载端口映射表"
        );

        // Anthropic CIDR 防火墙兜底规则名必须遵守统一前缀，确保一键网络急救与唤醒释放 100% 清除
        assert!(FIREWALL_RULE_ANTHROPIC_CIDR_NAME.starts_with(FIREWALL_RULE_PREFIX));
        assert!(FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME.starts_with("FDClaudeGuard_KillSwitch_WakeWindow"));
        assert!(ALL_ACTIVE_BLOCK_RULE_NAMES.contains(&FIREWALL_RULE_ANTHROPIC_CIDR_NAME));
        assert!(ALL_ACTIVE_BLOCK_RULE_NAMES.contains(&FIREWALL_WAKE_RULE_ANTHROPIC_CIDR_NAME));
    }

    #[test]
    fn firewall_registry_rule_matcher_handles_active_probe_wake_and_disabled_rules() {
        let block_rec = "v2.31|Action=Block|Active=TRUE|Dir=Out|Name=FDClaudeGuard_KillSwitch_BlockOut_deadbeef|";
        assert!(matches_guard_firewall_rule_record(block_rec, false));
        assert!(!matches_guard_firewall_rule_record(block_rec, true));

        let wake_rec = "v2.31|Action=Block|Active=TRUE|Dir=Out|Name=FDClaudeGuard_KillSwitch_WakeWindow_12345678|";
        assert!(matches_guard_firewall_rule_record(wake_rec, false));
        assert!(matches_guard_firewall_rule_record(wake_rec, true));

        // 探针临时规则绝不误判为活跃阻断
        let probe_rec = format!("v2.31|Action=Allow|Active=TRUE|Dir=Out|Name={FIREWALL_PROBE_RULE_NAME}|");
        assert!(!matches_guard_firewall_rule_record(&probe_rec, false));

        // 已禁用规则不计为活跃阻断
        let disabled_rec = "v2.31|Action=Block|Active=FALSE|Dir=Out|Name=FDClaudeGuard_KillSwitch_BlockOut|";
        assert!(!matches_guard_firewall_rule_record(disabled_rec, false));

        // 普通第三方规则不误命中
        let other_rec = "v2.31|Action=Allow|Active=TRUE|Dir=In|Name=Microsoft Edge|";
        assert!(!matches_guard_firewall_rule_record(other_rec, false));
    }

    /// 按 RegEnumValueW 的真实存储格式构造 REG_SZ 原始字节：UTF-16LE + `\0` 终止符
    fn reg_sz_utf16le_bytes(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(std::iter::once(0u16))
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    #[test]
    fn firewall_registry_raw_utf16le_bytes_decode_and_match_without_false_negative() {
        let block_rec = "v2.31|Action=Block|Active=TRUE|Dir=Out|App=C:\\Users\\用户\\AppData\\Local\\AnthropicClaude\\claude.exe|Name=FDClaudeGuard_KillSwitch_BlockOut_deadbeef|";
        let raw = reg_sz_utf16le_bytes(block_rec);

        // 反向证伪：旧实现 from_utf8_lossy 会在每个 ASCII 字符后夹 \0，永远漏判活跃阻断规则
        let wrong = String::from_utf8_lossy(&raw).into_owned();
        assert!(!matches_guard_firewall_rule_record(&wrong, false));

        // 正确 UTF-16LE 解码：去掉终止符、中文路径无损、规则命中
        let decoded = decode_reg_sz_utf16le(&raw);
        assert_eq!(decoded, block_rec);
        assert!(decoded.contains("|Name="));
        assert!(matches_guard_firewall_rule_record(&decoded, false));
        assert!(!matches_guard_firewall_rule_record(&decoded, true));

        let wake_raw = reg_sz_utf16le_bytes(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Name=FDClaudeGuard_KillSwitch_WakePreBlock_12345678|",
        );
        assert!(matches_guard_firewall_rule_record(&decode_reg_sz_utf16le(&wake_raw), true));

        let disabled_raw = reg_sz_utf16le_bytes(
            "v2.31|Action=Block|Active=FALSE|Dir=Out|Name=FDClaudeGuard_KillSwitch_BlockOut|",
        );
        assert!(!matches_guard_firewall_rule_record(&decode_reg_sz_utf16le(&disabled_raw), false));

        // 奇数长度截断字节不 panic
        assert_eq!(decode_reg_sz_utf16le(&[0x41, 0x00, 0x42]), "A");
    }

    /// 真机只读校验：注册表路径必须能解出系统默认规则（数百条），否则说明解码再次失效
    #[cfg(windows)]
    #[test]
    fn firewall_registry_live_store_decodes_real_rules() {
        use winreg::enums::{HKEY_LOCAL_MACHINE, REG_EXPAND_SZ, REG_SZ};
        use winreg::RegKey;
        let Ok(fw_key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        ) else {
            return;
        };
        let decoded = fw_key
            .enum_values()
            .flatten()
            .filter(|(_, v)| matches!(v.vtype, REG_SZ | REG_EXPAND_SZ))
            .map(|(_, v)| decode_reg_sz_utf16le(&v.bytes))
            .filter(|r| r.contains("|Name="))
            .count();
        assert!(decoded > 0, "防火墙注册表规则库应能解出系统默认规则");
    }

    #[cfg(windows)]
    #[test]
    fn netsh_advfirewall_gbk_bytes_decode_and_extract_rule_name() {
        // 真实中文 Windows (CP936/GBK) 下 `netsh advfirewall firewall show rule name=all` 输出字节夹具：
        // "规则名称:                           FDClaudeGuard_KillSwitch_BlockOut\r\n已启用:                             是\r\n"
        let gbk: Vec<u8> = [
            &[0xB9u8, 0xE6, 0xD4, 0xF2, 0xC3, 0xFB, 0xB3, 0xC6][..], // 规则名称
            b":                           FDClaudeGuard_KillSwitch_BlockOut\r\n",
            &[0xD2, 0xD1, 0xC6, 0xF4, 0xD3, 0xC3], // 已启用
            b":                             ",
            &[0xCA, 0xC7], // 是
            b"\r\n",
        ]
        .concat();

        // 反向证伪：from_utf8_lossy 会将中文键名/状态解成 U+FFFD 乱码
        let wrong = String::from_utf8_lossy(&gbk);
        assert!(wrong.contains('\u{FFFD}'));
        assert!(!wrong.contains("规则名称"));

        let decoded = crate::startup_audit::decode_windows_bytes_with_code_page(&gbk, 936);
        assert!(decoded.contains("规则名称:"));
        assert!(decoded.contains("已启用:"));
        assert!(decoded.contains("是"));
        let extracted: Vec<String> = decoded
            .lines()
            .filter_map(|line| line.split_once(':').map(|(_, v)| v.trim().to_string()))
            .filter(|name| name.starts_with(FIREWALL_RULE_PREFIX))
            .collect();
        assert_eq!(extracted, vec![FIREWALL_RULE_NAME.to_string()]);

        let oem_cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() };
        if oem_cp == 936 {
            let live_decoded = crate::startup_audit::decode_windows_cmd_output(&gbk);
            assert!(live_decoded.contains("规则名称:"));
            assert!(live_decoded.contains(FIREWALL_RULE_NAME));
        }
    }

    #[test]
    fn netsh_wake_rule_parser_filters_disabled_rules_for_en_and_zh() {
        let sample = "\
Rule Name:                            FDClaudeGuard_KillSwitch_WakeWindow_AnthropicCidr
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            Out

Rule Name:                            FDClaudeGuard_KillSwitch_WakeWindow_Claude
----------------------------------------------------------------------
Enabled:                              No
Direction:                            Out

规则名称:                             FDClaudeGuard_KillSwitch_WakePreBlock_Cli
----------------------------------------------------------------------
已启用:                               是
方向:                                 出站

规则名称:                             FDClaudeGuard_KillSwitch_WakeWindow_DisabledZh
----------------------------------------------------------------------
已启用:                               否
方向:                                 出站

Rule Name:                            FDClaudeGuard_KillSwitch_WakeWindow_MissingEnabled
Direction:                            Out
";
        let active = parse_enabled_wake_rule_names_from_netsh(sample);
        assert!(active.contains("FDClaudeGuard_KillSwitch_WakeWindow_AnthropicCidr"));
        assert!(active.contains("FDClaudeGuard_KillSwitch_WakePreBlock_Cli"));
        assert!(!active.contains("FDClaudeGuard_KillSwitch_WakeWindow_Claude"));
        assert!(!active.contains("FDClaudeGuard_KillSwitch_WakeWindow_DisabledZh"));
        assert!(!active.contains("FDClaudeGuard_KillSwitch_WakeWindow_MissingEnabled"));
        assert_eq!(active.len(), 2);
    }

    #[test]
    fn p1_c5_zero_gap_firewall_rule_replace_never_drops_protection() {
        use std::cell::{Cell, RefCell};
        use std::collections::HashSet;

        // 1) 替换已有阻断规则：任意时刻活跃集合至少保留 1 条阻断规则（零 Fail-Open 真空期），最终仅留正式名
        let active = RefCell::new(HashSet::from([FIREWALL_RULE_NAME.to_string()]));
        let min_active = Cell::new(usize::MAX);
        let res = apply_defender_rule_zero_gap_with(
            FIREWALL_RULE_NAME,
            |n| active.borrow().contains(n),
            |n| { active.borrow_mut().insert(n.to_string()); min_active.set(min_active.get().min(active.borrow().len())); Ok(()) },
            |n| { let removed = active.borrow_mut().remove(n); min_active.set(min_active.get().min(active.borrow().len())); removed },
        );
        assert!(res.is_ok());
        assert!(min_active.get() >= 1, "替换期间出现 Fail-Open 真空期: min_active={}", min_active.get());
        assert_eq!(*active.borrow(), HashSet::from([FIREWALL_RULE_NAME.to_string()]));

        // 2) 新增临时保护盾失败：旧正式规则必须完好保留且返回 Err
        let active_fail1 = RefCell::new(HashSet::from([FIREWALL_RULE_NAME.to_string()]));
        let res_fail1 = apply_defender_rule_zero_gap_with(
            FIREWALL_RULE_NAME,
            |n| active_fail1.borrow().contains(n),
            |_| Err("access denied".into()),
            |n| active_fail1.borrow_mut().remove(n),
        );
        assert!(res_fail1.is_err());
        assert!(active_fail1.borrow().contains(FIREWALL_RULE_NAME), "新规则写入失败时不得删除旧阻断规则");

        // 3) 写回正式名失败：临时保护盾 `_SwapTmp` 必须保留在线（带统一前缀）且返回 Err
        let active_fail2 = RefCell::new(HashSet::from([FIREWALL_RULE_NAME.to_string()]));
        let res_fail2 = apply_defender_rule_zero_gap_with(
            FIREWALL_RULE_NAME,
            |n| active_fail2.borrow().contains(n),
            |n| if n.ends_with("_SwapTmp") { active_fail2.borrow_mut().insert(n.to_string()); Ok(()) } else { Err("re-add failed".into()) },
            |n| active_fail2.borrow_mut().remove(n),
        );
        assert!(res_fail2.is_err());
        let expected_shadow = format!("{FIREWALL_RULE_NAME}_SwapTmp");
        assert!(expected_shadow.starts_with(FIREWALL_RULE_PREFIX));
        assert!(active_fail2.borrow().contains(&expected_shadow), "正式规则写回失败时必须保留 _SwapTmp 阻断盾");
    }

    #[test]
    fn p2_netsh_rule_name_parser_only_matches_rule_name_keys() {
        let sample = "\
Rule Name:                            FDClaudeGuard_KillSwitch_BlockOut
Description:                          FDClaudeGuard_KillSwitch_FakeDesc
Program:                              C:\\FDClaudeGuard_KillSwitch_FakeExe.exe
Grouping:                             FDClaudeGuard_KillSwitch_FakeGroup
规则名称:                             FDClaudeGuard_KillSwitch_BlockOut_AnthropicCIDR
描述:                                 FDClaudeGuard_KillSwitch_FakeZhDesc
Rule Name:                            FDGuard_Block_Claude_Out
";
        let found = parse_guard_firewall_rule_names_from_netsh(sample);
        assert!(found.contains(FIREWALL_RULE_NAME));
        assert!(found.contains(FIREWALL_RULE_ANTHROPIC_CIDR_NAME));
        assert!(found.contains(LEGACY_FIREWALL_RULE_NAME));
        assert_eq!(found.len(), 3, "非 Rule Name/规则名称 键名行绝不得被误采: {found:?}");
    }
}
