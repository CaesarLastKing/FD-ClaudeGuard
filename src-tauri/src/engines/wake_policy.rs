use crate::killswitch::obs;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use serde_json::json;

/// 唤醒/切网预阻断恢复探测的精确阶段（消除黑箱日志并支持分级防误杀）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeProbeStage {
    Recovered,
    MihomoOffline,
    ConfigIncomplete,
    UnsafeNode,
    Probe204Timeout,
}

impl WakeProbeStage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::MihomoOffline => "mihomo_offline",
            Self::ConfigIncomplete => "config_incomplete",
            Self::UnsafeNode => "unsafe_node",
            Self::Probe204Timeout => "probe_204_timeout",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeTimeoutAction {
    TriggerKillSwitch,
    WarnSlowAndRelease,
}

/// 纯函数：外层安全窗总超时（`tokio::time::timeout` 返回 `Err`）时的 Fail-Closed 阶段归因：
/// 仅当本轮已实时通过全部控制面校验并进入 204 测速才归因 `Probe204Timeout`，否则强制覆写 `MihomoOffline` 防旧状态逃逸
pub(crate) fn resolve_wake_timeout_outer_stage(round_control_plane_ok: bool) -> WakeProbeStage {
    if round_control_plane_ok {
        WakeProbeStage::Probe204Timeout
    } else {
        WakeProbeStage::MihomoOffline
    }
}

/// 纯函数：分类 Mihomo `/configs` 上报的 `dns.enhanced-mode` 字段
/// - `Some(true)`: 内核明确汇报为 `fake-ip`
/// - `None`: 内核未在 `/configs` 中返回 `dns` 字段（Mihomo v1.19+ 实测默认不暴露），需转实时 DNS 探针验证
/// - `Some(false)`: 内核明确汇报为非 Fake-IP 模式（如 `redir-host` / `normal`），严格 Fail-Closed 拒绝
pub(crate) fn classify_reported_dns_mode(dns_enhanced_mode: &str) -> Option<bool> {
    let norm = dns_enhanced_mode.trim().to_ascii_lowercase();
    match norm.as_str() {
        "fake-ip" => Some(true),
        "" | "unreported" | "unknown" => None,
        _ => Some(false),
    }
}

/// 纯函数：判定单域名解析出的 IP 列表是否严格满足 Fake-IP 防泄漏要求：
/// 至少含 1 个落入 `198.18.0.0/15` 的 IPv4，且严禁混入任何真实公网 IPv4 或真实公网 IPv6 AAAA（防混合 IPv4 / 双栈逃逸）
pub(crate) fn is_fake_ip_dns_ips(ips: &[IpAddr]) -> bool {
    let has_fake_v4 = ips.iter().any(|ip| match ip {
        IpAddr::V4(v4) => crate::preflight::is_fake_ip_v4(*v4),
        IpAddr::V6(_) => false,
    });
    let has_non_fake_v4 = ips.iter().any(|ip| match ip {
        IpAddr::V4(v4) => !crate::preflight::is_fake_ip_v4(*v4),
        IpAddr::V6(_) => false,
    });
    let has_real_v6 = ips.iter().any(|ip| match ip {
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
        IpAddr::V4(_) => false,
    });
    has_fake_v4 && !has_non_fake_v4 && !has_real_v6
}

/// Windows 绕过 OS DNS Client 缓存直查当前生效 DNS 的 A 记录，杜绝休眠/重载后命中陈旧 Fake-IP 缓存导致 Fail-Open；
/// 故意不显式强查 `DNS_TYPE_AAAA`：当 Mihomo 正确配置 `dns.ipv6: false` 时对 AAAA 返回空，Windows 多网卡并行解析（SMHNR）会
/// 自动将显式 AAAA 查询回退给物理网卡路由器并带回公网 IPv6（即便物理网卡已禁用 IPv6、正常 `getaddrinfo` 根本不走 IPv6），
/// 反而造成 100% 误熔断；IPv6 双栈逃逸仍由 `preflight::probe_dns_fake_ip`（真实 `lookup_host`）与 `node_ipv6` 独立守卫。
#[cfg(windows)]
fn resolve_host_bypass_cache_blocking(host: &str) -> Vec<IpAddr> {
    use std::net::Ipv4Addr;
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DnsSectionAnswer, DNS_QUERY_BYPASS_CACHE,
        DNS_QUERY_NO_HOSTS_FILE, DNS_RECORDA, DNS_TYPE_A,
    };

    let wide: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
    let opts = DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE;
    let mut ips = Vec::new();

    let mut head: *mut DNS_RECORDA = null_mut();
    let status = unsafe {
        DnsQuery_W(wide.as_ptr(), DNS_TYPE_A, opts, null_mut(), &mut head, null_mut())
    };
    if status != 0 {
        // 非 0 为 Win32 DNS 错误码（如 9003 NXDOMAIN / 9002 SERVFAIL / 1460 超时），与外层 timeout 区分
        obs::failure("wake", "dns_query_failed", "dns_status", host, None, format!("DnsQuery_W host={host} status={status}"));
    }
    if status == 0 && !head.is_null() {
        let mut cur = head;
        while !cur.is_null() {
            unsafe {
                let rec = &*cur;
                // 仅采纳 Answer 段 A 记录，过滤 Authority/Additional 段可能夹带的公网 NS Glue Record
                let section = rec.Flags.DW & 0x3;
                if section == DnsSectionAnswer as u32 && rec.wType == DNS_TYPE_A {
                    let bytes = rec.Data.A.IpAddress.to_ne_bytes();
                    ips.push(IpAddr::V4(Ipv4Addr::from(bytes)));
                }
                cur = rec.pNext;
            }
        }
        unsafe { DnsFree(head as _, DnsFreeRecordList) };
    }
    ips
}

/// 探针结果落盘：超时 / 解析失败 / join 失败分别给原因码，成功记解析条数与耗时（逐目标 outcome）
fn log_dns_probe(host: &str, outcome: Result<usize, &'static str>, t0: Instant, detail: &str) {
    let ms = Some(t0.elapsed().as_millis() as u64);
    match outcome {
        Ok(n) => obs::note("INFO", "wake", "dns_probe", host, ms, format!("host={host} answers={n}"), Some(json!({ "host": host, "answers": n }))),
        Err(reason) => obs::failure("wake", "dns_probe_failed", reason, host, ms, format!("host={host} {detail}")),
    }
}

async fn resolve_host_fresh_with_timeout(host: &str, timeout: Duration) -> Vec<IpAddr> {
    let t0 = Instant::now();
    #[cfg(windows)]
    {
        let host_owned = host.to_string();
        match tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || resolve_host_bypass_cache_blocking(&host_owned)),
        )
        .await
        {
            Err(_) => {
                log_dns_probe(host, Err("timeout"), t0, &format!("timeout_ms={}", timeout.as_millis()));
                Vec::new()
            }
            Ok(Err(e)) => {
                log_dns_probe(host, Err("join_error"), t0, &e.to_string());
                Vec::new()
            }
            Ok(Ok(ips)) => {
                log_dns_probe(host, Ok(ips.len()), t0, "");
                ips
            }
        }
    }
    #[cfg(not(windows))]
    {
        let target = format!("{host}:443");
        match tokio::time::timeout(timeout, tokio::net::lookup_host(&target)).await {
            Err(_) => {
                log_dns_probe(host, Err("timeout"), t0, &format!("timeout_ms={}", timeout.as_millis()));
                Vec::new()
            }
            Ok(Err(e)) => {
                log_dns_probe(host, Err("io_error"), t0, &e.to_string());
                Vec::new()
            }
            Ok(Ok(it)) => {
                let ips = it.map(|sa| sa.ip()).collect::<Vec<_>>();
                log_dns_probe(host, Ok(ips.len()), t0, "");
                ips
            }
        }
    }
}

/// 运行态 Fake-IP 校验统一原语（供唤醒安全窗与断连 800ms 瞬态复查共用）：
/// 解决 Mihomo v1.19+ `GET /configs` 不返回 `dns` 字段导致误判 `dns=normal` 触发必死熔断的问题；
/// 若 `/configs` 未上报 `dns`，并发实测 `claude.ai` 与 `api.anthropic.com` 的实时 DNS 解析（Windows 下强制 `DNS_QUERY_BYPASS_CACHE` 绕过本地缓存），
/// 全部严格落入 `198.18.0.0/15` 且无非 Fake-IP IPv4 与公网 IPv6 才放行，绝不降级安全基线。
pub(crate) async fn verify_runtime_fake_ip_ready(
    dns_enhanced_mode: &str,
    timeout: Duration,
) -> (bool, String) {
    if let Some(explicit_ok) = classify_reported_dns_mode(dns_enhanced_mode) {
        let label = dns_enhanced_mode.trim();
        return (
            explicit_ok,
            if label.is_empty() {
                "unreported".to_string()
            } else {
                label.to_string()
            },
        );
    }

    let (web_ips, api_ips) = tokio::join!(
        resolve_host_fresh_with_timeout("claude.ai", timeout),
        resolve_host_fresh_with_timeout("api.anthropic.com", timeout),
    );

    if is_fake_ip_dns_ips(&web_ips) && is_fake_ip_dns_ips(&api_ips) {
        return (true, "fake-ip(live-probe)".to_string());
    }
    obs::note(
        "WARN", "wake", "fake_ip_probe_rejected", "live_probe", None,
        format!("实时 Fake-IP 探针未通过: claude.ai answers={} api answers={}", web_ips.len(), api_ips.len()),
        Some(json!({ "webAnswers": web_ips.len(), "apiAnswers": api_ips.len() })),
    );

    let fmt_ips = |ips: &[IpAddr]| -> String {
        if ips.is_empty() {
            "resolve_failed".to_string()
        } else {
            ips.iter()
                .take(2)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    (
        false,
        format!(
            "unreported(claude.ai={},api={})",
            fmt_ips(&web_ips),
            fmt_ips(&api_ips)
        ),
    )
}

/// 唤醒/切网安全窗配置就绪校验（TUN + Rule + 实时 Fake-IP 校验）
pub(crate) async fn verify_wake_config_ready(
    m_cfg: &crate::mihomo::MihomoConfigs,
) -> Result<(), String> {
    let t0 = Instant::now();
    if !m_cfg.tun_enable || !m_cfg.mode.eq_ignore_ascii_case("rule") {
        obs::note(
            "WARN", "wake", "wake_config_blocked", "tun_or_mode", Some(t0.elapsed().as_millis() as u64),
            format!("唤醒校验拦截: TUN/规则模式未就绪 tun={} mode={}", m_cfg.tun_enable, m_cfg.mode),
            Some(json!({ "step": "tun_mode", "tun": m_cfg.tun_enable, "mode": m_cfg.mode })),
        );
        return Err(format!(
            "代理配置未就绪 (tun={}, mode={}, dns={})",
            m_cfg.tun_enable, m_cfg.mode, m_cfg.dns_enhanced_mode
        ));
    }
    let (fake_ip_ok, dns_label) =
        verify_runtime_fake_ip_ready(&m_cfg.dns_enhanced_mode, Duration::from_millis(1500)).await;
    let total_ms = Some(t0.elapsed().as_millis() as u64);
    let meta = Some(json!({ "step": "fake_ip", "tun": m_cfg.tun_enable, "mode": m_cfg.mode, "dns": dns_label, "fakeIpOk": fake_ip_ok }));
    if !fake_ip_ok {
        obs::note("WARN", "wake", "wake_config_blocked", "fake_ip", total_ms, format!("唤醒校验拦截: Fake-IP 未通过 dns={dns_label}"), meta);
        return Err(format!(
            "代理配置未就绪 (tun={}, mode={}, dns={dns_label})",
            m_cfg.tun_enable, m_cfg.mode
        ));
    }
    obs::note("INFO", "wake", "wake_config_passed", "ok", total_ms, format!("唤醒校验放行: TUN+rule+Fake-IP 均通过 dns={dns_label}"), meta);
    Ok(())
}

/// 唤醒数据面 trace 探测结果分类（FIX-06 S2）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WakeTraceOutcome {
    /// 成功拿到非禁区出口国家码（如 `"US"` / `"JP"` / `"TW"`）
    SafeCountry(String),
    /// 明确返回禁区国家码（如 `"HK"` / `"CN"` / `"RU"`），必须立即判 `UnsafeNode` 转熔断绝不拆墙
    BlockedCountry(String),
    /// trace 超时、网络瞬断或响应不含有效两字母 `loc=`，允许回退 Mihomo 204 延迟探测保持兼容性
    Inconclusive(String),
}

/// 纯函数：解析 Cloudflare `/cdn-cgi/trace` 文本中的 `loc=` 字段并判定是否为禁区出口
pub(crate) fn evaluate_wake_trace_body(body: &str) -> WakeTraceOutcome {
    let mut loc_val: Option<String> = None;
    for line in body.lines() {
        if let Some(rest) = line.trim().strip_prefix("loc=") {
            let code = rest.trim().to_ascii_uppercase();
            if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
                loc_val = Some(code);
                break;
            }
        }
    }
    let Some(loc) = loc_val else {
        return WakeTraceOutcome::Inconclusive("trace_loc_missing".into());
    };
    if matches!(loc.as_str(), "XX" | "T1") {
        return WakeTraceOutcome::Inconclusive(format!("trace_loc_special:{loc}"));
    }
    if crate::mihomo::is_blocked_country(&loc) {
        WakeTraceOutcome::BlockedCountry(loc)
    } else {
        WakeTraceOutcome::SafeCountry(loc)
    }
}

/// 经本地 `mixed_port` 请求已置顶锁入 `Claude-Fixed` 的 `https://claude.ai/cdn-cgi/trace` 快检真实落地 `loc=`
async fn probe_wake_trace_via_mixed_port(mixed_port: u16, budget: Duration) -> WakeTraceOutcome {
    if mixed_port == 0 {
        return WakeTraceOutcome::Inconclusive("mixed_port_zero".into());
    }
    let t0 = Instant::now();
    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let Ok(proxy) = reqwest::Proxy::all(&proxy_url) else {
        return WakeTraceOutcome::Inconclusive("invalid_proxy_url".into());
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(budget)
        .pool_max_idle_per_host(0)
        .build()
    else {
        return WakeTraceOutcome::Inconclusive("client_build_failed".into());
    };
    match client
        .get("https://claude.ai/cdn-cgi/trace")
        .header("Connection", "close")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.text().await {
            Ok(text) => evaluate_wake_trace_body(&text),
            Err(e) => {
                obs::failure(
                    "wake",
                    "wake_trace_body_failed",
                    "io_error",
                    "",
                    Some(t0.elapsed().as_millis() as u64),
                    e.to_string(),
                );
                WakeTraceOutcome::Inconclusive(format!("body_err:{e}"))
            }
        },
        Ok(resp) => {
            let code = resp.status().as_u16();
            obs::note(
                "WARN",
                "wake",
                "wake_trace_non_200",
                "http_status",
                Some(t0.elapsed().as_millis() as u64),
                format!("唤醒 trace 返回 HTTP {code}，回退 204 探活"),
                Some(json!({ "status": code })),
            );
            WakeTraceOutcome::Inconclusive(format!("http_{code}"))
        }
        Err(e) => {
            let reason = if e.is_timeout() { "timeout" } else { "io_error" };
            obs::failure(
                "wake",
                "wake_trace_request_failed",
                reason,
                "",
                Some(t0.elapsed().as_millis() as u64),
                e.to_string(),
            );
            WakeTraceOutcome::Inconclusive(reason.into())
        }
    }
}

/// FIX-06 S2：执行单轮唤醒/切网安全窗控制面 + 数据面联合探测（从 `lib.rs` 抽离减重）：
/// 1. 控制面：Mihomo 在线 + TUN + Rule + Fake-IP + **核心分流规则仍在位** + `Claude-Fixed` 终端节点名称合规；
/// 2. 数据面：优先经 `mixed_port` 请求轻量 `cdn-cgi/trace` 校验真实落地 `loc=` 非禁区（命中禁区立即判 `UnsafeNode` 转熔断绝不拆墙；超时/瞬断则回退 `probe_node_delay_via_mihomo` 204 探测保持兼容性）。
pub(crate) async fn run_single_wake_probe_round(
    probe_window_start: Instant,
    safe_window: Duration,
    max_204_ms: u64,
    round_cp_flag: Arc<AtomicBool>,
) -> (WakeProbeStage, String) {
    let Some(ep) = crate::mihomo::discover_endpoint().await else {
        return (
            WakeProbeStage::MihomoOffline,
            "Mihomo 控制面离线或命名管道不可达".to_string(),
        );
    };
    let Ok(m_cfg) = crate::mihomo::fetch_configs(&ep).await else {
        return (
            WakeProbeStage::MihomoOffline,
            "读取 Mihomo /configs 超时或失败".to_string(),
        );
    };
    if let Err(detail) = verify_wake_config_ready(&m_cfg).await {
        return (WakeProbeStage::ConfigIncomplete, detail);
    }
    // FIX-06 S2 控制面增强：校验 Claude 核心分流规则仍在位，防止休眠唤醒后配置丢失退回无规则直连
    let Ok(rules) = crate::mihomo::fetch_rules_raw(&ep).await else {
        return (
            WakeProbeStage::MihomoOffline,
            "读取 Mihomo /rules 超时或失败".to_string(),
        );
    };
    if let Err((_, rule_err)) =
        crate::engines::current_node_probe::validate_core_routing_rules_intact(&rules)
    {
        obs::note(
            "WARN",
            "wake",
            "wake_rules_incomplete",
            "rules_missing",
            None,
            &rule_err,
            Some(json!({ "ruleCount": rules.len() })),
        );
        return (WakeProbeStage::ConfigIncomplete, rule_err);
    }

    let Ok(proxies) = crate::mihomo::fetch_proxies_raw(&ep).await else {
        return (
            WakeProbeStage::MihomoOffline,
            "读取 Mihomo /proxies 超时或失败".to_string(),
        );
    };
    let Some(terminal_node) =
        crate::mihomo::resolve_terminal_proxy_node(&proxies, "Claude-Fixed")
    else {
        return (
            WakeProbeStage::UnsafeNode,
            "未找到 Claude-Fixed 策略组终端节点".to_string(),
        );
    };
    if crate::mihomo::is_unsafe_mihomo_terminal_node(&terminal_node) {
        return (
            WakeProbeStage::UnsafeNode,
            format!("Claude-Fixed 终端节点不合规: {terminal_node}"),
        );
    }

    // 控制面全部校验通过后置位（含核心规则在位）
    round_cp_flag.store(true, Ordering::Release);
    let probe_rem = safe_window.saturating_sub(probe_window_start.elapsed());
    if probe_rem.is_zero() {
        return (
            WakeProbeStage::Probe204Timeout,
            format!("控制面已就绪 (node={terminal_node})，剩余窗口不足完成数据面探活"),
        );
    }

    // 数据面第 1 步：优先经 mixed_port 请求轻量 cdn-cgi/trace 核验真实出口 loc= 非禁区
    let mixed_port = if m_cfg.mixed_port > 0 {
        m_cfg.mixed_port
    } else {
        crate::preflight::resolve_active_mixed_port().await
    };
    let trace_budget = (probe_rem / 2)
        .max(Duration::from_millis(500))
        .min(Duration::from_millis(1800))
        .min(probe_rem);
    let trace_t0 = Instant::now();
    match probe_wake_trace_via_mixed_port(mixed_port, trace_budget).await {
        WakeTraceOutcome::SafeCountry(loc) => {
            let ms = trace_t0.elapsed().as_millis();
            return (
                WakeProbeStage::Recovered,
                format!("node={terminal_node}, loc={loc}, trace_ms={ms}ms"),
            );
        }
        WakeTraceOutcome::BlockedCountry(loc) => {
            let msg = format!(
                "唤醒数据面 cdn-cgi/trace 检出真实落地落入禁区 ({loc}, node={terminal_node})，已拒绝拆墙并转熔断"
            );
            obs::note(
                "WARN",
                "wake",
                "wake_trace_blocked_country",
                "unsafe_exit_loc",
                Some(trace_t0.elapsed().as_millis() as u64),
                &msg,
                Some(json!({ "node": terminal_node, "loc": loc })),
            );
            return (WakeProbeStage::UnsafeNode, msg);
        }
        WakeTraceOutcome::Inconclusive(_) => {
            // trace 超时或不可达时回退原 Mihomo 204 延迟探测保持兼容性
        }
    }

    let fallback_rem = safe_window.saturating_sub(probe_window_start.elapsed());
    if fallback_rem.is_zero() {
        return (
            WakeProbeStage::Probe204Timeout,
            format!("控制面已就绪 (node={terminal_node})，trace 超时且剩余窗口不足完成 204 探活"),
        );
    }
    let probe_budget = fallback_rem.min(Duration::from_millis(max_204_ms));
    let timeout_ms = probe_budget.as_millis().clamp(400, max_204_ms as u128) as u32;
    match crate::mihomo::probe_node_delay_via_mihomo(
        &ep,
        &terminal_node,
        "http://cp.cloudflare.com/generate_204",
        timeout_ms,
        "204",
    )
    .await
    {
        Some(ms) => (
            WakeProbeStage::Recovered,
            format!("node={terminal_node}, delay={ms}ms (204-fallback)"),
        ),
        None => (
            WakeProbeStage::Probe204Timeout,
            format!(
                "控制面健康 (TUN/Rule/Fake-IP/Rules/node={terminal_node})，但 trace 与 204 数据面测速均超时 (>{timeout_ms}ms)"
            ),
        ),
    }
}

/// 纯函数：判定网卡/路由抖动事件是否允许启动纯网卡预阻断窗（P1-2 加固：若已有休眠或切网恢复安全窗运行中，严禁顶替、降级或无限续命）
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_net_shift_preblock_eligible(
    manual_wake_event: bool,
    power_resumed_event: bool,
    wall_jump_secs: u64,
    wake_guard_enabled: bool,
    snap_procs_now: u32,
    snap_ks_active: bool,
    deep_audit_running: bool,
    wake_recovery_active: bool,
    cooldown_elapsed: bool,
) -> bool {
    manual_wake_event
        && !power_resumed_event
        && wall_jump_secs < 15
        && wake_guard_enabled
        && snap_procs_now > 0
        && !snap_ks_active
        && !deep_audit_running
        && !wake_recovery_active
        && cooldown_elapsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn classify_reported_dns_mode_handles_unreported_and_explicit_values() {
        assert_eq!(classify_reported_dns_mode("fake-ip"), Some(true));
        assert_eq!(classify_reported_dns_mode(" FAKE-IP "), Some(true));
        assert_eq!(classify_reported_dns_mode("unreported"), None);
        assert_eq!(classify_reported_dns_mode("unknown"), None);
        assert_eq!(classify_reported_dns_mode(""), None);
        assert_eq!(classify_reported_dns_mode("redir-host"), Some(false));
        assert_eq!(classify_reported_dns_mode("normal"), Some(false));
    }

    #[test]
    fn is_fake_ip_dns_ips_requires_fake_v4_and_rejects_public_v6() {
        assert!(is_fake_ip_dns_ips(&[IpAddr::V4(Ipv4Addr::new(198, 18, 0, 7))]));
        assert!(is_fake_ip_dns_ips(&[IpAddr::V4(Ipv4Addr::new(198, 19, 255, 1))]));
        assert!(!is_fake_ip_dns_ips(&[IpAddr::V4(Ipv4Addr::new(160, 79, 104, 10))]));
        // 混合 Fake-IP 与真实公网 IPv4 必须 Fail-Closed 拒绝
        assert!(!is_fake_ip_dns_ips(&[
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 7)),
            IpAddr::V4(Ipv4Addr::new(160, 79, 104, 10)),
        ]));
        assert!(!is_fake_ip_dns_ips(&[]));
        // 双栈同时返回公网 IPv6 AAAA 时必须 Fail-Closed 拒绝
        assert!(!is_fake_ip_dns_ips(&[
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 7)),
            IpAddr::V6(Ipv6Addr::new(0x2607, 0x6bc0, 0, 0, 0, 0, 0, 10)),
        ]));
        // 仅含回环 IPv6 不应误判为公网泄漏
        assert!(is_fake_ip_dns_ips(&[
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 7)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]));
    }

    #[tokio::test]
    async fn verify_runtime_fake_ip_ready_respects_explicit_modes_without_dns_io() {
        let (ok, label) = verify_runtime_fake_ip_ready("fake-ip", Duration::from_millis(50)).await;
        assert!(ok);
        assert_eq!(label, "fake-ip");

        let (ok_bad, label_bad) =
            verify_runtime_fake_ip_ready("redir-host", Duration::from_millis(50)).await;
        assert!(!ok_bad);
        assert_eq!(label_bad, "redir-host");

        let (ok_norm, label_norm) =
            verify_runtime_fake_ip_ready("normal", Duration::from_millis(50)).await;
        assert!(!ok_norm);
        assert_eq!(label_norm, "normal");
    }

    #[test]
    fn fix06_s2_evaluate_wake_trace_body_blocks_prohibited_loc_and_allows_safe_or_fallback() {
        assert_eq!(
            evaluate_wake_trace_body("fl=12f3\nip=198.51.100.8\nloc=US\ntls=TLSv1.3\n"),
            WakeTraceOutcome::SafeCountry("US".into())
        );
        assert_eq!(
            evaluate_wake_trace_body("ip=203.0.113.9\nloc=tw\n"),
            WakeTraceOutcome::SafeCountry("TW".into())
        );
        for bad_cc in ["HK", "CN", "MO", "RU", "BY", "CU", "IR", "KP", "SY"] {
            assert_eq!(
                evaluate_wake_trace_body(&format!("ip=203.0.113.1\nloc={bad_cc}\n")),
                WakeTraceOutcome::BlockedCountry(bad_cc.into()),
                "禁区国家码 {bad_cc} 必须触发 BlockedCountry 拦截拆墙"
            );
        }
        assert!(matches!(
            evaluate_wake_trace_body("ip=198.51.100.8\n"),
            WakeTraceOutcome::Inconclusive(_)
        ));
        assert!(matches!(
            evaluate_wake_trace_body("ip=198.51.100.8\nloc=XX\n"),
            WakeTraceOutcome::Inconclusive(_)
        ));
    }

    /// 零干涉真机实测：在真实 Mihomo TUN + Fake-IP (dns.ipv6=false) 宿主上验证 `unreported` 模式必须实测放行，
    /// 绝不因 Windows SMHNR 副网卡回出公网 AAAA 导致假阴性误熔断
    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "真机只读 Fake-IP 实时探针验收：在运行 Mihomo Fake-IP 的本机验证 verify_runtime_fake_ip_ready(\"unreported\") 通过"]
    async fn live_host_verify_runtime_fake_ip_ready_passes_under_smhnr() {
        let (ok, label) =
            verify_runtime_fake_ip_ready("unreported", Duration::from_millis(1500)).await;
        assert!(ok, "真机 Fake-IP 实时探针不应误判失败: label={label}");
        assert_eq!(label, "fake-ip(live-probe)");
    }
}
