use std::net::IpAddr;
use std::time::Duration;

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

async fn resolve_host_fresh_with_timeout(host: &str, timeout: Duration) -> Vec<IpAddr> {
    #[cfg(windows)]
    {
        let host_owned = host.to_string();
        tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || resolve_host_bypass_cache_blocking(&host_owned)),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        let target = format!("{host}:443");
        tokio::time::timeout(timeout, tokio::net::lookup_host(&target))
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>())
            .unwrap_or_default()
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
    if !m_cfg.tun_enable || !m_cfg.mode.eq_ignore_ascii_case("rule") {
        return Err(format!(
            "代理配置未就绪 (tun={}, mode={}, dns={})",
            m_cfg.tun_enable, m_cfg.mode, m_cfg.dns_enhanced_mode
        ));
    }
    let (fake_ip_ok, dns_label) =
        verify_runtime_fake_ip_ready(&m_cfg.dns_enhanced_mode, Duration::from_millis(1500)).await;
    if !fake_ip_ok {
        return Err(format!(
            "代理配置未就绪 (tun={}, mode={}, dns={dns_label})",
            m_cfg.tun_enable, m_cfg.mode
        ));
    }
    Ok(())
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
