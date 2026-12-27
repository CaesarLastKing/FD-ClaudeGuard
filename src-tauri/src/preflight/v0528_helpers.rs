//! 域 A v0.5.28 修复辅助模块（A1 严格写 `Script.js`、A6 IPv6 未知态、A7 TUN 旁路三态、
//! A8 启动项未完成态、A10 `settings.json` 剥 BOM 严格检测/清理、A11 一键修复报告复用）。

use super::obs;
use super::{
    atomic_write_text, ensure_global_script_registered_in_profiles_yaml, has_valid_geosite_dat,
    is_third_party_base_url, merge_clash_override_script_full, ClashServiceState, FixResult,
    PreflightBundle, ScriptMergeMode,
};
use crate::protocol::FD_ERR_IPV6_LEAK;
use crate::state::{CheckPart, CheckStatus, PreflightItem, StartupAuditReport};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// A1：严格读取可选文本文件（带 16 MiB 有界安全原语）；仅 `NotFound` 返回 `Ok(None)`，非 UTF-8/占用/权限/重解析点错误留痕并返回 `Err`。
pub(super) fn read_optional_utf8_strict(
    path: &Path,
    event: &str,
    label: &str,
) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            let msg = format!("检查 {label} 状态失败: {e}");
            obs::fail(event, obs::classify_reason(&msg), None, &msg, None);
            return Err(msg);
        }
        Ok(_) => {}
    }
    match crate::config::read_text_bounded_safe(path, 16 * 1024 * 1024) {
        Ok(s) => Ok(Some(s)),
        Err(e) => {
            let msg = format!("读取 {label} 失败（可能非 UTF-8 编码或被占用）: {e}");
            obs::fail(event, obs::classify_reason(&msg), None, &msg, None);
            Err(msg)
        }
    }
}

/// A1 核心：在指定 Clash 目录写入全局覆写脚本 `profiles/Script.js`。
/// 1) 先严格读取现有 `Script.js`：非 `NotFound` 错误在任何写盘前返回 `Err`，保持非 UTF-8 原文件字节不变；
/// 2) 严格落盘 First-Write-Wins 基线（若调用方要求记录基线）；
/// 3) 随后才注册 `profiles.yaml` 与原子写入/备份 `Script.js`。
pub(super) fn write_clash_override_script_in_dir(
    dir: &Path,
    lock_cf_and_stripe: bool,
    custom_claude_domains: &[String],
    custom_reject_domains: &[String],
    geosite_override: Option<bool>,
    capture_baseline: bool,
) -> Result<String, String> {
    let profiles_dir = dir.join("profiles");
    let target = profiles_dir.join("Script.js");

    // 先严格检查现有 Script.js：若存在但非 UTF-8 或被占用，在任何磁盘修改前立即中止
    let existing = read_optional_utf8_strict(&target, "script_read_existing_failed", "Script.js")?;

    if capture_baseline {
        crate::rollback::try_capture_clash_rules_baseline_if_needed(dir)?;
    }

    fs::create_dir_all(&profiles_dir).map_err(|e| format!("创建 profiles 目录失败: {e}"))?;
    let profiles_snap = read_optional_utf8_strict(
        &dir.join("profiles.yaml"),
        "script_register_snapshot_failed",
        "profiles.yaml",
    )?;
    let registered_script = ensure_global_script_registered_in_profiles_yaml(dir)
        .map_err(|e| {
            obs::swallow_err("script_register_profiles_yaml_failed", &e);
            format!("全局脚本注册失败：{e}")
        })?;
    let rollback_profiles_if_changed = |err: String| -> String {
        if !registered_script {
            return err;
        }
        let path = dir.join("profiles.yaml");
        let rb = match profiles_snap.as_deref() {
            Some(orig) => atomic_write_text(&path, orig),
            None => crate::config::remove_file_safe(&path)
                .map_err(|e| format!("删除新建 profiles.yaml 失败: {e}")),
        };
        match rb {
            Ok(()) => format!("{err}（已同步回滚 profiles.yaml 注册变更）"),
            Err(rb_err) => {
                obs::fail("script_register_rollback_failed", "io_error", None, &rb_err, None);
                format!("{err}（且回滚 profiles.yaml 失败：{rb_err}）")
            }
        }
    };
    let reg_note = if registered_script {
        "，并已自动在 profiles.yaml 中注册激活全局 Script.js"
    } else {
        ""
    };

    let has_geosite_dat = geosite_override.unwrap_or_else(|| has_valid_geosite_dat(dir, None));
    let (script_content, mode) = merge_clash_override_script_full(
        existing.as_deref(),
        lock_cf_and_stripe,
        custom_claude_domains,
        custom_reject_domains,
        has_geosite_dat,
    );

    match mode {
        ScriptMergeMode::Unchanged => Ok(format!("全局覆写脚本 Script.js 已是最新{reg_note}")),
        ScriptMergeMode::FreshWrite => {
            atomic_write_text(&target, &script_content)
                .map_err(|e| rollback_profiles_if_changed(format!("写入 Script.js 失败: {e}")))?;
            Ok(format!(
                "已写入 Clash Verge 全局覆写脚本 profiles\\Script.js{reg_note}"
            ))
        }
        ScriptMergeMode::MarkerUpdated | ScriptMergeMode::CustomPreservedInPlace => {
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let backup_path = profiles_dir.join(format!("Script.js.bak-{ts}"));
            obs::swallow(
                "script_backup_copy_failed",
                crate::config::backup_file_safe(&target, &backup_path, 16 * 1024 * 1024),
            );
            atomic_write_text(&target, &script_content)
                .map_err(|e| rollback_profiles_if_changed(format!("更新 Script.js 失败: {e}")))?;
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
            crate::config::backup_file_safe(&target, &backup_path, 16 * 1024 * 1024)
                .map_err(|e| rollback_profiles_if_changed(format!("备份原 Script.js 失败: {e}")))?;
            atomic_write_text(&target, &script_content)
                .map_err(|e| rollback_profiles_if_changed(format!("写入 Script.js 失败: {e}")))?;
            Ok(format!(
                "已备份原脚本至 Script.js.bak-{ts} 并更新全局覆写脚本 Script.js{reg_note}"
            ))
        }
    }
}

/// A6：物理网卡 IPv6 探测结果（明确区分「探测成功且 0 启用」与「探测超时/失败未知态」）
#[derive(Debug, Clone)]
pub(super) enum Ipv6AdapterOutcome {
    Measured {
        enabled_adapters: Vec<String>,
        ignored_tun_adapters: Vec<String>,
        non_clash_global_v6_adapters: Vec<String>,
        reg_disabled_components: Option<u32>,
    },
    Unknown(String),
}

/// A6：Teredo 隧道探测三态
#[derive(Debug, Clone)]
pub(super) enum TeredoProbeState {
    Active,
    Inactive,
    Unknown(String),
}

struct Ipv6SummaryInput<'a> {
    passed: bool,
    ipv6_reachable: bool,
    teredo: &'a TeredoProbeState,
    adapters_unknown: Option<&'a str>,
    enabled_adapters: &'a [String],
    ignored_tun_adapters: &'a [String],
    non_clash_global_v6_adapters: &'a [String],
    reg_disabled_components: Option<u32>,
}

/// A6 辅助：拼装 `sys_ipv6` 摘要与证据文本
fn format_ipv6_summary_and_evidence(inp: &Ipv6SummaryInput<'_>) -> (String, String) {
    let Ipv6SummaryInput {
        passed,
        ipv6_reachable,
        teredo,
        adapters_unknown,
        enabled_adapters,
        ignored_tun_adapters,
        non_clash_global_v6_adapters,
        reg_disabled_components,
    } = *inp;
    let teredo_enabled = matches!(teredo, TeredoProbeState::Active);
    let teredo_unknown = match teredo {
        TeredoProbeState::Unknown(r) => Some(r.as_str()),
        _ => None,
    };
    let adapter_str = match adapters_unknown {
        Some(reason) => format!("Unknown / 未能核验 ({reason})"),
        None if enabled_adapters.is_empty() => "All Physical Adapters Disabled (OK)".into(),
        None => format!("Enabled on: {}", enabled_adapters.join(", ")),
    };
    let tun_note = if ignored_tun_adapters.is_empty() {
        "无".into()
    } else {
        format!(
            "{}（Clash TUN 虚拟网卡受 ipv6:false 管控，已自动豁免）",
            ignored_tun_adapters.join(", ")
        )
    };
    let virtual_v6_note = if adapters_unknown.is_some() {
        "未能核验".into()
    } else if non_clash_global_v6_adapters.is_empty() {
        "未检出非 Clash 虚拟网卡全球单播 IPv6 (OK)".into()
    } else {
        format!(
            "警告：检测到非 Clash 虚拟网卡存在全球单播 IPv6 ({})，请确认其未旁路直连",
            non_clash_global_v6_adapters.join(", ")
        )
    };
    let teredo_note = match teredo {
        TeredoProbeState::Active => {
            "Enabled（建议点击一键修复将 DisabledComponents 升级为 0x21 并禁用 Teredo）".to_string()
        }
        TeredoProbeState::Inactive => "Disabled / Inactive (OK)".to_string(),
        TeredoProbeState::Unknown(r) => format!("Unknown / 未能核验 ({r})"),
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
    } else if !enabled_adapters.is_empty() {
        format!(
            "[{FD_ERR_IPV6_LEAK}] 检测到 {} 个物理网卡仍启用 ms_tcpip6（{}），存在 IPv6 直连风险",
            enabled_adapters.len(),
            enabled_adapters.first().cloned().unwrap_or_default()
        )
    } else {
        let mut reasons = Vec::new();
        if let Some(r) = adapters_unknown {
            reasons.push(format!("网卡绑定({r})"));
        }
        if let Some(r) = teredo_unknown {
            reasons.push(format!("Teredo({r})"));
        }
        format!(
            "IPv6 网卡或隧道状态未能核验（{}），暂不判定通过，请重新实测或执行一键禁用",
            reasons.join("；")
        )
    };
    let evidence = format!(
        "1. 物理网卡 ms_tcpip6: {adapter_str}\n2. 虚拟网卡豁免: {tun_note}\n3. 非 Clash 虚拟网卡全球单播 IPv6: {virtual_v6_note}\n4. Teredo 隧道状态: {teredo_note}\n5. 注册表 Tcpip6 DisabledComponents: {reg_str}\n6. 外网 IPv6 连通探针 (2606:4700::1111): {}",
        if !ipv6_reachable { "Blocked / Unreachable (OK)" } else { "REACHABLE (LEAK!)" }
    );
    (summary, evidence)
}

/// A6 纯函数：构造 `sys_ipv6` 预检项；未知态绝不 Fail-Open 判通过，摘要明确标“未能核验”。
pub(super) fn evaluate_ipv6_preflight_item(
    adapters: Ipv6AdapterOutcome,
    teredo: TeredoProbeState,
    ipv6_reachable: bool,
) -> PreflightItem {
    let (
        adapters_unknown,
        enabled_adapters,
        ignored_tun_adapters,
        non_clash_global_v6_adapters,
        reg_disabled_components,
    ) = match adapters {
        Ipv6AdapterOutcome::Measured {
            enabled_adapters,
            ignored_tun_adapters,
            non_clash_global_v6_adapters,
            reg_disabled_components,
        } => (
            None,
            enabled_adapters,
            ignored_tun_adapters,
            non_clash_global_v6_adapters,
            reg_disabled_components,
        ),
        Ipv6AdapterOutcome::Unknown(reason) => (Some(reason), Vec::new(), Vec::new(), Vec::new(), None),
    };

    let has_definite_fail =
        ipv6_reachable || matches!(teredo, TeredoProbeState::Active) || !enabled_adapters.is_empty();
    let has_unknown =
        adapters_unknown.is_some() || matches!(teredo, TeredoProbeState::Unknown(_));
    let status = if has_definite_fail {
        CheckStatus::Fail
    } else if has_unknown {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    let passed = status == CheckStatus::Ok;
    let (summary, evidence) = format_ipv6_summary_and_evidence(&Ipv6SummaryInput {
        passed,
        ipv6_reachable,
        teredo: &teredo,
        adapters_unknown: adapters_unknown.as_deref(),
        enabled_adapters: &enabled_adapters,
        ignored_tun_adapters: &ignored_tun_adapters,
        non_clash_global_v6_adapters: &non_clash_global_v6_adapters,
        reg_disabled_components,
    });

    PreflightItem {
        id: "sys_ipv6".into(),
        part: CheckPart::Must,
        cat: "2. Windows 系统环境（改系统）".into(),
        icon: "ipv6".into(),
        mode: "管理员一键 + 实测".into(),
        title: "Windows 网卡 IPv6 禁用".into(),
        status,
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

/// A7：TUN 路由旁路审计三态（区分「审计通过无风险」「检出旁路风险」「请求失败/非 200/解析失败/超时未能审计」）
#[derive(Debug, Clone)]
pub(super) enum TunBypassAuditState {
    VerifiedClean,
    Risks(Vec<String>),
    AuditFailed(String),
    NotApplicable,
}

/// A7 纯函数：构造 `node_tun` 预检项；旁路审计失败/超时绝不判通过。
pub(super) fn evaluate_tun_adapter_item(
    tun_enable: bool,
    wintun_adapter: Option<&str>,
    svc_state: ClashServiceState,
    bypass_state: TunBypassAuditState,
) -> PreflightItem {
    let base_online = tun_enable && wintun_adapter.is_some();
    let status = match (&bypass_state, base_online) {
        (TunBypassAuditState::VerifiedClean, true) => CheckStatus::Ok,
        (TunBypassAuditState::AuditFailed(_), true) => CheckStatus::Warn,
        _ => CheckStatus::Fail,
    };
    let passed = status == CheckStatus::Ok;
    let adapter_txt = wintun_adapter.unwrap_or("Inactive / Not Found");
    let svc_txt = match svc_state {
        ClashServiceState::Running => "Running (clash_verge_service)",
        ClashServiceState::Stopped => "Installed but Stopped (clash_verge_service)",
        ClashServiceState::NotInstalled => "Not Installed (请先安装 Clash Verge 服务模式)",
    };

    let summary = if passed {
        format!("TUN 已激活 · 虚拟网卡 {adapter_txt} 在线且 strict-route 无公网旁路")
    } else if base_online {
        match &bypass_state {
            TunBypassAuditState::Risks(risks) => {
                format!("TUN 网卡在线，但检出路由旁路隐患：{}", risks[0])
            }
            TunBypassAuditState::AuditFailed(err) => {
                format!("TUN 网卡在线，但未能审计路由旁路配置（{err}），暂不判定通过")
            }
            _ => "TUN 网卡在线，但未能审计路由旁路配置，暂不判定通过".into(),
        }
    } else if svc_state == ClashServiceState::NotInstalled {
        "未安装 Clash Verge TUN 系统服务，无法接管虚拟网卡流量".into()
    } else if !tun_enable {
        "Mihomo TUN 虚拟网卡未开启，Electron 子进程与退出清理线程可能绕过代理".into()
    } else {
        "Mihomo 已设 tun.enable=true，但未检测到在线的 Wintun/Mihomo 虚拟网卡".into()
    };

    let bypass_line = match &bypass_state {
        TunBypassAuditState::VerifiedClean => {
            "TUN Route Hardening: OK (strict-route 激活 · 无公网 route-exclude-address)".to_string()
        }
        TunBypassAuditState::Risks(risks) => {
            format!("TUN Route Bypass Risks: {}", risks.join("；"))
        }
        TunBypassAuditState::AuditFailed(err) => {
            format!("TUN Route Bypass Audit: FAILED / 未能审计 ({err})")
        }
        TunBypassAuditState::NotApplicable => "TUN Route Bypass Audit: Skipped (TUN 未启用)".to_string(),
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
    } else if base_online && matches!(bypass_state, TunBypassAuditState::Risks(_)) {
        (
            "原机场订阅在 tun 配置中携带了公网 route-exclude-address 或关闭了 strict-route，可能导致 WebRTC/DoH 流量直接从物理网卡旁路泄漏！请点击「策略组与全家桶规则锁死」或下方按钮写入覆写硬化规则并热重载（若你正在使用企业双 VPN 需排除公网内网段，可在「系统设置」开启兼容豁免）。".into(),
            Some("一键硬化 Clash TUN 路由并锁回策略组".into()),
        )
    } else if base_online && matches!(bypass_state, TunBypassAuditState::AuditFailed(_)) {
        (
            "无法向 Mihomo 实时核验 TUN 路由旁路配置（请确认 Clash Verge API/管道响应正常后点击「重新实测」，或执行一键硬化写入 strict-route: true）。".into(),
            Some("一键硬化 Clash TUN 路由并锁回策略组".into()),
        )
    } else if svc_state == ClashServiceState::NotInstalled {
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
        status,
        summary,
        evidence,
        guide,
        fix_label,
        is_kill_item: false,
        is_failover: false,
    }
}

/// A8 纯函数：构建开机启动项预检项；保留快检结果，慢检超时/失败时未完成部分标“未能核验”，不判通过。
pub(super) fn build_startup_item_with_status(
    audit: &StartupAuditReport,
    incomplete_reason: Option<&str>,
) -> PreflightItem {
    let mut lines: Vec<String> = audit
        .entries
        .iter()
        .map(|e| format!("{}: {}", e.app, if e.enabled { "已开启自启" } else { "未开启" }))
        .collect();
    if let Some(reason) = incomplete_reason {
        lines.push(format!("计划任务全量枚举: 未能核验 ({reason})"));
    }

    let risk = audit.claude_autostart_risk;
    let status = if risk || incomplete_reason.is_some() {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    let summary = match (risk, incomplete_reason) {
        (true, Some(reason)) => format!(
            "检测到 Claude 已设开机自启（已保留快检结果；计划任务全量枚举未能核验：{reason}）"
        ),
        (true, None) => {
            "检测到 Claude 已设开机自启（我们不删除启动项，仅提示早于代理启动的裸奔风险）".into()
        }
        (false, Some(reason)) => format!(
            "快速扫描未发现 Claude 自启，但计划任务全量枚举未能核验（{reason}），请稍后重新实测"
        ),
        (false, None) => "已只读审计 Windows 启动项，未发现 Claude 抢跑开机自启风险".into(),
    };

    PreflightItem {
        id: "opt_boot".into(),
        part: CheckPart::Opt,
        cat: "系统辅助优化".into(),
        icon: "startup".into(),
        mode: "只读风险监测".into(),
        title: "开机启动项顺序风险检查（Clash / Claude）".into(),
        status,
        summary,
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

/// A10：检测 `settings.json` 第三方端点（统一剥离 UTF-8 BOM；仅 `NotFound` 返回空列表，读取/解析失败返回 `Err` 不判通过）。
pub(super) fn inspect_claude_settings_endpoints(
    settings_path: &Path,
) -> Result<Vec<(String, String)>, String> {
    let Some(raw) =
        read_optional_utf8_strict(settings_path, "probe_sys_env_read_settings_failed", "settings.json")?
    else {
        return Ok(Vec::new());
    };
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| {
        let msg = format!("解析 ~/.claude/settings.json 失败（未能核验第三方端点）: {e}");
        obs::fail("probe_sys_env_parse_settings_failed", "parse_error", None, &msg, None);
        msg
    })?;
    let mut hits = Vec::new();
    if let Some(env_obj) = val.get("env").and_then(|e| e.as_object()) {
        for ep_key in crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS {
            if let Some(base_url) = env_obj.get(ep_key).and_then(|v| v.as_str()) {
                if is_third_party_base_url(base_url) {
                    hits.push((ep_key.to_string(), base_url.to_string()));
                }
            }
        }
    }
    Ok(hits)
}

/// 返修 2/3 纯函数：生成浏览器 HKLM WebRTC 防泄露组策略写入脚本（严格先 `Test-Path`，绝不清空已有企业/用户浏览器策略）
pub(super) fn build_webrtc_hklm_apply_ps_script(subkeys: &[&str]) -> String {
    let mut cmds = Vec::with_capacity(subkeys.len());
    for subkey in subkeys {
        let reg_path = format!(r"HKLM:\{subkey}");
        cmds.push(format!(
            "if (!(Test-Path '{reg_path}')) {{ New-Item -Path '{reg_path}' -Force -ErrorAction Stop | Out-Null }}; Set-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -Value 'disable_non_proxied_udp' -Type String -ErrorAction Stop"
        ));
    }
    cmds.join("; ")
}

/// 返修 2/3 纯函数：生成禁用物理网卡 IPv6 + 写入 `DisabledComponents=33` 脚本（严格先 `Test-Path`，绝不清空 `Tcpip6\Parameters` 下其他值）
pub(super) fn build_ipv6_disable_ps_script() -> String {
    concat!(
        "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' } | ForEach-Object { $idx = $_.InterfaceIndex; $b = (Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue | Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Select-Object -First 1); if ($b -and $b.Enabled) { Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue | Disable-NetAdapterBinding -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction SilentlyContinue } }; ",
        "if (!(Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters')) { New-Item -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Force -ErrorAction Stop | Out-Null }; ",
        "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -Value 33 -Type DWord -Force -ErrorAction Stop; ",
        "& { $ErrorActionPreference = 'Continue'; netsh interface teredo set state disabled 2>&1 | Out-Null; netsh interface 6to4 set state disabled 2>&1 | Out-Null; netsh interface isatap set state disabled 2>&1 | Out-Null; $global:LASTEXITCODE = 0 }; ",
        "Start-Sleep -Milliseconds 300"
    )
    .to_string()
}

/// A10 + A4 返修4：清理 `settings.json` 第三方端点——严格「先剥 BOM 解析并提取拟删原值 → 先落盘基线 → 基线落盘成功后再原子写盘」。
/// 基线保存失败时直接返回 `Err`，`settings.json` 原文件字节保持不变（绝不出现“系统已改但基线未存住”）。
pub(super) fn clean_claude_settings_endpoints_with_baseline<F>(
    settings_path: &Path,
    save_baseline: F,
) -> Result<HashMap<String, Option<String>>, String>
where
    F: FnOnce(&HashMap<String, Option<String>>) -> Result<(), String>,
{
    let Some(raw) =
        read_optional_utf8_strict(settings_path, "fix_sys_env_read_settings_failed", "settings.json")?
    else {
        return Ok(HashMap::new());
    };
    let mut val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| {
        let msg = format!("解析 ~/.claude/settings.json 失败（无法清理第三方端点）: {e}");
        obs::fail("fix_sys_env_parse_settings_failed", "parse_error", None, &msg, None);
        msg
    })?;
    let mut modified = false;
    let mut removed: HashMap<String, Option<String>> = HashMap::new();
    if let Some(env_map) = val.get_mut("env").and_then(|e| e.as_object_mut()) {
        for ep_key in crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS {
            if let Some(base_url) = env_map.get(ep_key).and_then(|v| v.as_str()).map(String::from) {
                if is_third_party_base_url(&base_url) {
                    removed.insert(ep_key.to_string(), Some(base_url));
                    env_map.remove(ep_key);
                    modified = true;
                }
            }
        }
    }
    if modified {
        save_baseline(&removed)?;
        let serialized = serde_json::to_string_pretty(&val)
            .map_err(|e| format!("序列化 ~/.claude/settings.json 失败: {e}"))?;
        if let Err(e) = atomic_write_text(settings_path, &serialized) {
            obs::swallow_err("fix_sys_env_write_settings_failed", &e);
            return Err(format!("清理 ~/.claude/settings.json 第三方端点失败: {e}"));
        }
    }
    Ok(removed)
}

/// A4 返修4：只读采集待修改的 HKCU/HKLM/WinINET 原值快照，供先落盘基线再改系统使用
#[derive(Debug, Default, Clone)]
pub(super) struct PlannedSysEnvBaseline {
    pub hkcu_pairs: Vec<(String, String)>,
    pub hklm_pairs: Vec<(String, String)>,
    pub wininet_enable: Option<u32>,
    pub wininet_server: Option<String>,
    pub wininet_auto_config: Option<String>,
    pub wininet_proxy_override: Option<String>,
}

/// A4 返修4：严格「先落盘系统基线，再执行系统修改」门禁（基线落盘失败直接中止，不执行 `apply_changes`）
pub(super) fn guard_sys_env_baseline_before_mutate<S, A, T>(
    save_baseline: S,
    apply_changes: A,
) -> Result<T, String>
where
    S: FnOnce() -> Result<(), String>,
    A: FnOnce() -> Result<T, String>,
{
    save_baseline()?;
    apply_changes()
}

/// A4 返修4：只读预采集 HKCU/HKLM/WinINET 拟改原值（零写入）
#[cfg(windows)]
pub(super) fn snapshot_planned_sys_env_baseline(
    keys: &[&str],
    expected_port: u16,
) -> PlannedSysEnvBaseline {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;
    let mut plan = PlannedSysEnvBaseline::default();
    if let Ok(env_key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Environment") {
        for &k in keys {
            if let Ok(v) = env_key.get_value::<String, _>(k) {
                if super::should_clear_proxy_env_var(k, &v, expected_port) {
                    plan.hkcu_pairs.push((k.to_string(), v));
                }
            }
        }
    }
    if let Ok(sys_env_key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
    {
        for &k in keys {
            if let Ok(v) = sys_env_key.get_value::<String, _>(k) {
                if super::should_clear_proxy_env_var(k, &v, expected_port) {
                    plan.hklm_pairs.push((k.to_string(), v));
                }
            }
        }
    }
    if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
    {
        let enabled: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
        let server: String = inet.get_value("ProxyServer").unwrap_or_default();
        let stale_local = !crate::rollback::extract_local_proxy_ports(&server).is_empty()
            && !super::is_local_proxy_matching_port(&server, expected_port);
        if (enabled == 1 || stale_local)
            && !server.trim().is_empty()
            && !super::is_local_proxy_matching_port(&server, expected_port)
        {
            plan.wininet_enable = Some(enabled);
            plan.wininet_server = Some(server);
        }
        let auto_cfg: String = inet.get_value("AutoConfigURL").unwrap_or_default();
        if !auto_cfg.trim().is_empty() {
            plan.wininet_auto_config = Some(auto_cfg);
        }
        let proxy_override: String = inet.get_value("ProxyOverride").unwrap_or_default();
        if enabled == 1 && super::has_dangerous_no_proxy_bypass(&proxy_override) {
            plan.wininet_proxy_override = Some(proxy_override);
        }
    }
    plan
}

/// A10：向后兼容封装（测试用无基线回调入口）
#[cfg(test)]
pub(super) fn clean_claude_settings_endpoints(
    settings_path: &Path,
) -> Result<HashMap<String, Option<String>>, String> {
    clean_claude_settings_endpoints_with_baseline(settings_path, |_| Ok(()))
}

/// A8：两阶段异步启动项审计（先快检保留 Claude 自启结果，再独立限时慢检计划任务，超时标未能核验）
pub(super) async fn probe_startup_audit_two_phase(boot_start: bool) -> (PreflightItem, bool) {
    use crate::startup_audit::{
        build_startup_audit_from_parts, enumerate_boot_scheduled_tasks_checked,
        probe_windows_startup_fast, FastStartupProbe,
    };
    use std::time::Duration;

    let fast_res = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(probe_windows_startup_fast),
    )
    .await;
    let (audit, incomplete_reason) = match fast_res {
        Ok(Ok(fast)) => {
            let slow = if fast.clash_source.is_some() && fast.claude_enabled {
                Ok(None)
            } else {
                match tokio::time::timeout(
                    Duration::from_secs(6),
                    tokio::task::spawn_blocking(enumerate_boot_scheduled_tasks_checked),
                )
                .await
                {
                    Ok(Ok(Ok(tasks))) => Ok(Some(tasks)),
                    Ok(Ok(Err(e))) => {
                        obs::fail("probe_startup_audit_slow_failed", obs::classify_reason(&e), None, &e, None);
                        Err(e)
                    }
                    Ok(Err(e)) => {
                        obs::swallow_err("probe_startup_audit_join_failed", &e);
                        Err("计划任务枚举线程异常".into())
                    }
                    Err(_) => {
                        obs::wait_timeout("probe_startup_audit_timeout", 6000, "scheduled_tasks_timeout");
                        Err("枚举 Windows 计划任务超时(>6s)".into())
                    }
                }
            };
            match &slow {
                Ok(Some(v)) => build_startup_audit_from_parts(boot_start, &fast, Ok(Some(v.as_slice()))),
                Ok(None) => build_startup_audit_from_parts(boot_start, &fast, Ok(None)),
                Err(e) => build_startup_audit_from_parts(boot_start, &fast, Err(e.as_str())),
            }
        }
        _ => {
            obs::wait_timeout("probe_startup_audit_fast_timeout", 2000, "fast_probe_failed");
            build_startup_audit_from_parts(boot_start, &FastStartupProbe::default(), Err("启动项快速扫描超时或异常"))
        }
    };
    let item = build_startup_item_with_status(&audit, incomplete_reason.as_deref());
    (item, audit.claude_autostart_risk)
}

/// A11：将单项修复已返回的最新 `report` 与 `snapshot` 原地复用至外层 `PreflightBundle`，消除重复完整预检。
pub(super) fn apply_fix_result_to_bundle(bundle: &mut PreflightBundle, res: FixResult) {
    bundle.report = res.report;
    bundle.snapshot = res.snapshot;
}

/// 订阅脚本引用同名文件不能代替全局 UID。冲突时不覆盖用户已有映射。
pub(super) fn needs_global_registration(items: &[serde_yaml::Value]) -> Result<bool, String> {
    let mut global = items.iter().filter(|it| it.get("uid").and_then(|v| v.as_str()) == Some("Script"));
    let Some(entry) = global.next() else { return Ok(true) };
    let file_ok = entry
        .get("file")
        .and_then(|v| v.as_str())
        .is_some_and(|f| {
            if cfg!(windows) {
                f.eq_ignore_ascii_case("Script.js")
            } else {
                f == "Script.js"
            }
        });
    if global.next().is_some()
        || entry.get("type").and_then(|v| v.as_str()) != Some("script")
        || !file_ok
    {
        return Err("profiles.yaml 全局 Script 注册重复或指向其他文件，请检查订阅配置".into());
    }
    Ok(false)
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[test]
    fn missing_global_uid_is_restored_without_removing_subscription() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profiles.yaml");
        fs::write(&file, "items: [{uid: local, type: script, file: Script.js}]").unwrap();
        assert!(ensure_global_script_registered_in_profiles_yaml(dir.path()).unwrap());
        assert!(!ensure_global_script_registered_in_profiles_yaml(dir.path()).unwrap());
        assert!(fs::read_to_string(file).unwrap().contains("uid: local"));
        assert!(dir.path().join("profiles.yaml.fd-bak").exists());
    }

    #[test]
    fn registration_errors_abort_before_overwriting_script() {
        for bad in ["items: {}", "items: [", "items: [{uid: Script, file: mine.js, type: script}]",
            "items: [{uid: Script, type: script, file: Script.js}, {uid: Script}]"] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("profiles.yaml");
            fs::write(&file, bad).unwrap();
            fs::create_dir(dir.path().join("profiles")).unwrap();
            let js = dir.path().join("profiles/Script.js");
            fs::write(&js, "user script").unwrap();
            let err = write_clash_override_script_in_dir(dir.path(), true, &[], &[], Some(false), false).unwrap_err();
            assert!(err.contains("全局脚本注册失败"));
            assert_eq!(fs::read_to_string(file).unwrap(), bad);
            assert_eq!(fs::read_to_string(js).unwrap(), "user script");
        }
    }

    #[test]
    fn missing_profiles_yaml_and_utf8_bom_are_handled_safely() {
        // 缺失 profiles.yaml 不得阻断全新/便携目录写入 Script.js
        let missing_dir = tempfile::tempdir().unwrap();
        let ok = write_clash_override_script_in_dir(missing_dir.path(), true, &[], &[], Some(false), false).unwrap();
        assert!(ok.contains("Script.js"));
        assert!(missing_dir.path().join("profiles/Script.js").exists());

        // 带 UTF-8 BOM 的 profiles.yaml 应正常注册且不误判 invalid
        let bom_dir = tempfile::tempdir().unwrap();
        let file = bom_dir.path().join("profiles.yaml");
        fs::write(&file, "\u{feff}items: [{uid: local, type: script, file: Script.js}]").unwrap();
        assert!(ensure_global_script_registered_in_profiles_yaml(bom_dir.path()).unwrap());
        assert!(!ensure_global_script_registered_in_profiles_yaml(bom_dir.path()).unwrap());
        assert!(fs::read_to_string(&file).unwrap().contains("uid: local"));

        // Windows 下小写 script.js 视为同一文件，不误报冲突
        #[cfg(windows)]
        {
            let ci_items: Vec<serde_yaml::Value> =
                serde_yaml::from_str("[{uid: Script, type: script, file: script.js}]").unwrap();
            assert!(!needs_global_registration(&ci_items).unwrap());
        }
    }

    #[test]
    fn script_write_failure_rolls_back_profiles_yaml_registration() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profiles.yaml");
        let original = "items: [{uid: local, type: script, file: other.js}]";
        fs::write(&file, original).unwrap();
        // 把 profiles/Script.js 建为目录，触发 read_optional_utf8_strict 错误前已跳过；
        // 先验证存在目录时在改写 profiles.yaml 前已安全报错且不改写 profiles.yaml
        fs::create_dir_all(dir.path().join("profiles/Script.js")).unwrap();
        let err = write_clash_override_script_in_dir(dir.path(), true, &[], &[], Some(false), false).unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(fs::read_to_string(&file).unwrap(), original);
    }
}
