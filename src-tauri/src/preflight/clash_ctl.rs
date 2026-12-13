//! Clash Verge 磁盘配置同步 / 重启上线等待 / 节点锁回（自 mod.rs 迁出，AGENTS.md 第 4 节体积红线；逻辑不变，仅补失败可观测性）。

use super::obs::{self, LogErr};
use super::*;

/// 同步更新 Clash Verge 磁盘配置中的 mode 字段（config.yaml / clash-verge.yaml），剥离 UTF-8 BOM 并原子落盘（不触发基线写入，供撤回与急救复用）
pub fn sync_clash_mode_to_disk_without_baseline(mode: &str) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        if let Some(raw) = obs::read_opt("sync_mode_read_failed", fs::read_to_string(&path)) {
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
            obs::swallow("sync_mode_write_failed", atomic_write_text(&path, &(out.join("\n") + "\n")));
        }
    }
    Ok(())
}

/// 同步更新 Clash Verge 磁盘配置中的 mode 字段（先执行 First-Write-Wins 基线捕获，防止覆盖原始 mode）
pub(super) fn sync_clash_mode_to_disk(mode: &str) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    sync_clash_mode_to_disk_without_baseline(mode)
}

/// 同步更新 Clash Verge 磁盘配置（config.yaml / clash-verge.yaml）顶层 ipv6 字段：
/// 先执行 First-Write-Wins 基线捕获，再仅改顶层 `ipv6:` 行，绝不触碰缩进子键 `dns.ipv6`。
pub(super) fn sync_clash_ipv6_to_disk(ipv6_enabled: bool) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        if let Some(raw) = obs::read_opt("sync_ipv6_read_failed", fs::read_to_string(&path)) {
            if crate::rollback::read_top_level_yaml_bool(&raw, "ipv6") != Some(ipv6_enabled) {
                let updated =
                    crate::rollback::patch_top_level_yaml_bool(&raw, "ipv6", ipv6_enabled);
                obs::swallow("sync_ipv6_write_failed", atomic_write_text(&path, &updated));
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
pub(super) fn disable_windows_system_proxy_registry() {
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
                if inet.set_value("ProxyEnable", &0u32).log_ok("disable_wininet_proxy_failed").is_some() {
                    crate::rollback::notify_windows_env_and_inet_refresh();
                }
            }
        }
    }
}

/// 同步更新 Clash Verge verge.yaml 中的 enable_tun_mode（开启 TUN 时同步关闭系统代理防双开）
pub(super) fn sync_clash_verge_tun_yaml(enabled: bool) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::capture_clash_rules_baseline_if_needed(&dir);
    let path = dir.join("verge.yaml");
    if let Some(raw) = obs::read_opt("verge_yaml_read_failed", fs::read_to_string(&path)) {
        let updated = patch_verge_yaml_tun_and_sysproxy(&raw, enabled, enabled);
        atomic_write_text(&path, &updated).map_err(|e| format!("更新 verge.yaml 失败: {e}"))?;
    }
    if enabled {
        disable_windows_system_proxy_registry();
    }
    Ok(())
}

/// 重启 Clash Verge 前快照当前 Claude-Fixed 选中的合规节点，防止重启后换节点
pub(super) async fn snapshot_current_claude_node() -> Option<String> {
    let ep = discover_endpoint().await?;
    let proxies = fetch_proxies_raw(&ep).await.log_ok("snapshot_node_fetch_failed")?;
    extract_proxy_group(&proxies, "Claude-Fixed")
        .map(|g| g.now)
        .filter(|n| !n.is_empty() && !is_blocked_node_name(n))
}

/// Clash Verge 重启上线后自动核查并锁回 GLOBAL → Claude-Fixed 与用户锁定节点（锁定值优先于重启前快照，快照可能已是漂移节点；策略组丢失则自动补注入）
pub(super) async fn ensure_claude_group_locked_after_restart(preferred_node: Option<&str>) -> String {
    let Some(ep) = discover_endpoint().await else {
        return String::new();
    };
    let mut proxies_opt = fetch_proxies_raw(&ep).await.log_ok("relock_fetch_proxies_failed");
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
        .log_ok("relock_reinject_failed")
        .is_some()
        {
            proxies_opt = fetch_proxies_raw(&ep).await.log_ok("relock_refetch_proxies_failed");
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
                if sync_clash_selection_everywhere(&ep, t).await.log_ok("relock_select_failed").is_some() && g.now != t {
                    crate::mihomo::reset_node_drift_history(t);
                    notes.push(format!("已恢复并同步锁定节点「{t}」"));
                }
            }
        }
        if let Some(m_cfg) = fetch_configs(&ep).await.log_ok("relock_fetch_configs_failed") {
            if m_cfg.mode.eq_ignore_ascii_case("global") {
                let global_now = extract_proxy_group(&proxies, "GLOBAL")
                    .map(|gg| gg.now)
                    .unwrap_or_default();
                if !global_now.eq_ignore_ascii_case("Claude-Fixed")
                    && select_proxy_in_group(&ep, "GLOBAL", "Claude-Fixed")
                        .await
                        .log_ok("relock_global_select_failed")
                        .is_some()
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

/// 轮询等待 Clash Verge Mihomo 管道与本地代理端口上线（最多等待 max_wait_ms 毫秒）；超时记录等待时长与最后一次状态
pub(super) async fn wait_clash_online_brief(max_wait_ms: u64) -> bool {
    let t0 = std::time::Instant::now();
    let deadline = t0 + Duration::from_millis(max_wait_ms);
    let mut last_state = "pipe_offline";
    loop {
        if let Some(ep) = discover_endpoint().await {
            let port = fetch_configs(&ep)
                .await
                .map(|c| c.mixed_port)
                .log_ok("wait_online_fetch_configs_failed")
                .unwrap_or(7890);
            let open = tokio::task::spawn_blocking(move || {
                TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(250),
                )
                .is_ok() // 端口未开属轮询常态，超时后统一记录最后状态
            })
            .await
            .log_default("wait_online_join_failed");
            if open {
                return true;
            }
            last_state = "pipe_online_port_closed";
        }
        if std::time::Instant::now() >= deadline {
            obs::wait_timeout("wait_clash_online_timeout", t0.elapsed().as_millis() as u64, last_state);
            return false;
        }
        tokio::time::sleep(Duration::from_millis(450)).await;
    }
}

/// 安全开启 Clash TUN（严禁使用 taskkill /F 强杀 Clash 进程导致物理网卡残留 127.0.0.1 DNS）：
/// 1) 若 Clash 在线，优先通过 Mihomo API `PATCH /configs {"tun":{"enable":true}}` 热开启 TUN；
/// 2) 若 Clash 未运行，则安全拉起 Clash Verge 进程加载已写入的 `verge.yaml`；
/// 3) 等待 Wintun 虚拟网卡与内核状态就绪。
pub(super) async fn enable_clash_tun_safely_without_kill(wait_tun: bool) -> bool {
    let t0 = std::time::Instant::now();
    if let Some(ep) = discover_endpoint().await {
        if wait_tun {
            obs::swallow("tun_patch_enable_failed", patch_tun_enabled(&ep, true).await);
        }
    } else {
        if !bring_clash_verge_to_front() {
            obs::fail("tun_enable_launch_failed", "not_ready", None, "Clash 未在线且无法唤起 Clash Verge", None);
            return false;
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        if !wait_clash_online_brief(9000).await {
            obs::fail("tun_enable_offline_after_launch", "timeout", Some(t0.elapsed().as_millis() as u64), "已唤起 Clash Verge 但 9s 内未上线", None);
            return false;
        }
        if wait_tun {
            if let Some(ep) = discover_endpoint().await {
                obs::swallow("tun_patch_enable_failed", patch_tun_enabled(&ep, true).await);
            }
        }
    }

    if wait_tun {
        let w0 = std::time::Instant::now();
        let deadline = w0 + Duration::from_millis(4000);
        loop {
            let tun_ok = match discover_endpoint().await {
                Some(ep) => fetch_configs(&ep).await.map(|c| c.tun_enable).log_default("tun_wait_fetch_configs_failed"),
                None => false,
            };
            let adapter_ok = tokio::task::spawn_blocking(inspect_wintun_adapter)
                .await
                .log_ok("tun_wait_adapter_join_failed")
                .flatten()
                .is_some();
            if tun_ok && adapter_ok {
                break;
            }
            if std::time::Instant::now() >= deadline {
                // 原行为：超时仍返回 true，由上层二次复测判定；此处仅补等待时长与最后一次状态
                obs::wait_timeout("tun_ready_wait_timeout", w0.elapsed().as_millis() as u64, &format!("tun_enable={tun_ok} adapter_up={adapter_ok}"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    }
    true
}

/// 严禁再对第三方代理客户端执行 `taskkill /F` 强制硬杀，避免跳过退出钩子残留物理网卡 127.0.0.1 DNS。
pub(super) async fn restart_clash_and_wait_online(wait_tun: bool) -> bool {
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
pub(super) fn bring_clash_verge_to_front() -> bool {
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
