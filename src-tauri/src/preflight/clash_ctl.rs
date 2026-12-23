//! Clash Verge 磁盘配置同步 / 重启上线等待 / 节点锁回（自 mod.rs 迁出，AGENTS.md 第 4 节体积红线；逻辑不变，仅补失败可观测性）。

use super::obs::{self, LogErr};
use super::*;

/// 提取 YAML 标量值后的行尾 `#` 注释片段（避开单/双引号内部 `#`，保留原注释前导空白；若紧贴冒号则返回裸 `#...`）
fn extract_yaml_inline_comment(rest: &str) -> Option<&str> {
    let bytes = rest.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'#' if i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t' => {
                let mut ws_start = i;
                while ws_start > 0 && (bytes[ws_start - 1] == b' ' || bytes[ws_start - 1] == b'\t') {
                    ws_start -= 1;
                }
                return Some(&rest[ws_start..]);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// 纯函数：精准更新 YAML 顶层标量字段（如 `mode: rule`），剥离 UTF-8 BOM、保留原 `\r\n`/`\n` 换行风格与该行尾 `#` 注释，
/// 且严格仅匹配第 0 列顶层键（绝不触碰缩进子键、注释行或同前缀键）
pub fn patch_top_level_yaml_scalar(raw: &str, key: &str, value: &str) -> String {
    let clean = raw.trim_start_matches('\u{feff}');
    let eol = if clean.contains("\r\n") { "\r\n" } else { "\n" };
    let prefix = format!("{key}:");
    let mut replaced = false;
    let mut out: Vec<String> = clean
        .lines()
        .map(|line| {
            let is_top_level_key = !replaced
                && line.starts_with(&prefix)
                && matches!(
                    line[prefix.len()..].chars().next(),
                    None | Some(' ') | Some('\t') | Some('#')
                );
            if is_top_level_key {
                replaced = true;
                match extract_yaml_inline_comment(&line[prefix.len()..]) {
                    Some(comment) if comment.starts_with(' ') || comment.starts_with('\t') => {
                        format!("{key}: {value}{comment}")
                    }
                    Some(comment) => format!("{key}: {value} {comment}"),
                    None => format!("{key}: {value}"),
                }
            } else {
                line.to_string()
            }
        })
        .collect();
    if !replaced {
        out.push(format!("{key}: {value}"));
    }
    out.join(eol) + eol
}

/// 双 YAML 写入中途失败时，按逆序原子还原已写入的前置文件快照，返回追加错误说明
fn rollback_written_yaml_snapshots(snapshots: &[(PathBuf, String)], event: &str) -> String {
    if snapshots.is_empty() {
        return String::new();
    }
    let mut rb_errs = Vec::new();
    for (prev_path, prev_raw) in snapshots.iter().rev() {
        if let Err(rb_e) = atomic_write_text(prev_path, prev_raw) {
            let name = prev_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "yaml".into());
            obs::fail(event, obs::classify_reason(&rb_e), None, format!("回滚 {name} 失败: {rb_e}"), None);
            rb_errs.push(format!("{name}: {rb_e}"));
        }
    }
    if rb_errs.is_empty() {
        "（已自动回滚前置已写配置文件）".into()
    } else {
        format!("（且回滚前置配置文件失败: {}）", rb_errs.join("; "))
    }
}

/// 同步更新 Clash Verge 磁盘配置中的 mode 字段（config.yaml / clash-verge.yaml），剥离 UTF-8 BOM 并原子落盘（写后一文件失败时自动回滚前一文件）
pub fn sync_clash_mode_to_disk_without_baseline(mode: &str) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    let mut written: Vec<(PathBuf, String)> = Vec::new();
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                let rb_note = rollback_written_yaml_snapshots(&written, "sync_mode_rollback_failed");
                let msg = format!("读取 {file_name} 失败: {e}{rb_note}");
                obs::fail("sync_mode_read_failed", obs::classify_reason(&msg), None, &msg, None);
                return Err(msg);
            }
        };
        let updated = patch_top_level_yaml_scalar(&raw, "mode", mode);
        if let Err(e) = atomic_write_text(&path, &updated) {
            let rb_note = rollback_written_yaml_snapshots(&written, "sync_mode_rollback_failed");
            let msg = format!("写入 {file_name} 失败: {e}{rb_note}");
            obs::fail("sync_mode_write_failed", obs::classify_reason(&e), None, &msg, None);
            return Err(msg);
        }
        written.push((path, raw));
    }
    Ok(())
}

/// 同步更新 Clash Verge 磁盘配置中的 mode 字段（先执行 First-Write-Wins 严格基线捕获，防止基线未存住仍改配置）
pub(super) fn sync_clash_mode_to_disk(mode: &str) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::try_capture_clash_rules_baseline_if_needed(&dir)?;
    sync_clash_mode_to_disk_without_baseline(mode)
}

/// 同步更新 Clash Verge 磁盘配置（config.yaml / clash-verge.yaml）顶层 ipv6 字段：
/// 先执行 First-Write-Wins 严格基线捕获，再仅改顶层 `ipv6:` 行，绝不触碰缩进子键 `dns.ipv6`（写后一文件失败时自动回滚前一文件）。
pub(super) fn sync_clash_ipv6_to_disk(ipv6_enabled: bool) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::try_capture_clash_rules_baseline_if_needed(&dir)?;
    let mut written: Vec<(PathBuf, String)> = Vec::new();
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                let rb_note = rollback_written_yaml_snapshots(&written, "sync_ipv6_rollback_failed");
                let msg = format!("读取 {file_name} 失败: {e}{rb_note}");
                obs::fail("sync_ipv6_read_failed", obs::classify_reason(&msg), None, &msg, None);
                return Err(msg);
            }
        };
        if crate::rollback::read_top_level_yaml_bool(&raw, "ipv6") != Some(ipv6_enabled) {
            let updated =
                crate::rollback::patch_top_level_yaml_bool(&raw, "ipv6", ipv6_enabled);
            if let Err(e) = atomic_write_text(&path, &updated) {
                let rb_note = rollback_written_yaml_snapshots(&written, "sync_ipv6_rollback_failed");
                let msg = format!("写入 {file_name} 失败: {e}{rb_note}");
                obs::fail("sync_ipv6_write_failed", obs::classify_reason(&e), None, &msg, None);
                return Err(msg);
            }
            written.push((path, raw));
        }
    }
    Ok(())
}

/// A12：纯函数：更新 verge.yaml 的 enable_tun_mode 与 enable_system_proxy（统一委托 `patch_top_level_yaml_scalar`，保留原 CRLF/LF 与行尾 `#` 注释）
pub fn patch_verge_yaml_tun_and_sysproxy(
    raw: &str,
    tun_enabled: bool,
    disable_sysproxy: bool,
) -> String {
    let mut out = patch_top_level_yaml_scalar(
        raw,
        "enable_tun_mode",
        if tun_enabled { "true" } else { "false" },
    );
    if disable_sysproxy {
        out = patch_top_level_yaml_scalar(&out, "enable_system_proxy", "false");
    }
    out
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

/// 同步更新指定目录下 verge.yaml 中的 enable_tun_mode（仅 `NotFound` 跳过，其余 IO 错误留痕并返回 `Err`）
fn sync_verge_yaml_tun_in_dir(dir: &Path, enabled: bool) -> Result<bool, String> {
    let path = dir.join("verge.yaml");
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let updated = patch_verge_yaml_tun_and_sysproxy(&raw, enabled, enabled);
            atomic_write_text(&path, &updated)
                .map_err(|e| format!("更新 verge.yaml 失败: {e}"))?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            let msg = e.to_string();
            obs::fail(
                "verge_yaml_read_failed",
                obs::classify_reason(&msg),
                None,
                &msg,
                None,
            );
            Err(format!("读取 verge.yaml 失败: {e}"))
        }
    }
}

/// 同步更新 Clash Verge verge.yaml 中的 enable_tun_mode（开启 TUN 时同步关闭系统代理防双开；基线落盘失败立即中止）
pub(super) fn sync_clash_verge_tun_yaml(enabled: bool) -> Result<(), String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "无法定位 Clash Verge Rev 配置目录".to_string())?;
    crate::rollback::try_capture_clash_rules_baseline_if_needed(&dir)?;
    let _ = sync_verge_yaml_tun_in_dir(&dir, enabled)?; // swallow-ok: 返回 bool 表示 verge.yaml 是否存在并已写入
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
                is_local_port_listening(port, Duration::from_millis(250))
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

/// A9：纯函数/可测试原语：复测本地回环代理端口是否真实处于 TCP 监听态
pub(super) fn is_local_port_listening(port: u16, timeout: Duration) -> bool {
    port > 0
        && TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout).is_ok()
}

/// A9：可注入端口检查的返回前复测门禁（管道在线不等于端口就绪；端口未监听时必须返回 `false`）
pub(super) async fn verify_clash_ready_after_enable_with<F, Fut>(
    endpoint_online: bool,
    check_port: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    if !endpoint_online {
        return false;
    }
    let port_ready = check_port().await;
    if !port_ready {
        obs::fail(
            "clash_port_not_ready",
            "not_ready",
            None,
            "Mihomo 管道在线但本地代理端口未监听，拒绝报端口已就绪",
            None,
        );
    }
    port_ready
}

/// 安全开启 Clash TUN（严禁使用 taskkill /F 强杀 Clash 进程导致物理网卡残留 127.0.0.1 DNS）：
/// 1) 若 Clash 在线，优先通过 Mihomo API `PATCH /configs {"tun":{"enable":true}}` 热开启 TUN；
/// 2) 若 Clash 未运行，则安全拉起 Clash Verge 进程加载已写入的 `verge.yaml`；
/// 3) 等待 Wintun 虚拟网卡与内核状态就绪；
/// 4) A9：返回成功前必须复测本地代理端口确实处于监听状态，绝不仅因管道在线就报“端口已就绪”。
pub(super) async fn enable_clash_tun_safely_without_kill(wait_tun: bool) -> bool {
    let t0 = std::time::Instant::now();
    let endpoint_online = if let Some(ep) = discover_endpoint().await {
        if wait_tun {
            obs::swallow("tun_patch_enable_failed", patch_tun_enabled(&ep, true).await);
        }
        true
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
        true
    };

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
                obs::wait_timeout("tun_ready_wait_timeout", w0.elapsed().as_millis() as u64, &format!("tun_enable={tun_ok} adapter_up={adapter_ok}"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    }

    verify_clash_ready_after_enable_with(endpoint_online, || wait_clash_online_brief(2000)).await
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_top_level_yaml_scalar_updates_only_top_level_key_and_strips_bom() {
        let raw = "\u{feff}# mode: global\nproxies:\n  - name: n1\n    mode: gun\nmode: direct\nmode_extra: keep\n";
        let out = patch_top_level_yaml_scalar(raw, "mode", "rule");
        assert!(!out.starts_with('\u{feff}'));
        assert!(out.contains("# mode: global\n"), "注释行不得被篡改: {out}");
        assert!(out.contains("    mode: gun\n"), "缩进子键不得被篡改: {out}");
        assert!(out.contains("\nmode: rule\n"), "顶层 mode 必须更新: {out}");
        assert!(out.contains("mode_extra: keep\n"), "同前缀其他键不得被篡改: {out}");

        // 缺少顶层 mode 键时（仅有注释与缩进子键），在末尾安全追加
        let without_top = "# mode: direct\nproxies:\n  - name: n1\n    mode: gun\n";
        let appended = patch_top_level_yaml_scalar(without_top, "mode", "rule");
        assert!(appended.contains("    mode: gun\n"));
        assert!(appended.ends_with("mode: rule\n"), "缺顶层键时应追加到末尾: {appended}");
    }

    #[test]
    fn patch_top_level_yaml_scalar_preserves_crlf_and_inline_comment() {
        let raw = "port: 7890\r\nmode: direct   # 用户原注释\r\nallow-lan: false\r\n";
        let out = patch_top_level_yaml_scalar(raw, "mode", "rule");
        assert_eq!(
            out,
            "port: 7890\r\nmode: rule   # 用户原注释\r\nallow-lan: false\r\n"
        );

        let tight_comment = "mode:#贴紧注释\r\n";
        assert_eq!(
            patch_top_level_yaml_scalar(tight_comment, "mode", "rule"),
            "mode: rule #贴紧注释\r\n"
        );
    }

    #[test]
    fn patch_verge_yaml_tun_and_sysproxy_updates_both_fields() {
        let raw = "enable_tun_mode: false\nenable_system_proxy: true\n";
        let out = patch_verge_yaml_tun_and_sysproxy(raw, true, true);
        assert!(out.contains("enable_tun_mode: true\n"));
        assert!(out.contains("enable_system_proxy: false\n"));
    }

    #[test]
    fn patch_verge_yaml_tun_and_sysproxy_strips_utf8_bom_without_duplicate_keys() {
        let raw_tun_first = "\u{feff}enable_tun_mode: false\nenable_system_proxy: true\n";
        let out_tun = patch_verge_yaml_tun_and_sysproxy(raw_tun_first, true, true);
        assert!(!out_tun.starts_with('\u{feff}'), "写回结果不得残留 UTF-8 BOM: {out_tun}");
        assert_eq!(out_tun.matches("enable_tun_mode:").count(), 1, "不得重复写入 enable_tun_mode: {out_tun}");
        assert_eq!(out_tun.matches("enable_system_proxy:").count(), 1, "不得重复写入 enable_system_proxy: {out_tun}");
        assert_eq!(out_tun, "enable_tun_mode: true\nenable_system_proxy: false\n");

        let raw_sys_first = "\u{feff}enable_system_proxy: true\nenable_tun_mode: false\n";
        let out_sys = patch_verge_yaml_tun_and_sysproxy(raw_sys_first, true, true);
        assert!(!out_sys.starts_with('\u{feff}'));
        assert_eq!(out_sys, "enable_system_proxy: false\nenable_tun_mode: true\n");
    }

    #[test]
    fn sync_verge_yaml_tun_in_dir_skips_not_found_and_errors_on_io_failure() {
        let dir = tempfile::tempdir().unwrap();
        // 不存在 verge.yaml 时正常跳过
        assert!(!sync_verge_yaml_tun_in_dir(dir.path(), true).unwrap());

        // 将 verge.yaml 建为目录制造非 NotFound 读取错误，必须返回 Err
        let verge_path = dir.path().join("verge.yaml");
        fs::create_dir(&verge_path).unwrap();
        let err = sync_verge_yaml_tun_in_dir(dir.path(), true)
            .expect_err("非 NotFound 读取错误不得静默跳过");
        assert!(err.contains("读取 verge.yaml 失败"), "实际错误={err}");

        // 替换为正常文件后正确更新并返回 Ok(true)
        fs::remove_dir(&verge_path).unwrap();
        fs::write(&verge_path, "enable_tun_mode: false\nenable_system_proxy: true\n").unwrap();
        assert!(sync_verge_yaml_tun_in_dir(dir.path(), true).unwrap());
        let updated = fs::read_to_string(&verge_path).unwrap();
        assert!(updated.contains("enable_tun_mode: true\n"));
        assert!(updated.contains("enable_system_proxy: false\n"));
    }
}
