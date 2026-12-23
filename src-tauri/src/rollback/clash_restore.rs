//! Clash 规则撤回：磁盘还原与 Mihomo 在线热更新解耦、读取失败保留基线（v0.5.28 A2）。

use super::io_strict::read_optional_utf8_strict;
use super::obs;
use super::{
    discover_endpoint, extract_proxy_group, fetch_configs, fetch_proxies_raw,
    notify_windows_env_and_inet_refresh, patch_clash_mode_rule, patch_top_level_yaml_bool,
    patch_tun_enabled, read_top_level_yaml_bool, reload_config_via_payload,
    safe_rollback_script_js_file, select_proxy_in_group, strip_claude_from_clash_yaml_with_baseline,
    strip_claude_from_profiles_yaml, try_update_baseline, ClashRulesBaseline, SystemBaseline,
};
use crate::mihomo::clash_verge_config_dir;
use std::path::{Path, PathBuf};

/// 同步磁盘 Clash `mode:` 并向动作列表追加成功或明确失败提示（供网络急救等路径复用）
pub(super) fn sync_mode_to_disk_or_note(
    mode: &str,
    ok_note: String,
    fail_prefix: &str,
    notes: &mut Vec<String>,
) -> bool {
    match crate::preflight::sync_clash_mode_to_disk_without_baseline(mode) {
        Ok(()) => {
            notes.push(ok_note);
            true
        }
        Err(e) => {
            obs::fail("clash_mode_disk_sync_failed", "config.yaml(mode)", &e);
            notes.push(format!("{fail_prefix}（磁盘同步失败：{e}）"));
            false
        }
    }
}

/// 纯磁盘阶段还原汇总（不依赖 Mihomo 端点在线）
#[derive(Debug, Default)]
pub(crate) struct ClashDiskRollbackResult {
    pub actions: Vec<String>,
    pub failures: Vec<String>,
    pub runtime_yaml_updated: Option<(PathBuf, String, String)>,
    pub disk_changed_needs_restart: bool,
}

/// 对指定 Clash 目录下的 `config.yaml` 与 `clash-verge.yaml` 同步还原顶层 `mode`（仅 `NotFound` 跳过，其余错误返回 `Err`）
pub(crate) fn sync_mode_to_dir_strict(dir: &Path, mode: &str) -> Result<bool, String> {
    let mut written: Vec<(PathBuf, String)> = Vec::new();
    let mut any_changed = false;
    for file_name in ["config.yaml", "clash-verge.yaml"] {
        let path = dir.join(file_name);
        let Some(raw) = read_optional_utf8_strict(
            &path,
            16 * 1024 * 1024,
            "clash_mode_disk_read_failed",
            file_name,
        )? else {
            continue;
        };
        let updated = crate::preflight::patch_top_level_yaml_scalar(&raw, "mode", mode);
        if updated != raw {
            if let Err(e) = crate::config::atomic_write_text_safe(
                &path,
                &updated,
                &format!("写入 {file_name} 还原 mode 失败"),
            ) {
                for (prev_path, prev_raw) in written.iter().rev() {
                    obs::swallow(
                        "clash_mode_rollback_prev_failed",
                        &obs::file_label(prev_path),
                        crate::config::atomic_write_text_safe(
                            prev_path,
                            prev_raw,
                            "回滚前置 YAML 失败",
                        ),
                    );
                }
                return Err(e);
            }
            written.push((path, raw));
            any_changed = true;
        }
    }
    Ok(any_changed)
}

/// 磁盘还原步骤 1–3：`Script.js`、`profiles.yaml`、`clash-verge.yaml`
fn rollback_clash_scripts_and_runtime_yaml(
    dir: &Path,
    cfg: Option<&ClashRulesBaseline>,
    out: &mut ClashDiskRollbackResult,
) {
    match safe_rollback_script_js_file(&dir.join("profiles").join("Script.js"), cfg) {
        Ok(Some(msg)) => {
            out.actions.push(msg);
            out.disk_changed_needs_restart = true;
        }
        Ok(None) => {}
        Err(e) => out.failures.push(format!("Script.js: {e}")),
    }

    let profiles_path = dir.join("profiles.yaml");
    match read_optional_utf8_strict(
        &profiles_path,
        16 * 1024 * 1024,
        "clash_rollback_read_failed",
        "profiles.yaml",
    ) {
        Ok(Some(raw)) => {
            let remove_uid = cfg.map(|c| !c.profiles_had_script_uid).unwrap_or(true);
            match strip_claude_from_profiles_yaml(&raw, remove_uid) {
                Ok((updated, true)) => {
                    match crate::config::atomic_write_text_safe(
                        &profiles_path,
                        &updated,
                        "回写 profiles.yaml 失败",
                    ) {
                        Ok(()) => {
                            out.actions.push(
                                "已清理 profiles.yaml 中的 Claude-Fixed 绑定（完整保留现有订阅）"
                                    .into(),
                            );
                            out.disk_changed_needs_restart = true;
                        }
                        Err(e) => out.failures.push(e),
                    }
                }
                Ok((_, false)) => {}
                Err(e) => out.failures.push(format!("解析 profiles.yaml 失败: {e}")),
            }
        }
        Ok(None) => {}
        Err(e) => out.failures.push(e),
    }

    let runtime_yaml = dir.join("clash-verge.yaml");
    match read_optional_utf8_strict(
        &runtime_yaml,
        16 * 1024 * 1024,
        "clash_rollback_read_failed",
        "clash-verge.yaml",
    ) {
        Ok(Some(raw)) => match strip_claude_from_clash_yaml_with_baseline(&raw, cfg) {
            Ok((mut updated, mut changed)) => {
                if let Some(orig_v6) = cfg.and_then(|c| c.original_config_ipv6) {
                    if read_top_level_yaml_bool(&updated, "ipv6") != Some(orig_v6) {
                        updated = patch_top_level_yaml_bool(&updated, "ipv6", orig_v6);
                        changed = true;
                    }
                }
                if changed {
                    match crate::config::atomic_write_text_safe(
                        &runtime_yaml,
                        &updated,
                        "回写 clash-verge.yaml 失败",
                    ) {
                        Ok(()) => {
                            out.runtime_yaml_updated = Some((runtime_yaml, raw, updated));
                            out.disk_changed_needs_restart = true;
                        }
                        Err(e) => out.failures.push(e),
                    }
                }
            }
            Err(e) => out.failures.push(format!("解析 clash-verge.yaml 失败: {e}")),
        },
        Ok(None) => {}
        Err(e) => out.failures.push(e),
    }
}

/// 磁盘还原步骤 4–6：`config.yaml`、`verge.yaml` 与不依赖端点在线的 `original_mode`
fn rollback_clash_config_verge_and_mode(
    dir: &Path,
    cfg: Option<&ClashRulesBaseline>,
    out: &mut ClashDiskRollbackResult,
) {
    if let Some(orig_v6) = cfg.and_then(|c| c.original_config_ipv6) {
        let cfg_yaml = dir.join("config.yaml");
        match read_optional_utf8_strict(
            &cfg_yaml,
            16 * 1024 * 1024,
            "clash_rollback_read_failed",
            "config.yaml",
        ) {
            Ok(Some(raw)) => {
                if read_top_level_yaml_bool(&raw, "ipv6") != Some(orig_v6) {
                    let restored = patch_top_level_yaml_bool(&raw, "ipv6", orig_v6);
                    match crate::config::atomic_write_text_safe(
                        &cfg_yaml,
                        &restored,
                        "还原 config.yaml ipv6 失败",
                    ) {
                        Ok(()) => {
                            out.actions
                                .push(format!("已还原 Clash config.yaml 原始 ipv6: {orig_v6}"));
                            out.disk_changed_needs_restart = true;
                        }
                        Err(e) => out.failures.push(e),
                    }
                }
            }
            Ok(None) => {}
            Err(e) => out.failures.push(e),
        }
    }

    let orig_tun_opt = cfg.and_then(|c| c.original_verge_tun);
    let orig_sp_opt = cfg.and_then(|c| c.original_verge_sysproxy);
    if orig_tun_opt.is_some() || orig_sp_opt.is_some() {
        let verge_yaml = dir.join("verge.yaml");
        match read_optional_utf8_strict(
            &verge_yaml,
            16 * 1024 * 1024,
            "clash_rollback_read_failed",
            "verge.yaml",
        ) {
            Ok(Some(raw)) => {
                let mut next = raw.clone();
                if let Some(orig_tun) = orig_tun_opt {
                    if read_top_level_yaml_bool(&next, "enable_tun_mode") != Some(orig_tun) {
                        next = patch_top_level_yaml_bool(&next, "enable_tun_mode", orig_tun);
                    }
                }
                if let Some(orig_sp) = orig_sp_opt {
                    if read_top_level_yaml_bool(&next, "enable_system_proxy") != Some(orig_sp) {
                        next = patch_top_level_yaml_bool(&next, "enable_system_proxy", orig_sp);
                    }
                }
                if next != raw {
                    match crate::config::atomic_write_text_safe(
                        &verge_yaml,
                        &next,
                        "还原 verge.yaml 原始 TUN/系统代理开关失败",
                    ) {
                        Ok(()) => {
                            out.actions
                                .push("已还原 verge.yaml 原始 TUN/系统代理开关".into());
                            out.disk_changed_needs_restart = true;
                        }
                        Err(e) => out.failures.push(e),
                    }
                }
            }
            Ok(None) => {}
            Err(e) => out.failures.push(e),
        }
    }

    if let Some(orig_mode) = cfg.and_then(|c| c.original_mode.as_deref()) {
        match sync_mode_to_dir_strict(dir, orig_mode) {
            Ok(changed) => {
                if changed {
                    out.actions
                        .push(format!("已在磁盘还原 Clash 代理模式为 {orig_mode}"));
                    out.disk_changed_needs_restart = true;
                    if let Some((ref rt_path, _, ref mut rt_updated)) = out.runtime_yaml_updated {
                        if let Ok(Some(latest)) = read_optional_utf8_strict(
                            rt_path,
                            16 * 1024 * 1024,
                            "clash_rollback_reread_failed",
                            "clash-verge.yaml",
                        ) {
                            *rt_updated = latest;
                        }
                    }
                }
            }
            Err(e) => out.failures.push(format!("磁盘还原 mode={orig_mode} 失败: {e}")),
        }
    }
}

/// A2 核心：不依赖 Mihomo 在线，严格执行全部 Clash 磁盘配置还原；任一读写/解析失败均入 `failures`。
pub(crate) fn rollback_clash_disk_files_in_dir(
    dir: &Path,
    cfg: Option<&ClashRulesBaseline>,
) -> ClashDiskRollbackResult {
    let mut out = ClashDiskRollbackResult::default();
    rollback_clash_scripts_and_runtime_yaml(dir, cfg, &mut out);
    rollback_clash_config_verge_and_mode(dir, cfg, &mut out);
    out
}

/// 还原 WinINET ProxyEnable=1 并写后回读核验
fn restore_wininet_proxy_enable_if_needed(
    cfg: Option<&ClashRulesBaseline>,
    actions: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    let need = cfg.and_then(|c| c.original_verge_sysproxy) == Some(true)
        && cfg.and_then(|c| c.original_wininet_proxy_enable) == Some(1);
    if !need {
        return;
    }
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
        use winreg::RegKey;
        const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        match RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(SUBKEY, KEY_READ | KEY_SET_VALUE)
        {
            Ok(inet) => {
                if let Err(e) = inet.set_value("ProxyEnable", &1u32) {
                    let msg = format!("还原 WinINET ProxyEnable=1 失败: {e}");
                    obs::fail("registry_write_failed", "ProxyEnable", &msg);
                    failures.push(msg);
                    return;
                }
                notify_windows_env_and_inet_refresh();
                match inet.get_value::<u32, _>("ProxyEnable") {
                    Ok(1) => actions.push("已还原 Windows 系统代理开关 (ProxyEnable=1)".into()),
                    Ok(other) => {
                        let msg =
                            format!("回读校验 WinINET ProxyEnable 未生效（当前={other}，期望=1）");
                        obs::fail("registry_verify_failed", "ProxyEnable", &msg);
                        failures.push(msg);
                    }
                    Err(e) => {
                        let msg = format!("回读校验 WinINET ProxyEnable 失败: {e}");
                        obs::fail("registry_verify_failed", "ProxyEnable", &msg);
                        failures.push(msg);
                    }
                }
            }
            Err(e) => {
                let msg = format!("打开 WinINET 注册表项失败: {e}");
                obs::fail("registry_open_failed", "ProxyEnable", &msg);
                failures.push(msg);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (actions, failures);
    }
}

/// 在线热更新阶段（磁盘已还原；若热更新失败仅如实记录并提示需重启 Clash，不覆盖已完成的磁盘还原）
async fn apply_online_hot_updates(
    dir: &Path,
    cfg: Option<&ClashRulesBaseline>,
    disk: &mut ClashDiskRollbackResult,
) -> Result<Vec<String>, String> {
    let mut hot_fail_notes: Vec<String> = Vec::new();
    let mut reloaded = false;
    let ep_opt = discover_endpoint().await;

    if let Some((ref rt_path, ref orig_raw, ref updated)) = disk.runtime_yaml_updated {
        if let Some(ref ep) = ep_opt {
            match reload_config_via_payload(ep, updated).await {
                Ok(_) => {
                    reloaded = true;
                    disk.actions
                        .push("已热重载 Mihomo，Claude-Fixed 策略组与残留 DNS 注入已即时移除".into());
                }
                Err(reload_err) => {
                    obs::swallow(
                        "clash_rollback_restore_failed",
                        "clash-verge.yaml",
                        crate::config::atomic_write_text_safe(
                            rt_path,
                            orig_raw,
                            "回滚 clash-verge.yaml 原文件失败",
                        ),
                    );
                    obs::fail("clash_reload_rejected", "clash-verge.yaml", &reload_err);
                    return Err(format!(
                        "撤回后 Mihomo 热重载拒绝了配置文件（已自动还原磁盘原配置并保留基线）：{reload_err}"
                    ));
                }
            }
        } else {
            disk.actions
                .push("已清理 clash-verge.yaml 中的 Claude-Fixed 与残留 DNS 注入".into());
        }
    }

    let Some(ep) = ep_opt else {
        if disk.disk_changed_needs_restart {
            hot_fail_notes.push("Clash Verge 当前未运行，磁盘配置已还原，重启 Clash Verge 后生效".into());
        }
        return Ok(hot_fail_notes);
    };

    if !reloaded {
        if let Some(orig_v6) = cfg.and_then(|c| c.original_config_ipv6) {
            if let Err(e) = crate::mihomo::patch_ipv6_enabled(&ep, orig_v6).await {
                obs::fail("clash_ipv6_patch_failed", "mihomo_ipv6", &e);
                hot_fail_notes.push(format!("ipv6 热更新失败({e})，磁盘已还原，需重启 Clash Verge 生效"));
            }
        }
    }

    if let Some(orig_tun) = cfg.and_then(|c| c.original_verge_tun) {
        match fetch_configs(&ep).await {
            Ok(m_cfg) if m_cfg.tun_enable != orig_tun => {
                if let Err(e) = patch_tun_enabled(&ep, orig_tun).await {
                    obs::fail("clash_tun_patch_failed", "mihomo_tun", &e);
                    hot_fail_notes.push(format!("TUN 热更新失败({e})，磁盘已还原，需重启 Clash Verge 生效"));
                }
            }
            Ok(_) => {}
            Err(e) => {
                obs::fail("clash_tun_query_failed", "mihomo_tun", &e);
                hot_fail_notes.push(format!("查询 Mihomo TUN 状态失败({e})，磁盘已还原，需重启 Clash Verge 生效"));
            }
        }
    }

    if let Some(orig_mode) = cfg.and_then(|c| c.original_mode.as_deref()) {
        let body = serde_json::json!({ "mode": orig_mode });
        if let Err(e) = crate::mihomo::patch_configs_json(&ep, &body).await {
            obs::fail("clash_mode_patch_failed", "mihomo_mode", &e);
            hot_fail_notes.push(format!("mode={orig_mode} 热更新失败({e})，磁盘已还原，需重启 Clash Verge 生效"));
        }
    }

    // 复核 GLOBAL 是否跌落 DIRECT，防看似开代理实则全直连
    if let Ok(m_cfg) = fetch_configs(&ep).await {
        if m_cfg.mode.eq_ignore_ascii_case("global") {
            if let Ok(proxies) = fetch_proxies_raw(&ep).await {
                let global_is_direct = extract_proxy_group(&proxies, "GLOBAL")
                    .map(|g| g.now.eq_ignore_ascii_case("DIRECT") || g.now.is_empty())
                    .unwrap_or(false);
                if global_is_direct {
                    if let Some(grp) = crate::mihomo::pick_primary_user_selector_group(&proxies) {
                        if let Ok(()) = select_proxy_in_group(&ep, "GLOBAL", &grp).await {
                            disk.actions.push(format!(
                                "检测到移除 Claude-Fixed 后 GLOBAL 跌落为 DIRECT，已自动恢复指向主策略组「{grp}」"
                            ));
                        }
                    } else if let Ok(()) = patch_clash_mode_rule(&ep).await {
                        match sync_mode_to_dir_strict(dir, "rule") {
                            Ok(_) => disk.actions.push(
                                "检测到 GLOBAL 跌落为 DIRECT 且无主策略组，已安全切回 rule 模式防全直连"
                                    .into(),
                            ),
                            Err(e) => disk.failures.push(format!("GLOBAL 兜底切 rule 写盘失败: {e}")),
                        }
                    }
                }
            }
        }
    }
    Ok(hot_fail_notes)
}

/// A2 总入口：磁盘还原优先于在线检测；任一必要读写失败保留基线并返回 `Err`；仅全部成功才清基线。
pub(crate) async fn rollback_clash_rules_inner_impl(bl: &SystemBaseline) -> Result<String, String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "未检测到 Clash Verge Rev 配置目录，无法撤回 Clash 规则。".to_string())?;
    let cfg = bl.clash_rules.as_ref();

    let mut disk = rollback_clash_disk_files_in_dir(&dir, cfg);
    restore_wininet_proxy_enable_if_needed(cfg, &mut disk.actions, &mut disk.failures);

    let hot_notes = apply_online_hot_updates(&dir, cfg, &mut disk).await?;
    disk.actions.extend(hot_notes);

    if !disk.failures.is_empty() {
        let joined = disk.failures.join("；");
        obs::fail("clash_rollback_incomplete", "clash_rules", &joined);
        return Err(format!(
            "Clash 配置撤回未全部完成（已保留 clash_rules 基线以便重试）：{joined}"
        ));
    }

    try_update_baseline(|b| {
        if b.clash_rules.is_some() {
            b.clash_rules = None;
            Ok(true)
        } else {
            Ok(false)
        }
    })?;

    if disk.actions.is_empty() {
        Ok("Clash 配置中未发现需要撤回的本工具痕迹。".into())
    } else {
        Ok(disk.actions.join("；") + "。")
    }
}
