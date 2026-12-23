//! 严格基线 IO、`Script.js` 非 UTF-8 保护与 IPv6 基线解析（v0.5.28 A1/A3/A4）。

use super::obs;
use super::{
    baseline_io_lock, neutralize_fd_guard_markers_in_custom_script, now_ms, read_text_bounded_io,
    save_baseline_to, AdapterIpv6State, ClashRulesBaseline, SystemBaseline, BASELINE_VERSION,
    NEUTRALIZED_SCRIPT_TAG,
};
use std::fs;
use std::path::Path;

/// 严格按 UTF-8 有界读取可选文本文件：
/// - 仅 `io::ErrorKind::NotFound` 返回 `Ok(None)`；
/// - 权限/占用/非 UTF-8/超限/重解析点等一律留痕并返回 `Err`，绝不视作“文件不存在”。
pub(crate) fn read_optional_utf8_strict(
    path: &Path,
    max_bytes: u64,
    event: &str,
    label: &str,
) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            let msg = format!("检查 {label} 状态失败: {e}");
            obs::fail(event, label, &msg);
            return Err(msg);
        }
        Ok(_) => {}
    }
    match crate::config::read_text_bounded_safe(path, max_bytes) {
        Ok(text) => Ok(Some(text)),
        Err(e) => {
            let msg = format!("读取 {label} 失败: {e}");
            obs::fail(event, label, &msg);
            Err(msg)
        }
    }
}

/// A3：严格加载基线快照；非 `NotFound` 读取失败或损坏备份失败一律返回 `Err`，禁止回落空默认覆盖旧基线。
pub fn load_baseline_from_strict(path: &Path) -> Result<SystemBaseline, String> {
    let label = obs::file_label(path);
    match read_text_bounded_io(path, 8 * 1024 * 1024) {
        Ok(raw) => match serde_json::from_str::<SystemBaseline>(raw.trim_start_matches('\u{feff}')) {
            Ok(bl) => Ok(bl),
            Err(err) => {
                let backup = path.with_extension(format!("json.corrupt-{}", now_ms()));
                if let Err(bak_err) =
                    crate::config::backup_file_safe(path, &backup, 16 * 1024 * 1024)
                {
                    let msg = format!(
                        "系统基线 JSON 损坏且保留取证副本失败（已中止覆写）: parse={err}; backup={bak_err}"
                    );
                    obs::fail("baseline_corrupt_backup_failed", &label, &msg);
                    return Err(msg);
                }
                crate::logger::log_warn(
                    "rollback",
                    format!(
                        "系统基线 JSON 损坏，已保留损坏副本至 {} ({err})",
                        backup.display()
                    ),
                );
                Ok(SystemBaseline {
                    version: BASELINE_VERSION,
                    ..Default::default()
                })
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SystemBaseline {
            version: BASELINE_VERSION,
            ..Default::default()
        }),
        Err(e) => {
            let msg = format!("读取系统基线失败（已禁止覆盖旧基线）: {e}");
            obs::fail("baseline_read_failed", &label, &msg);
            Err(msg)
        }
    }
}

/// A3/A4：带锁严格更新指定路径基线；读失败直接返回 `Err` 绝不写盘，写失败原样透传 `Err`。
pub fn try_update_baseline_at<F>(path: &Path, updater: F) -> Result<bool, String>
where
    F: FnOnce(&mut SystemBaseline) -> Result<bool, String>,
{
    let _guard = baseline_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut bl = load_baseline_from_strict(path)?;
    let changed = updater(&mut bl)?;
    if changed {
        if let Err(e) = save_baseline_to(path, &bl) {
            obs::fail("baseline_save_failed", &obs::file_label(path), &e);
            return Err(e);
        }
        super::invalidate_rollback_overview_cache();
    }
    Ok(changed)
}

/// A1 撤回侧：按原始字节备份当前 `Script.js`（支持 GBK/非 UTF-8 逐字节保真），备份失败立即中止。
fn backup_script_raw_bytes(script_path: &Path) -> Result<String, String> {
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let bak_name = format!("Script.js.pre-rollback-{ts}.bak");
    let bak_path = script_path.with_file_name(&bak_name);
    crate::config::backup_file_safe(script_path, &bak_path, 16 * 1024 * 1024).map_err(|e| {
        let msg = format!("按原始字节备份当前 Script.js 失败，已中止删改以保护用户脚本: {e}");
        obs::fail("script_js_raw_backup_failed", "Script.js", &msg);
        msg
    })?;
    Ok(bak_name)
}

/// A1：安全撤回或剥离 `profiles/Script.js`。
/// - 仅 `NotFound` 视为当前不存在；
/// - 当前文件非 UTF-8 / 无法按文本读取时，先按原始字节备份（备份失败即中止）；
///   且绝不覆盖或删除无法确认来源的非 UTF-8 用户脚本（保持原文件字节不变并报错说明）。
pub(crate) fn safe_rollback_script_js_file_impl(
    script_path: &Path,
    cfg: Option<&ClashRulesBaseline>,
) -> Result<Option<String>, String> {
    let current_read = read_optional_utf8_strict(
        script_path,
        16 * 1024 * 1024,
        "script_js_read_failed",
        "Script.js",
    );

    let current_raw_opt = match current_read {
        Ok(opt) => opt,
        Err(read_err) => {
            let bak_name = backup_script_raw_bytes(script_path)?;
            return Err(format!(
                "当前 Script.js 无法按 UTF-8 读取（已先按原始字节完整备份至 {bak_name}，保持原文件字节不变并中止覆写/删除）：{read_err}"
            ));
        }
    };

    let save_pre_rollback_bak = |raw_content: &str| -> Result<(), String> {
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let bak_path = script_path.with_file_name(format!("Script.js.pre-rollback-{ts}.bak"));
        crate::config::atomic_write_text_safe(
            &bak_path,
            raw_content,
            "创建 Script.js 撤回前安全备份失败，已中止删改以保护用户脚本",
        )
    };

    if let Some(c) = cfg {
        if c.script_existed {
            if let Some(ref orig) = c.original_script {
                if let Some(ref cur) = current_raw_opt {
                    if cur != orig {
                        save_pre_rollback_bak(cur)?;
                        let user_added_custom_later =
                            crate::preflight::is_custom_user_override_script(cur)
                                && !crate::preflight::is_custom_user_override_script(orig);
                        if user_added_custom_later {
                            if let Some(neutralized) =
                                neutralize_fd_guard_markers_in_custom_script(cur)
                            {
                                crate::config::atomic_write_text_safe(
                                    script_path,
                                    &neutralized,
                                    "无损剥离自定义 Script.js 中的规则块失败",
                                )?;
                                return Ok(Some(
                                    "已无损清空 Script.js 中的本工具规则块并完整保留你新增的自定义代码（已备份 .pre-rollback.bak）".into(),
                                ));
                            }
                        }
                    }
                }
                crate::config::atomic_write_text_safe(script_path, orig, "还原原 Script.js 失败")?;
                return Ok(Some(
                    "已恢复用户原有 Script.js（原运行态已留存 .pre-rollback.bak）".into(),
                ));
            }
            return Err(
                "基线标记原存在 Script.js 但缺少原文快照，已中止修改以保护用户脚本".into(),
            );
        } else if let Some(ref cur) = current_raw_opt {
            save_pre_rollback_bak(cur)?;
            if crate::preflight::is_custom_user_override_script(cur) {
                if let Some(neutralized) = neutralize_fd_guard_markers_in_custom_script(cur) {
                    crate::config::atomic_write_text_safe(
                        script_path,
                        &neutralized,
                        "无损剥离自定义 Script.js 中的规则块失败",
                    )?;
                    return Ok(Some(
                        "检测到你在 Script.js 中新增了自定义代码，已仅剥离本工具规则块并完整保留自定义脚本（已备份 .pre-rollback.bak）".into(),
                    ));
                }
            }
            crate::config::remove_file_safe(script_path).map_err(|e| {
                format!("移除本工具写入的 Script.js 失败（请确认未被占用后重试）: {e}")
            })?;
            return Ok(Some(
                "已移除本工具写入的 Script.js（已备份 .pre-rollback.bak）".into(),
            ));
        }
    } else if let Some(ref cur) = current_raw_opt {
        if cur.contains("Claude-Fixed") && !cur.contains(NEUTRALIZED_SCRIPT_TAG) {
            save_pre_rollback_bak(cur)?;
            if crate::preflight::is_custom_user_override_script(cur) {
                if let Some(neutralized) = neutralize_fd_guard_markers_in_custom_script(cur) {
                    crate::config::atomic_write_text_safe(
                        script_path,
                        &neutralized,
                        "无损剥离自定义 Script.js 中的规则块失败",
                    )?;
                    return Ok(Some(
                        "已无损剥离全局 Script.js 中的 Claude-Fixed 规则块并保留用户自定义代码"
                            .into(),
                    ));
                }
            }
            crate::config::remove_file_safe(script_path)
                .map_err(|e| format!("移除含 Claude-Fixed 的全局 Script.js 失败: {e}"))?;
            return Ok(Some(
                "已移除含 Claude-Fixed 的全局 Script.js（已备份 .pre-rollback.bak）".into(),
            ));
        }
    }
    Ok(None)
}

/// A4/A5：解析物理网卡 IPv6 基线采集命令输出（严格检查退出码，禁止非 0 退出码写入空网卡基线，并采集稳定 InterfaceGuid）。
pub(crate) fn parse_ipv6_baseline_output(
    exit_success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<Vec<AdapterIpv6State>, String> {
    if !exit_success {
        let detail = stderr.trim();
        let msg = if detail.is_empty() {
            "采集物理网卡 IPv6 基线失败（PowerShell 返回非 0 退出码），已中止系统修改".to_string()
        } else {
            format!("采集物理网卡 IPv6 基线失败（PowerShell 非 0 退出码: {detail}），已中止系统修改")
        };
        obs::fail("baseline_capture_failed", "sys_ipv6_adapters", &msg);
        return Err(msg);
    }

    let mut adapters = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('|').collect();
        if parts.len() < 3 {
            continue;
        }
        let Ok(idx) = parts[0].trim().parse::<u32>() else {
            continue;
        };
        let name = parts[1].trim().to_string();
        let enabled = parts[2].trim().eq_ignore_ascii_case("true");
        let guid = parts
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from);
        if !name.is_empty() && !crate::preflight::is_clash_tun_virtual_adapter(&name, "") {
            adapters.push(AdapterIpv6State {
                interface_index: idx,
                name,
                enabled,
                adapter_guid: guid,
            });
        }
    }
    if adapters.is_empty() {
        let msg =
            "未采集到任何有效物理网卡的 IPv6 绑定状态（防止写入空网卡基线），已中止系统修改"
                .to_string();
        obs::fail("baseline_capture_failed", "sys_ipv6_adapters", &msg);
        return Err(msg);
    }
    Ok(adapters)
}
