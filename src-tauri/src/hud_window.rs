//! 桌面悬浮窗（HUD）窗口样式与显隐辅助模块。
//!
//! Windows 上 Tauri v2 (`tao`) 的 `skipTaskbar: true` 仅在初始化时调用一次
//! `ITaskbarList::DeleteTab`，窗口本身仍保留 `WS_EX_APPWINDOW`。
//! 一旦发生隐藏后再显示、资源管理器刷新或系统休眠唤醒，任务栏会按 `WS_EX_APPWINDOW`
//! 重新登记该窗口。本模块通过 Win32 原生 `WS_EX_TOOLWINDOW` + 移除 `WS_EX_APPWINDOW`
//! 从根源阻止悬浮窗进入任务栏与 Alt+Tab 列表。

use crate::logger;
use tauri::WebviewWindow;

/// Win32 `WS_EX_TOOLWINDOW` 标志值（避免非 Windows 平台编译缺失常量）。
pub(crate) const WIN32_WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
/// Win32 `WS_EX_APPWINDOW` 标志值。
pub(crate) const WIN32_WS_EX_APPWINDOW: u32 = 0x0004_0000;

/// 纯函数：计算悬浮窗目标扩展样式（移除 `WS_EX_APPWINDOW`，置位 `WS_EX_TOOLWINDOW`）。
pub(crate) fn compute_hud_toolwindow_ex_style(current: u32) -> u32 {
    (current & !WIN32_WS_EX_APPWINDOW) | WIN32_WS_EX_TOOLWINDOW
}

/// 纯函数：判断当前扩展样式是否已满足“无任务栏工具窗”要求。
pub(crate) fn is_hud_toolwindow_ex_style(ex_style: u32) -> bool {
    (ex_style & WIN32_WS_EX_TOOLWINDOW) != 0 && (ex_style & WIN32_WS_EX_APPWINDOW) == 0
}

/// 为悬浮窗应用工具窗样式并隐藏任务栏入口（Windows 生效，其它平台回退至 `set_skip_taskbar`）。
pub(crate) fn apply_hud_toolwindow_style(hud: &WebviewWindow, caller: &str) {
    #[cfg(target_os = "windows")]
    apply_windows_toolwindow_style(hud, caller);

    crate::cmd_obs::swallow("hud_window", caller, "set_skip_taskbar", hud.set_skip_taskbar(true));
}

/// 安全显示悬浮窗：在 `show()` 前确保 `WS_EX_TOOLWINDOW` 生效，并在 `show()` 后复核防任务栏复活。
pub(crate) fn show_hud_window(hud: &WebviewWindow, caller: &str) {
    apply_hud_toolwindow_style(hud, caller);
    crate::cmd_obs::swallow("hud_window", caller, "show", hud.show());
    #[cfg(target_os = "windows")]
    verify_and_repair_after_show(hud, caller);
    crate::cmd_obs::swallow("hud_window", caller, "set_skip_taskbar_post_show", hud.set_skip_taskbar(true));
}

/// 启动定位完成后的统一显隐收口：窗口初始为 `visible: false`，定位及样式就绪后再按配置显示。
pub(crate) fn sync_hud_visibility_on_startup(hud: &WebviewWindow, show_hud: bool) {
    if show_hud {
        show_hud_window(hud, "position_hud_on_startup");
    } else {
        apply_hud_toolwindow_style(hud, "position_hud_on_startup");
        crate::cmd_obs::swallow("hud_window", "position_hud_on_startup", "hide", hud.hide());
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_toolwindow_style(hud: &WebviewWindow, caller: &str) {
    use windows_sys::Win32::Foundation::SetLastError;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetWindowLongW, SetWindowPos, GWL_EXSTYLE, SWP_FRAMECHANGED,
        SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };

    let hwnd = match hud.hwnd() {
        Ok(h) => h.0 as windows_sys::Win32::Foundation::HWND,
        Err(err) => {
            logger::log_failure(
                "hud_window",
                "apply_toolwindow_hwnd_missing",
                "not_ready",
                None,
                format!("获取悬浮窗 HWND 失败 (caller={caller}): {err}"),
                Some(serde_json::json!({ "caller": caller })),
            );
            return;
        }
    };

    // SAFETY: `hwnd` 来自有效 Tauri 窗口句柄，仅修改其 32 位 `GWL_EXSTYLE` 标志位并通知框架刷新。
    unsafe {
        let current = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        let target = compute_hud_toolwindow_ex_style(current);
        if target != current {
            SetLastError(0);
            let prev = SetWindowLongW(hwnd, GWL_EXSTYLE, target as i32);
            if prev == 0 {
                let last_err = windows_sys::Win32::Foundation::GetLastError();
                if last_err != 0 {
                    logger::log_failure(
                        "hud_window",
                        "set_toolwindow_style_failed",
                        "io_error",
                        None,
                        format!(
                            "设置悬浮窗 WS_EX_TOOLWINDOW 失败 (caller={caller}, err={last_err}, current=0x{current:X}, target=0x{target:X})"
                        ),
                        Some(serde_json::json!({
                            "caller": caller,
                            "win32Err": last_err,
                            "before": format!("0x{current:X}"),
                            "target": format!("0x{target:X}"),
                        })),
                    );
                    return;
                }
            }
            let swp_ok = SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
            if swp_ok == 0 {
                let last_err = windows_sys::Win32::Foundation::GetLastError();
                logger::log_failure(
                    "hud_window",
                    "set_toolwindow_frame_refresh_failed",
                    "io_error",
                    None,
                    format!("刷新悬浮窗样式帧失败 (caller={caller}, err={last_err})"),
                    Some(serde_json::json!({ "caller": caller, "win32Err": last_err })),
                );
            } else {
                logger::log_event(
                    "INFO",
                    "hud_window",
                    "toolwindow_style_applied",
                    None,
                    format!(
                        "悬浮窗已应用 WS_EX_TOOLWINDOW 隐藏任务栏样式 (caller={caller}, before=0x{current:X}, after=0x{target:X})"
                    ),
                    None,
                );
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn verify_and_repair_after_show(hud: &WebviewWindow, caller: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowLongW, GWL_EXSTYLE};

    let hwnd = match hud.hwnd() {
        Ok(h) => h.0 as windows_sys::Win32::Foundation::HWND,
        Err(err) => {
            logger::log_failure(
                "hud_window",
                "verify_post_show_hwnd_missing",
                "not_ready",
                None,
                format!("悬浮窗 show 后读取 HWND 失败 (caller={caller}): {err}"),
                Some(serde_json::json!({ "caller": caller })),
            );
            return;
        }
    };

    // SAFETY: 只读查询已存活窗口的扩展样式位掩码。
    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
    if !is_hud_toolwindow_ex_style(ex_style) {
        logger::log_event(
            "WARN",
            "hud_window",
            "toolwindow_style_reverted_after_show",
            None,
            format!(
                "检测到悬浮窗 show 后扩展样式漂移 (caller={caller}, ex_style=0x{ex_style:X})，立即重新应用 WS_EX_TOOLWINDOW"
            ),
            None,
        );
        apply_windows_toolwindow_style(hud, caller);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        compute_hud_toolwindow_ex_style, is_hud_toolwindow_ex_style, WIN32_WS_EX_APPWINDOW,
        WIN32_WS_EX_TOOLWINDOW,
    };

    #[test]
    fn strips_appwindow_and_sets_toolwindow_while_preserving_other_flags() {
        // 复现现网实测值：WS_EX_APPWINDOW(0x40000) | WS_EX_WINDOWEDGE(0x100) | WS_EX_ACCEPTFILES(0x10) | WS_EX_TOPMOST(0x8)
        let observed_live = 0x0004_0118;
        assert!(!is_hud_toolwindow_ex_style(observed_live));

        let updated = compute_hud_toolwindow_ex_style(observed_live);
        assert!(is_hud_toolwindow_ex_style(updated));
        assert_eq!(updated & WIN32_WS_EX_APPWINDOW, 0);
        assert_ne!(updated & WIN32_WS_EX_TOOLWINDOW, 0);
        // 保留原有 TOPMOST / ACCEPTFILES / WINDOWEDGE 等标志
        assert_eq!(updated & 0x0000_0118, 0x0000_0118);
    }

    #[test]
    fn compute_toolwindow_style_is_idempotent() {
        let once = compute_hud_toolwindow_ex_style(0x0004_0008);
        let twice = compute_hud_toolwindow_ex_style(once);
        assert_eq!(once, twice);
        assert!(is_hud_toolwindow_ex_style(twice));
    }

    #[test]
    fn style_predicate_rejects_mixed_tool_and_app_flags() {
        let mixed = WIN32_WS_EX_TOOLWINDOW | WIN32_WS_EX_APPWINDOW;
        assert!(!is_hud_toolwindow_ex_style(mixed));
        assert!(!is_hud_toolwindow_ex_style(0));
    }
}
