//! FD Claude Guard 免 UAC 启动器（开始菜单 / 桌面快捷方式入口）。
//!
//! 主程序 `fd-claude-guard.exe` 带 `requireAdministrator` 清单，直接双击必然先弹 UAC，
//! 即使已在运行也要先同意提权、再由新进程发现单实例后唤醒旧实例。本启动器以普通权限运行：
//! 1. 已有实例运行：直接触发主程序放开给交互用户的唤醒事件，零 UAC 唤出主控制台；
//! 2. 未运行：经 ShellExecute 拉起同目录主程序（此时才走正常 UAC 提权）。
//!
//! 仅 Windows GUI 子系统，无控制台窗口闪烁；仅清理本产品旧版 currentUser 安装残留的固定文件
//! （见 `cleanup_legacy_leftovers`：固定文件名白名单、非递归、重解析点跳过、失败静默），不读写其他用户数据。
#![cfg_attr(windows, windows_subsystem = "windows")]

/// 与主程序 `engines::single_instance::WAKE_EVENT_NAME` 为同一跨进程契约（主程序单测双向锁死）
const WAKE_EVENT_NAME: &str = "Local\\FDClaudeGuard_WakeEvent_v1";
/// 同目录主程序文件名
const MAIN_EXE_NAME: &str = "fd-claude-guard.exe";
/// 旧版 currentUser 安装目录名（%LOCALAPPDATA% 下）与开始菜单子目录名
const LEGACY_DIR_NAME: &str = "FD Claude Guard";
/// 旧版开始菜单子目录内唯一允许删除的快捷方式文件名
const LEGACY_LNK_NAME: &str = "FD Claude Guard.lnk";
/// 旧版 %LOCALAPPDATA%\FD Claude Guard 下允许删除的固定文件名白名单（绝不通配、绝不递归）
const LEGACY_EXE_NAMES: [&str; 4] = [
    "fd-claude-guard.exe",
    "fd-quota-bridge.exe",
    "fd-launcher.exe",
    "uninstall.exe",
];

/// 纯判定：文件名是否在旧版残留白名单内（大小写不敏感，必须整名相等，不含任何路径分隔符）
#[cfg_attr(not(windows), allow(dead_code))]
fn is_legacy_exe_name(name: &str) -> bool {
    LEGACY_EXE_NAMES.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// 纯判定：Claude Code `settings.json` 文本是否仍引用旧版目录下的 `fd-quota-bridge.exe`
/// （JSON 转义反斜杠与正斜杠统一后大小写不敏感比较）；引用中则保留该文件，避免状态栏命令失效
#[cfg_attr(not(windows), allow(dead_code))]
fn settings_references_legacy_bridge(settings_text: &str, legacy_dir: &str) -> bool {
    let norm = |s: &str| s.replace("\\\\", "\\").replace('/', "\\").to_lowercase();
    let needle = format!("{}\\fd-quota-bridge.exe", normalize_dir_for_compare(legacy_dir));
    !legacy_dir.trim().is_empty() && norm(settings_text).contains(&needle)
}

/// 路径规范化用于比较：去 `\\?\` 前缀、统一反斜杠、去尾部分隔符、转小写
#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_dir_for_compare(p: &str) -> String {
    let t = p.strip_prefix("\\\\?\\").unwrap_or(p);
    let t = t.replace('/', "\\");
    t.trim_end_matches('\\').to_lowercase()
}

/// 纯判定：启动器自身所在目录即旧版目录时（说明旧版 currentUser 安装正在运行）必须整体跳过清理
#[cfg_attr(not(windows), allow(dead_code))]
fn should_skip_cleanup(self_dir: &str, legacy_dir: &str) -> bool {
    let a = normalize_dir_for_compare(self_dir);
    let b = normalize_dir_for_compare(legacy_dir);
    a.is_empty() || b.is_empty() || a == b
}

fn main() {
    #[cfg(windows)]
    win::run();
}

#[cfg(windows)]
mod win {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, ASFW_ANY, SW_SHOWNORMAL,
    };

    const READ_CONTROL: u32 = 0x0002_0000;

    fn wide_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// 校验已打开的命名内核对象确由 Administrators 或 SYSTEM 创建，防同会话普通进程抢注同名假事件瘫痪启动器
    fn is_admin_or_system_owned(handle: HANDLE) -> bool {
        let mut owner_sid: PSID = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 || owner_sid.is_null() {
            if !sd.is_null() {
                unsafe { LocalFree(sd as _) };
            }
            return false;
        }
        let trusted = unsafe {
            IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0
        };
        if !sd.is_null() {
            unsafe { LocalFree(sd as _) };
        }
        trusted
    }

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    /// 目录存在、确为目录且不是重解析点（Junction / 符号链接）
    fn is_plain_dir(p: &Path) -> bool {
        use std::os::windows::fs::MetadataExt;
        match std::fs::symlink_metadata(p) {
            Ok(m) => m.is_dir() && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            Err(_) => false,
        }
    }

    /// 一次性旧版残留清理（普通用户权限）：仅删除旧版 currentUser 安装遗留的固定文件，
    /// 管理员安装器因 TOCTOU 风险不再触碰这些用户可写目录。全部失败静默忽略；只做少量文件系统调用。
    /// - 严格固定文件名白名单、非递归（remove_file + 非递归 remove_dir，目录非空时 remove_dir 自然失败）
    /// - 目录本身为重解析点则整体跳过；自身位于旧版目录（旧版在运行）则整体跳过
    fn cleanup_legacy_leftovers() {
        let self_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let legacy_dir = dirs::data_local_dir().map(|d| d.join(super::LEGACY_DIR_NAME));
        if let (Some(sd), Some(ld)) = (self_dir.as_ref(), legacy_dir.as_ref()) {
            if super::should_skip_cleanup(&sd.to_string_lossy(), &ld.to_string_lossy()) {
                return;
            }
        } else {
            // 无法确认自身位置时宁可不清理
            return;
        }

        // 1) 旧版开始菜单子目录内的快捷方式（可能指向旧版 exe）
        if let Some(sm_dir) = dirs::data_dir().map(|d| {
            d.join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join(super::LEGACY_DIR_NAME)
        }) {
            if is_plain_dir(&sm_dir) {
                let _ = std::fs::remove_file(sm_dir.join(super::LEGACY_LNK_NAME));
                let _ = std::fs::remove_dir(&sm_dir);
            }
        }

        // 2) 旧版 %LOCALAPPDATA%\FD Claude Guard 下固定文件名 exe（F9 起安装器不再删除）
        if let Some(ld) = legacy_dir {
            if is_plain_dir(&ld) {
                // 旧版 statusLine 仍指向旧桥接器时保留它（读取失败按“仍引用”保守处理）
                let keep_bridge = dirs::home_dir()
                    .map(|h| h.join(".claude").join("settings.json"))
                    .filter(|p| p.is_file())
                    .map(|p| {
                        std::fs::read_to_string(&p).map_or(true, |t| {
                            super::settings_references_legacy_bridge(&t, &ld.to_string_lossy())
                        })
                    })
                    .unwrap_or(false);
                for name in super::LEGACY_EXE_NAMES {
                    debug_assert!(super::is_legacy_exe_name(name));
                    if keep_bridge && name.eq_ignore_ascii_case("fd-quota-bridge.exe") {
                        continue;
                    }
                    let _ = std::fs::remove_file(ld.join(name));
                }
                let _ = std::fs::remove_dir(&ld);
            }
        }
    }

    pub fn run() {
        cleanup_legacy_leftovers();
        // 本进程由用户点击启动、持有前台权，先转授给任意进程，确保被唤醒的主程序能把控制台置前
        unsafe {
            AllowSetForegroundWindow(ASFW_ANY);
        }
        if signal_running_instance() {
            return;
        }
        launch_main_exe();
    }

    /// 打开已运行主程序的唤醒事件、验明管理员/SYSTEM 属主并置位；未运行或遇非提权抢注假事件时返回 false
    fn signal_running_instance() -> bool {
        let name = wide_str(super::WAKE_EVENT_NAME);
        unsafe {
            let ev = OpenEventW(EVENT_MODIFY_STATE | READ_CONTROL, 0, name.as_ptr());
            if ev.is_null() {
                return false;
            }
            if !is_admin_or_system_owned(ev) {
                CloseHandle(ev);
                return false;
            }
            let ok = SetEvent(ev) != 0;
            CloseHandle(ev);
            ok
        }
    }

    /// 经 ShellExecute 拉起同目录主程序（requireAdministrator 清单由系统自动走 UAC；
    /// 若主程序已在运行但唤醒事件不可用，提权后的新进程会经单实例互斥锁唤醒旧实例并自行退出）
    fn launch_main_exe() {
        let Some(dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        else {
            return;
        };
        let main_exe = dir.join(super::MAIN_EXE_NAME);
        if !main_exe.is_file() {
            return;
        }
        let verb = wide_str("open");
        let file = wide_path(&main_exe);
        let cwd = wide_path(&dir);
        unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                null(),
                cwd.as_ptr(),
                SW_SHOWNORMAL,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_legacy_bridge_when_statusline_still_references_it() {
        let legacy = "C:\\Users\\u\\AppData\\Local\\FD Claude Guard";
        let escaped = r#"{"statusLine":{"command":"\"C:\\Users\\u\\AppData\\Local\\FD Claude Guard\\fd-quota-bridge.exe\""}}"#;
        let forward = r#"{"statusLine":{"command":"c:/users/u/appdata/local/fd claude guard/fd-quota-bridge.exe"}}"#;
        let program_files = r#"{"statusLine":{"command":"C:\\Program Files\\FD Claude Guard\\fd-quota-bridge.exe"}}"#;
        assert!(settings_references_legacy_bridge(escaped, legacy));
        assert!(settings_references_legacy_bridge(forward, legacy));
        assert!(!settings_references_legacy_bridge(program_files, legacy));
        assert!(!settings_references_legacy_bridge("{}", legacy));
        assert!(!settings_references_legacy_bridge(escaped, ""));
    }

    #[test]
    fn legacy_exe_whitelist_is_exact_and_case_insensitive() {
        for n in ["fd-claude-guard.exe", "FD-Quota-Bridge.EXE", "fd-launcher.exe", "uninstall.exe"] {
            assert!(is_legacy_exe_name(n), "{n}");
        }
        for n in [
            "",
            "evil.exe",
            "fd-claude-guard.exe.bak",
            "..\\fd-launcher.exe",
            "sub\\uninstall.exe",
            "a/uninstall.exe",
            "*.exe",
            "FD Claude Guard.lnk",
        ] {
            assert!(!is_legacy_exe_name(n), "{n}");
        }
    }

    #[test]
    fn skip_when_self_dir_is_legacy_dir() {
        let legacy = "C:\\Users\\u\\AppData\\Local\\FD Claude Guard";
        assert!(should_skip_cleanup(legacy, legacy));
        assert!(should_skip_cleanup("c:/users/U/appdata/local/fd claude guard/", legacy));
        assert!(should_skip_cleanup("\\\\?\\C:\\Users\\u\\AppData\\Local\\FD Claude Guard\\", legacy));
    }

    #[test]
    fn no_skip_for_program_files_or_empty_inputs_fail_closed() {
        let legacy = "C:\\Users\\u\\AppData\\Local\\FD Claude Guard";
        assert!(!should_skip_cleanup("C:\\Program Files\\FD Claude Guard", legacy));
        assert!(!should_skip_cleanup("C:\\Users\\u\\AppData\\Local\\FD Claude Guard2", legacy));
        assert!(should_skip_cleanup("", legacy));
        assert!(should_skip_cleanup(legacy, ""));
    }
}
