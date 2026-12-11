//! Windows 单实例互斥锁 + 跨进程唤醒事件（兼容开机仅显 HUD 懒创建主窗口模式，双击图标 100% 唤出主控制台）。
//!
//! 主程序带 `requireAdministrator` 清单，直接启动 exe 必然先弹 UAC。开始菜单 / 桌面快捷方式改指向
//! 免 UAC 启动器 `fd-launcher.exe`（见 `quota-bridge/src/bin/fd-launcher.rs`），它以普通权限打开本模块
//! 创建的唤醒事件即可唤出已运行实例。为此唤醒事件必须显式放开给交互用户（中完整性级别）触发，
//! 否则管理员进程创建的对象默认带高完整性标签，普通进程 `OpenEventW` 会被拒绝。

/// 唤醒事件名（与 `fd-launcher.rs` 的 `WAKE_EVENT_NAME` 为同一跨进程契约，单测双向锁死）
pub const WAKE_EVENT_NAME: &str = "Local\\FDClaudeGuard_WakeEvent_v1";
const MUTEX_NAME: &str = "Local\\FDClaudeGuard_SingleInstance_v1";
const MAIN_WINDOW_TITLE: &str = "FD Claude 安全启动器 (FD Claude Guard)";

/// 唤醒事件安全描述符：SYSTEM / 管理员全权，交互用户仅 `EVENT_MODIFY_STATE | SYNCHRONIZE`，
/// 完整性标签降为 Medium（No-Write-Up），允许普通权限启动器 SetEvent，低完整性沙箱进程仍被拒绝。
pub const WAKE_EVENT_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;IU)S:(ML;;NW;;;ME)";

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub struct SingleInstanceGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// 抢占单实例互斥锁；若已有实例运行，则通知其唤出主控制台并返回 `None`
#[cfg(windows)]
pub fn acquire() -> Option<SingleInstanceGuard> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::{CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let name = wide(MUTEX_NAME);
    let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Some(SingleInstanceGuard(std::ptr::null_mut()));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
            // 优先通过命名事件通知已运行实例（即使主窗口尚未创建、仅显 HUD 也能即时拉起主控制台）
            let ev_name = wide(WAKE_EVENT_NAME);
            let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr());
            if !ev.is_null() {
                SetEvent(ev);
                CloseHandle(ev);
            }
            // 同时兜底尝试置前已创建的主窗口
            let title = wide(MAIN_WINDOW_TITLE);
            let hwnd = FindWindowW(null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

/// 以放开给交互用户的安全描述符创建唤醒事件；SDDL 解析失败时回退默认安全属性（仅失去免 UAC 唤醒能力，不影响主流程）
#[cfg(windows)]
fn create_wake_event() -> windows_sys::Win32::Foundation::HANDLE {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::CreateEventW;

    let ev_name = wide(WAKE_EVENT_NAME);
    let sddl = wide(WAKE_EVENT_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } != 0;
    if !converted || sd.is_null() {
        crate::logger::log_warn("lifecycle", "唤醒事件安全描述符解析失败，回退默认 ACL（开始菜单启动器将退化为 UAC 拉起）");
        return unsafe { CreateEventW(null(), 0, 0, ev_name.as_ptr()) };
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let ev = unsafe { CreateEventW(&sa, 0, 0, ev_name.as_ptr()) };
    unsafe {
        LocalFree(sd as _);
    }
    if ev.is_null() {
        return unsafe { CreateEventW(null(), 0, 0, ev_name.as_ptr()) };
    }
    ev
}

/// 主实例启动后台轻量唤醒监听线程：收到副实例 / 免 UAC 启动器发来的命名事件后回调 `on_wake`
#[cfg(windows)]
pub fn spawn_wake_listener<F: Fn() + Send + 'static>(on_wake: F) {
    std::thread::spawn(move || {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};

        let ev = create_wake_event();
        if ev.is_null() {
            return;
        }
        loop {
            let rc = unsafe { WaitForSingleObject(ev, INFINITE) };
            if rc != WAIT_OBJECT_0 {
                break;
            }
            on_wake();
        }
    });
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(not(windows))]
pub fn acquire() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

#[cfg(not(windows))]
pub fn spawn_wake_listener<F: Fn() + Send + 'static>(_on_wake: F) {}

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCHER_SRC: &str = include_str!("../../quota-bridge/src/bin/fd-launcher.rs");

    #[test]
    fn launcher_shares_wake_event_and_main_exe_contract() {
        let ev_literal = format!("\"{}\"", WAKE_EVENT_NAME.replace('\\', "\\\\"));
        assert!(
            LAUNCHER_SRC.contains(&ev_literal),
            "fd-launcher.rs 的唤醒事件名必须与主程序 {WAKE_EVENT_NAME} 完全一致"
        );
        assert!(LAUNCHER_SRC.contains("\"fd-claude-guard.exe\""));
    }

    #[test]
    fn wake_event_sddl_grants_only_signal_rights_to_interactive_users() {
        // 0x00100002 = SYNCHRONIZE | EVENT_MODIFY_STATE，绝不给交互用户 GA/WRITE_DAC
        assert!(WAKE_EVENT_SDDL.contains("(A;;0x00100002;;;IU)"));
        assert!(!WAKE_EVENT_SDDL.contains("GA;;;IU"));
        assert!(WAKE_EVENT_SDDL.contains("S:(ML;;NW;;;ME)"));
    }

    #[cfg(windows)]
    #[test]
    fn wake_event_sddl_is_accepted_by_windows_and_openable_for_signal() {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows_sys::Win32::System::Threading::{
            CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
        };

        let sddl = wide(WAKE_EVENT_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        assert_ne!(ok, 0, "SDDL 必须能被 Windows 解析");
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = wide(&format!("Local\\FDClaudeGuard_WakeEvent_test_{}", std::process::id()));
        let ev = unsafe { CreateEventW(&sa, 0, 0, name.as_ptr()) };
        unsafe { LocalFree(sd as _) };
        assert!(!ev.is_null());
        let opened = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
        assert!(!opened.is_null(), "交互用户必须能以 EVENT_MODIFY_STATE 打开唤醒事件");
        unsafe {
            assert_ne!(SetEvent(opened), 0);
            assert_eq!(WaitForSingleObject(ev, 0), 0);
            CloseHandle(opened);
            CloseHandle(ev);
        }
    }
}
