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

/// 唤醒事件安全描述符：SYSTEM / 管理员全权，交互用户仅 `READ_CONTROL | SYNCHRONIZE | EVENT_MODIFY_STATE` (0x00120002)，
/// 允许普通权限启动器验证管理员属主并 SetEvent；完整性标签降为 Medium（No-Write-Up），低完整性沙箱仍被拒绝。
pub const WAKE_EVENT_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120002;;;IU)S:(ML;;NW;;;ME)";
/// 显式绑定 `O:BA`（BUILTIN\Administrators 属主）版本，兼容开启 GPO `Nodefaultadminowner = 1` 的企业域终端
pub const WAKE_EVENT_SDDL_ADMIN_OWNER: &str =
    "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120002;;;IU)S:(ML;;NW;;;ME)";

/// 唤醒回调最小节流间隔（防同会话恶意进程高频 SetEvent 洪水轰炸 GUI 线程）
pub const WAKE_CALLBACK_MIN_INTERVAL_MS: u64 = 400;

/// 纯函数：计算若处于节流冷却窗内还需休眠的毫秒数；不在冷却窗内返回 `None`
pub fn wake_throttle_remaining_ms(elapsed_ms: Option<u128>) -> Option<u64> {
    elapsed_ms.and_then(|ms| {
        let min = WAKE_CALLBACK_MIN_INTERVAL_MS as u128;
        if ms < min {
            Some((min - ms) as u64)
        } else {
            None
        }
    })
}

/// 纯函数：判断距上次唤醒是否仍处于节流冷却窗内
pub fn should_throttle_wake(elapsed_ms: Option<u128>) -> bool {
    wake_throttle_remaining_ms(elapsed_ms).is_some()
}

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

/// 尝试用指定 SDDL 创建命名事件，并在 `LocalFree` 之前紧接捕获 Win32 `GetLastError()`（严守 LastError 契约）
#[cfg(windows)]
fn try_create_event_with_sddl(
    ev_name: &[u16],
    sddl_str: &str,
) -> (windows_sys::Win32::Foundation::HANDLE, u32) {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::CreateEventW;

    let sddl = wide(sddl_str);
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
        return (null_mut(), unsafe { GetLastError() });
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let handle = unsafe { CreateEventW(&sa, 0, 0, ev_name.as_ptr()) };
    let last_err = unsafe { GetLastError() };
    unsafe { LocalFree(sd as _) };
    (handle, last_err)
}

/// 以放开给交互用户的安全描述符创建唤醒事件（优先显式 `O:BA` 兼容 GPO `Nodefaultadminowner=1`，非提权测试态回退无 `O:`）；
/// 若同名事件已存在（可能被同会话普通进程以 Manual-Reset 抢注），严格拒绝复用并关闭句柄（彻底阻断死循环 DoS）。
#[cfg(windows)]
fn create_wake_event_named(name: &str) -> windows_sys::Win32::Foundation::HANDLE {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateEventW;

    let ev_name = wide(name);
    let (mut ev, mut last_err) = try_create_event_with_sddl(&ev_name, WAKE_EVENT_SDDL_ADMIN_OWNER);
    if ev.is_null() {
        let (fallback_ev, fallback_err) = try_create_event_with_sddl(&ev_name, WAKE_EVENT_SDDL);
        ev = fallback_ev;
        last_err = fallback_err;
    }
    if ev.is_null() {
        crate::logger::log_warn(
            "lifecycle",
            "唤醒事件安全描述符创建失败，回退默认 ACL（开始菜单启动器将退化为 UAC 拉起）",
        );
        ev = unsafe { CreateEventW(null(), 0, 0, ev_name.as_ptr()) };
        last_err = unsafe { GetLastError() };
    }
    if ev.is_null() {
        return null_mut();
    }
    if last_err == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(ev) };
        crate::logger::log_warn(
            "lifecycle",
            "检测到唤醒事件名已被预创建（疑似抢注），拒绝复用并关闭唤醒监听以防死循环 DoS",
        );
        return null_mut();
    }
    ev
}

/// 主实例启动后台轻量唤醒监听线程：收到副实例 / 免 UAC 启动器发来的命名事件后按最小节流间隔回调 `on_wake`（含休眠退避防洪水占满单核）
#[cfg(windows)]
pub fn spawn_wake_listener<F: Fn() + Send + 'static>(on_wake: F) {
    std::thread::spawn(move || {
        use std::time::{Duration, Instant};
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};

        let ev = create_wake_event_named(WAKE_EVENT_NAME);
        if ev.is_null() {
            return;
        }
        let mut last_wake: Option<Instant> = None;
        loop {
            let rc = unsafe { WaitForSingleObject(ev, INFINITE) };
            if rc != WAIT_OBJECT_0 {
                break;
            }
            if let Some(rem_ms) = wake_throttle_remaining_ms(last_wake.map(|t| t.elapsed().as_millis())) {
                std::thread::sleep(Duration::from_millis(rem_ms.clamp(20, WAKE_CALLBACK_MIN_INTERVAL_MS)));
                continue;
            }
            last_wake = Some(Instant::now());
            on_wake();
        }
        unsafe { CloseHandle(ev) };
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
    fn wake_event_sddl_grants_only_signal_and_read_control_to_interactive_users() {
        // 0x00120002 = READ_CONTROL | SYNCHRONIZE | EVENT_MODIFY_STATE，绝不给交互用户 GA/WD/WO
        assert!(WAKE_EVENT_SDDL.contains("(A;;0x00120002;;;IU)"));
        assert!(!WAKE_EVENT_SDDL.contains("GA;;;IU"));
        assert!(!WAKE_EVENT_SDDL.contains("WD;;;IU"));
        assert!(!WAKE_EVENT_SDDL.contains("WO;;;IU"));
        assert!(WAKE_EVENT_SDDL.contains("S:(ML;;NW;;;ME)"));
        assert!(WAKE_EVENT_SDDL_ADMIN_OWNER.starts_with("O:BA"));
        assert!(WAKE_EVENT_SDDL_ADMIN_OWNER.ends_with(WAKE_EVENT_SDDL));
        assert!(LAUNCHER_SRC.contains("GetSecurityInfo"));
        assert!(LAUNCHER_SRC.contains("WinBuiltinAdministratorsSid"));
    }

    #[test]
    fn wake_throttle_blocks_flood_within_window() {
        assert!(!should_throttle_wake(None));
        assert!(should_throttle_wake(Some(0)));
        assert_eq!(wake_throttle_remaining_ms(Some(100)), Some(WAKE_CALLBACK_MIN_INTERVAL_MS - 100));
        assert!(should_throttle_wake(Some(WAKE_CALLBACK_MIN_INTERVAL_MS as u128 - 1)));
        assert!(!should_throttle_wake(Some(WAKE_CALLBACK_MIN_INTERVAL_MS as u128)));
        assert_eq!(wake_throttle_remaining_ms(Some(WAKE_CALLBACK_MIN_INTERVAL_MS as u128)), None);
    }

    #[cfg(windows)]
    #[test]
    fn wake_event_rejects_pre_squatted_manual_reset_event() {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::CreateEventW;

        let name = format!("Local\\FDClaudeGuard_WakeSquat_test_{}", std::process::id());
        let w = wide(&name);
        let squatted = unsafe { CreateEventW(null(), 1, 1, w.as_ptr()) };
        assert!(!squatted.is_null());
        // 同名事件已被预创建时，create_wake_event_named 必须拒绝复用并返回 null，防死循环 DoS
        let ev = create_wake_event_named(&name);
        assert!(ev.is_null(), "检测到 ERROR_ALREADY_EXISTS 必须拒绝复用抢注事件");
        unsafe { CloseHandle(squatted) };

        // 释放后正常创建应当成功
        let fresh = create_wake_event_named(&name);
        assert!(!fresh.is_null());
        unsafe { CloseHandle(fresh) };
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
