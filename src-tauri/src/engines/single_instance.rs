//! Windows 单实例互斥锁 + 跨进程唤醒事件（兼容开机仅显 HUD 懒创建主窗口模式，双击图标 100% 唤出主控制台）。
//!
//! 主程序带 `requireAdministrator` 清单，直接启动 exe 必然先弹 UAC。开始菜单 / 桌面快捷方式改指向
//! 免 UAC 启动器 `fd-launcher.exe`（见 `quota-bridge/src/bin/fd-launcher.rs`），它以普通权限打开本模块
//! 创建的唤醒事件即可唤出已运行实例。为此唤醒事件必须显式放开给交互用户（中完整性级别）触发，
//! 否则管理员进程创建的对象默认带高完整性标签，普通进程 `OpenEventW` 会被拒绝。

/// 唤醒事件名（与 `fd-launcher.rs` 的 `WAKE_EVENT_NAME` 为同一跨进程契约，单测双向锁死）
pub const WAKE_EVENT_NAME: &str = "Local\\FDClaudeGuard_WakeEvent_v1";
const MUTEX_NAME: &str = "Local\\FDClaudeGuard_SingleInstance_v1";
/// R2-P2-3：当主互斥锁被同会话非提权进程抢先预占时，管理员主进程自动切用的隔离高权互斥锁名
const MUTEX_ADMIN_FALLBACK_NAME: &str = "Local\\FDClaudeGuard_SingleInstance_Admin_v1";
const MAIN_WINDOW_TITLE: &str = "FD Claude 安全启动器 (FD Claude Guard)";

/// 单实例互斥锁安全描述符（仅 SYSTEM / Administrators 全权，禁止同会话低权进程打开或篡改）
pub const MUTEX_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";
/// 显式绑定 `O:BA` 属主版本（兼容 GPO `Nodefaultadminowner = 1`）
pub const MUTEX_SDDL_ADMIN_OWNER: &str = "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)";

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
pub struct SingleInstanceGuard {
    mutex_handle: windows_sys::Win32::Foundation::HANDLE,
    /// P2-03：命名互斥锁异常或双锁均被低权进程预占时的二次独占文件锁句柄（进程退出或崩溃由 OS 内核自动释放）
    _lock_file: Option<std::fs::File>,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.mutex_handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.mutex_handle);
            }
        }
    }
}

/// 尝试用指定 SDDL 创建命名互斥锁，并在 `LocalFree` 之前紧接捕获 Win32 `GetLastError()`
#[cfg(windows)]
fn try_create_mutex_with_sddl(
    name: &[u16],
    sddl_str: &str,
) -> (windows_sys::Win32::Foundation::HANDLE, u32) {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::CreateMutexW;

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
    let handle = unsafe { CreateMutexW(&sa, 0, name.as_ptr()) };
    let last_err = unsafe { GetLastError() };
    unsafe { LocalFree(sd as _) };
    (handle, last_err)
}

/// R2-P2-3：校验已打开的内核互斥锁句柄确由 `BUILTIN\Administrators` 或 `SYSTEM` 创建
#[cfg(windows)]
fn is_kernel_object_owned_by_admin_or_system(handle: windows_sys::Win32::Foundation::HANDLE) -> bool {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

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

#[cfg(windows)]
fn create_hardened_mutex(name: &str) -> (windows_sys::Win32::Foundation::HANDLE, u32) {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let w = wide(name);
    let (mut h, mut err) = try_create_mutex_with_sddl(&w, MUTEX_SDDL_ADMIN_OWNER);
    if h.is_null() {
        let (fb, fb_err) = try_create_mutex_with_sddl(&w, MUTEX_SDDL);
        h = fb;
        err = fb_err;
    }
    if h.is_null() {
        h = unsafe { CreateMutexW(null(), 0, w.as_ptr()) };
        err = unsafe { GetLastError() };
    }
    (h, err)
}

#[cfg(windows)]
fn notify_existing_instance() {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };
    unsafe {
        let ev_name = wide(WAKE_EVENT_NAME);
        let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr());
        if !ev.is_null() {
            SetEvent(ev); // 通知失败时主实例仍在运行，下方 FindWindowW 兜底唤出窗口，故不记
            CloseHandle(ev);
        } else {
            crate::killswitch::obs::failure("lifecycle", "wake_event_open_failed", "not_found", "", None, format!("OpenEventW 失败 win32_err={}，无法经事件唤醒已有实例", std::io::Error::last_os_error()));
        }
        let title = wide(MAIN_WINDOW_TITLE);
        let hwnd = FindWindowW(null(), title.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(windows)]
fn default_instance_lock_paths() -> (std::path::PathBuf, std::path::PathBuf) {
    let fallback = std::env::temp_dir()
        .join("FDClaudeGuard")
        .join("instance.lock");
    let primary = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(dirs::data_local_dir)
        .map(|base| base.join("FDClaudeGuard").join("instance.lock"))
        .unwrap_or_else(|| fallback.clone());
    (primary, fallback)
}

#[cfg(windows)]
enum ExclusiveFileLockResult {
    Acquired(std::fs::File),
    SharingConflict(i32),
    IoError(std::io::Error),
}

#[cfg(windows)]
fn try_open_exclusive_lock_file(lock_path: &std::path::Path) -> ExclusiveFileLockResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};

    if let Some(parent) = lock_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return ExclusiveFileLockResult::IoError(e);
        }
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(lock_path)
    {
        Ok(file) => ExclusiveFileLockResult::Acquired(file),
        Err(e) => {
            let raw = e.raw_os_error().unwrap_or(0);
            if matches!(raw as u32, ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION) {
                ExclusiveFileLockResult::SharingConflict(raw)
            } else {
                ExclusiveFileLockResult::IoError(e)
            }
        }
    }
}

/// P2-03：可注入锁文件路径的二次独占文件锁硬仲裁（Win32 `share_mode(0)` 内核文件句柄，进程退出/崩溃自动释放）
#[cfg(windows)]
fn acquire_fallback_file_lock_at(
    primary_path: &std::path::Path,
    temp_fallback_path: Option<&std::path::Path>,
    degrade_reason: &str,
    notify_on_conflict: bool,
) -> Option<SingleInstanceGuard> {
    let mut chosen_path = primary_path;
    let outcome = match try_open_exclusive_lock_file(primary_path) {
        ExclusiveFileLockResult::IoError(primary_err) => {
            if let Some(fb) = temp_fallback_path.filter(|p| *p != primary_path) {
                chosen_path = fb;
                try_open_exclusive_lock_file(fb)
            } else {
                ExclusiveFileLockResult::IoError(primary_err)
            }
        }
        other => other,
    };

    match outcome {
        ExclusiveFileLockResult::Acquired(file) => {
            crate::logger::log_event(
                "WARN",
                "lifecycle",
                "single_instance_file_lock_degraded",
                None,
                format!("单实例命名互斥锁降级({degrade_reason})，已通过独占文件锁二次仲裁放行唯一写实例"),
                Some(serde_json::json!({
                    "reason": degrade_reason,
                    "lock_path": chosen_path.to_string_lossy(),
                })),
            );
            Some(SingleInstanceGuard {
                mutex_handle: std::ptr::null_mut(),
                _lock_file: Some(file),
            })
        }
        ExclusiveFileLockResult::SharingConflict(raw_err) => {
            crate::logger::log_event(
                "WARN",
                "lifecycle",
                "single_instance_file_lock_conflict",
                None,
                format!("单实例降级独占文件锁检测到存活实例冲突(win32_err={raw_err}, reason={degrade_reason})，唤醒已有实例并退出"),
                Some(serde_json::json!({
                    "reason": degrade_reason,
                    "win32_err": raw_err,
                    "lock_path": chosen_path.to_string_lossy(),
                })),
            );
            if notify_on_conflict {
                notify_existing_instance();
            }
            None
        }
        ExclusiveFileLockResult::IoError(e) => {
            crate::killswitch::obs::failure(
                "lifecycle",
                "single_instance_file_lock_failed",
                "io_error",
                degrade_reason,
                None,
                format!("单实例降级独占文件锁打开失败({e})，Fail-Closed 拒绝多开写实例并尝试唤醒已有实例"),
            );
            if notify_on_conflict {
                notify_existing_instance();
            }
            None
        }
    }
}

#[cfg(windows)]
fn finalize_mutex_guard_with_file_lock_at(
    mutex_handle: windows_sys::Win32::Foundation::HANDLE,
    primary_path: &std::path::Path,
    temp_fallback_path: Option<&std::path::Path>,
    mutex_stage: &str,
    notify_on_conflict: bool,
) -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::CloseHandle;

    let mut chosen_path = primary_path;
    let outcome = match try_open_exclusive_lock_file(primary_path) {
        ExclusiveFileLockResult::IoError(primary_err) => {
            if let Some(fb) = temp_fallback_path.filter(|p| *p != primary_path) {
                chosen_path = fb;
                try_open_exclusive_lock_file(fb)
            } else {
                ExclusiveFileLockResult::IoError(primary_err)
            }
        }
        other => other,
    };

    match outcome {
        ExclusiveFileLockResult::Acquired(file) => Some(SingleInstanceGuard {
            mutex_handle,
            _lock_file: Some(file),
        }),
        ExclusiveFileLockResult::SharingConflict(raw_err) => {
            if !mutex_handle.is_null() {
                unsafe { CloseHandle(mutex_handle) };
            }
            crate::logger::log_event(
                "WARN",
                "lifecycle",
                "single_instance_file_lock_conflict",
                None,
                format!("已获取互斥锁({mutex_stage})但检测到降级态存活实例持有独占文件锁(win32_err={raw_err})，释放互斥锁并唤醒已有实例退出"),
                Some(serde_json::json!({
                    "reason": mutex_stage,
                    "win32_err": raw_err,
                    "lock_path": chosen_path.to_string_lossy(),
                })),
            );
            if notify_on_conflict {
                notify_existing_instance();
            }
            None
        }
        ExclusiveFileLockResult::IoError(e) => {
            crate::logger::log_event(
                "WARN",
                "lifecycle",
                "single_instance_file_lock_attach_skipped",
                None,
                format!("已持有内核单实例互斥锁({mutex_stage})，附加独占文件锁失败({e})，凭互斥锁继续放行"),
                Some(serde_json::json!({
                    "stage": mutex_stage,
                    "lock_path": chosen_path.to_string_lossy(),
                })),
            );
            Some(SingleInstanceGuard {
                mutex_handle,
                _lock_file: None,
            })
        }
    }
}

#[cfg(windows)]
fn finalize_mutex_guard_with_default_file_lock(
    mutex_handle: windows_sys::Win32::Foundation::HANDLE,
    mutex_stage: &str,
) -> Option<SingleInstanceGuard> {
    let (primary, fallback) = default_instance_lock_paths();
    finalize_mutex_guard_with_file_lock_at(mutex_handle, &primary, Some(&fallback), mutex_stage, true)
}

#[cfg(windows)]
fn acquire_default_fallback_file_lock(degrade_reason: &str) -> Option<SingleInstanceGuard> {
    let (primary, fallback) = default_instance_lock_paths();
    acquire_fallback_file_lock_at(&primary, Some(&fallback), degrade_reason, true)
}

/// 抢占单实例互斥锁（R2-P2-3 + P2-03：带高权 SDDL 并校验属主；双互斥锁异常或均被低权预占时走独占文件锁二次硬仲裁）；
/// 若确有合法实例运行，则通知其唤出主控制台并返回 `None`
#[cfg(windows)]
pub fn acquire() -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS};

    let (handle, last_err) = create_hardened_mutex(MUTEX_NAME);
    if handle.is_null() {
        crate::killswitch::obs::failure(
            "lifecycle",
            "single_instance_mutex_failed",
            "create_failed",
            "primary",
            None,
            format!("单实例互斥锁创建失败 win32_err={last_err}，转入独占文件锁二次硬仲裁"),
        );
        return acquire_default_fallback_file_lock("primary_mutex_create_failed");
    }
    if last_err == ERROR_ALREADY_EXISTS {
        let owner_is_admin = is_kernel_object_owned_by_admin_or_system(handle);
        let self_is_elevated = crate::rollback::is_current_process_elevated();
        unsafe { CloseHandle(handle) };
        if self_is_elevated && !owner_is_admin {
            crate::logger::log_warn(
                "lifecycle",
                "检测到单实例互斥锁被非管理员进程预占，已忽略伪造互斥锁并切换隔离高权互斥锁继续启动",
            );
            let (fb_handle, fb_err) = create_hardened_mutex(MUTEX_ADMIN_FALLBACK_NAME);
            if fb_handle.is_null() {
                crate::killswitch::obs::failure(
                    "lifecycle",
                    "single_instance_mutex_failed",
                    "create_failed",
                    "admin_fallback",
                    None,
                    format!("隔离高权互斥锁创建失败 win32_err={fb_err}，转入独占文件锁二次硬仲裁"),
                );
                return acquire_default_fallback_file_lock("admin_fallback_mutex_create_failed");
            }
            if fb_err == ERROR_ALREADY_EXISTS {
                let fb_admin = is_kernel_object_owned_by_admin_or_system(fb_handle);
                unsafe { CloseHandle(fb_handle) };
                if fb_admin {
                    notify_existing_instance();
                    return None;
                }
                return acquire_default_fallback_file_lock("both_mutexes_squatted_by_non_admin");
            }
            return finalize_mutex_guard_with_default_file_lock(fb_handle, "admin_fallback_mutex");
        }
        notify_existing_instance();
        return None;
    }
    finalize_mutex_guard_with_default_file_lock(handle, "primary_mutex")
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
        crate::killswitch::obs::failure("lifecycle", "wake_event_create_failed", "create_failed", "", None, format!("唤醒事件创建失败 win32_err={last_err}，唤醒监听将不可用"));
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
            // 具体原因（创建失败 / 疑似抢注）已在 create_wake_event_named 内留痕
            return;
        }
        let mut last_wake: Option<Instant> = None;
        loop {
            let rc = unsafe { WaitForSingleObject(ev, INFINITE) };
            if rc != WAIT_OBJECT_0 {
                crate::killswitch::obs::failure("lifecycle", "wake_listener_stopped", "wait_failed", "", None, format!("唤醒监听等待异常 rc={rc} win32_err={}，监听线程退出", std::io::Error::last_os_error()));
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
        // R2-P2-3：单实例互斥锁 SDDL 仅授权 SYSTEM 与 Administrators，禁止交互用户/普通用户访问
        assert!(MUTEX_SDDL.contains("(A;;GA;;;SY)(A;;GA;;;BA)"));
        assert!(!MUTEX_SDDL.contains("IU"));
        assert!(MUTEX_SDDL_ADMIN_OWNER.starts_with("O:BA"));
    }

    #[cfg(windows)]
    #[test]
    fn hardened_mutex_sddl_parses_and_checks_ownership() {
        use windows_sys::Win32::Foundation::CloseHandle;
        let name = format!("Local\\FDClaudeGuard_MutexSddl_test_{}", std::process::id());
        let (h, err) = create_hardened_mutex(&name);
        assert!(!h.is_null(), "创建加固单实例互斥锁必须成功 (err={err})");
        let _owned_by_admin = is_kernel_object_owned_by_admin_or_system(h);
        unsafe { CloseHandle(h) };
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

    #[cfg(windows)]
    #[test]
    fn p2_03_fallback_exclusive_file_lock_arbitrates_and_releases_on_drop() {
        let dir = tempfile::tempdir().expect("创建临时目录应成功");
        let lock_path = dir.path().join("FDClaudeGuard").join("instance.lock");

        // 1. 首次降级仲裁必须成功获取独占文件锁并落盘锁文件
        let first_guard = acquire_fallback_file_lock_at(
            &lock_path,
            None,
            "both_mutexes_squatted_by_non_admin",
            false,
        );
        assert!(first_guard.is_some(), "首个实例降级仲裁必须抢锁成功");
        assert!(lock_path.exists(), "独占锁文件应已创建");

        // 2. 持锁期间第二个实例降级抢同一锁文件，必须触发 ERROR_SHARING_VIOLATION 被拒（返回 None）
        let second_attempt = acquire_fallback_file_lock_at(
            &lock_path,
            None,
            "both_mutexes_squatted_by_non_admin",
            false,
        );
        assert!(
            second_attempt.is_none(),
            "持锁期间二次获取必须因 Win32 share_mode(0) 冲突返回 None，封死双实例并发写"
        );

        // 3. Drop 释放首个实例守卫后，新实例应能立即重新获取独占文件锁
        drop(first_guard);
        let reacquired = acquire_fallback_file_lock_at(
            &lock_path,
            None,
            "primary_mutex_create_failed",
            false,
        );
        assert!(reacquired.is_some(), "前序实例 Drop 释放句柄后重获文件锁必须成功");
    }

    #[cfg(windows)]
    #[test]
    fn p2_a_mutex_acquire_attaches_file_lock_and_rejects_when_degraded_instance_holds_lock() {
        use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;

        let dir = tempfile::tempdir().expect("创建临时目录应成功");
        let lock_path = dir.path().join("FDClaudeGuard").join("instance.lock");
        let mutex_name = format!(
            "Local\\FDClaudeGuard_P2A_SharedAnchor_test_{}",
            std::process::id()
        );

        // 1. 模拟实例 A 因前期低权预占走降级路径启动，仅持有 instance.lock（随后预占者退出，命名互斥锁空闲）
        let degraded_a = acquire_fallback_file_lock_at(
            &lock_path,
            None,
            "both_mutexes_squatted_by_non_admin",
            false,
        )
        .expect("降级实例 A 必须成功持有 instance.lock");

        // 2. 实例 B 启动新建命名互斥锁成功，但在放行前挂载检查 instance.lock 必须因 SharingConflict 拒绝并关闭互斥锁句柄
        let (h_b, err_b) = create_hardened_mutex(&mutex_name);
        assert!(!h_b.is_null() && err_b != ERROR_ALREADY_EXISTS);
        let guard_b = finalize_mutex_guard_with_file_lock_at(
            h_b,
            &lock_path,
            None,
            "primary_mutex",
            false,
        );
        assert!(
            guard_b.is_none(),
            "降级实例 A 存活持锁期间，实例 B 即使新建互斥锁成功也必须因 instance.lock 冲突拒绝多开"
        );

        // 验证 h_b 确已被 CloseHandle 释放（再次创建同名互斥锁不得报 ERROR_ALREADY_EXISTS）
        let (h_probe, err_probe) = create_hardened_mutex(&mutex_name);
        assert!(!h_probe.is_null());
        assert_ne!(
            err_probe, ERROR_ALREADY_EXISTS,
            "冲突退出时必须立即 CloseHandle 释放刚创建的互斥锁句柄，零句柄泄漏"
        );

        // 3. 实例 A 退出释放 instance.lock 后，持互斥锁的正常实例挂载 instance.lock 必须成功并双向互锁
        drop(degraded_a);
        let guard_c = finalize_mutex_guard_with_file_lock_at(
            h_probe,
            &lock_path,
            None,
            "primary_mutex",
            false,
        )
        .expect("降级实例退出后，正常互斥锁实例应成功挂载并同时持有 instance.lock");

        let degraded_d = acquire_fallback_file_lock_at(
            &lock_path,
            None,
            "primary_mutex_create_failed",
            false,
        );
        assert!(
            degraded_d.is_none(),
            "正常互斥锁实例同时持有 instance.lock 期间，后续降级路径实例同样不得逃逸多开"
        );
        drop(guard_c);
    }
}
