//! FD Claude Guard 免 UAC 启动器（开始菜单 / 桌面快捷方式入口）。
//!
//! 主程序 `fd-claude-guard.exe` 带 `requireAdministrator` 清单，直接双击必然先弹 UAC，
//! 即使已在运行也要先同意提权、再由新进程发现单实例后唤醒旧实例。本启动器以普通权限运行：
//! 1. 已有实例运行：直接触发主程序放开给交互用户的唤醒事件，零 UAC 唤出主控制台；
//! 2. 未运行：经 ShellExecute 拉起同目录主程序（此时才走正常 UAC 提权）。
//!
//! 仅 Windows GUI 子系统，无控制台窗口闪烁；不读写任何用户数据。
#![cfg_attr(windows, windows_subsystem = "windows")]

/// 与主程序 `engines::single_instance::WAKE_EVENT_NAME` 为同一跨进程契约（主程序单测双向锁死）
const WAKE_EVENT_NAME: &str = "Local\\FDClaudeGuard_WakeEvent_v1";
/// 同目录主程序文件名
const MAIN_EXE_NAME: &str = "fd-claude-guard.exe";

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

    pub fn run() {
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
