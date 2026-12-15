use crate::logger;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// 每次拦截 Claude 后台复活进程后自动顺延盯防时长（秒）
pub const KILL_HOLD_RESPAWN_EXTEND_SECS: u64 = 15;
/// Kill-Hold 高频轮询间隔（毫秒）
pub const KILL_HOLD_POLL_INTERVAL_MS: u64 = 250;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeProcessInfo {
    pub pid: u32,
    pub name: String,
    pub mem_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillReport {
    pub before_count: u32,
    pub after_count: u32,
    pub telemetry_cleared_bytes: u64,
    pub message: String,
    pub kill_hold_active: bool,
    pub kill_hold_remaining_secs: u32,
}

/// Kill-Hold 防复活持续盯防锁的对外快照
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KillHoldSnapshot {
    pub active: bool,
    pub remaining_secs: u32,
    pub blocked_count: u32,
    pub tx_locked: bool,
    pub reason: String,
}

/// Kill-Hold 防复活持续盯防锁状态机（线程安全由外层 RwLock 保护）
#[derive(Debug, Default)]
pub struct KillHoldController {
    deadline: Option<Instant>,
    tx_lock_count: u32,
    blocked_count: u32,
    reason: String,
}

impl KillHoldController {
    /// 启动或续期持续盯防锁（若已有更长剩余时间则保留更长者）
    pub fn start_hold(&mut self, duration_secs: u32, reason: impl Into<String>, now: Instant) {
        let dur = Duration::from_secs(duration_secs.max(5) as u64);
        let target = now + dur;
        let was_active = self.is_active_at(now);
        if !was_active {
            self.blocked_count = 0;
        }
        self.deadline = Some(match self.deadline {
            Some(existing) if existing > target => existing,
            _ => target,
        });
        self.reason = reason.into();
    }

    /// 事务级锁定（备份清理 / 快照还原 / 切节点 / 熔断未解除期间保持全程盯防）
    pub fn acquire_tx_lock(&mut self, reason: impl Into<String>, now: Instant) {
        if !self.is_active_at(now) {
            self.blocked_count = 0;
        }
        self.tx_lock_count = self.tx_lock_count.saturating_add(1);
        self.reason = reason.into();
    }

    /// 释放一次事务级锁定，并可选衔接进入持续盯防倒计时
    pub fn release_tx_lock(&mut self, post_hold_secs: Option<u32>, now: Instant) {
        self.tx_lock_count = self.tx_lock_count.saturating_sub(1);
        if let Some(secs) = post_hold_secs {
            if secs > 0 {
                let target = now + Duration::from_secs(secs as u64);
                self.deadline = Some(match self.deadline {
                    Some(existing) if existing > target => existing,
                    _ => target,
                });
            }
        }
    }

    /// 命中复活进程冒头并强杀后调用：累计拦截次数并顺延 +15s
    pub fn record_respawn_blocked(&mut self, killed: u32, now: Instant) {
        let delta = killed.max(1);
        self.blocked_count = self.blocked_count.saturating_add(delta);
        let base = match self.deadline {
            Some(existing) if existing > now => existing,
            _ => now,
        };
        self.deadline = Some(base + Duration::from_secs(KILL_HOLD_RESPAWN_EXTEND_SECS));
    }

    /// 熔断事务锁期间命中复活进程并强杀后调用：仅累计拦截次数，不叠加额外倒计时
    pub fn record_tx_respawn_blocked(&mut self, killed: u32) {
        let delta = killed.max(1);
        self.blocked_count = self.blocked_count.saturating_add(delta);
    }

    /// 优雅释放锁（手动解除或点击「安全启动 Claude」前调用）
    pub fn release(&mut self) {
        self.deadline = None;
        self.tx_lock_count = 0;
        self.blocked_count = 0;
        self.reason.clear();
    }

    /// 判定在给定时刻锁是否处于激活态（若仅倒计时且已过期则自动清理）
    pub fn is_active_at(&self, now: Instant) -> bool {
        if self.tx_lock_count > 0 {
            return true;
        }
        matches!(self.deadline, Some(d) if d > now)
    }

    /// 获取当前快照，并在倒计时自然到期后自动归零复位
    pub fn snapshot_and_sweep(&mut self, now: Instant) -> KillHoldSnapshot {
        if self.tx_lock_count == 0 {
            if let Some(d) = self.deadline {
                if d <= now {
                    self.deadline = None;
                    self.blocked_count = 0;
                    self.reason.clear();
                }
            }
        }
        let active = self.is_active_at(now);
        let remaining_secs = match self.deadline {
            Some(d) if d > now => {
                let ms = d.duration_since(now).as_millis();
                ms.div_ceil(1000) as u32
            }
            _ => 0,
        };
        KillHoldSnapshot {
            active,
            remaining_secs,
            blocked_count: self.blocked_count,
            tx_locked: self.tx_lock_count > 0,
            reason: self.reason.clone(),
        }
    }
}

/// 判断进程名是否属于 Claude 关联主程序（刻意不含 `cowork-svc.exe` 系统服务与易重名的 `cli-spawn-host.exe`）
pub fn is_primary_claude_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "claude.exe" | "claude-code.exe" | "claude-code" | "claude_desktop.exe"
    )
}

/// 判断进程名是否属于可能承载 npm/bun 版 `@anthropic-ai/claude-code` 的脚本解释器
pub fn is_cli_script_interpreter_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "node.exe" | "node" | "bun.exe" | "bun")
}

/// 按 Win32 `CommandLineToArgvW` 反斜杠与引号规则拆分 Token（精确提取 node/bun 主入口脚本参数，忽略后续用户 Prompt 参数）
fn split_win32_cmdline_tokens(cmdline: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = cmdline.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let mut bs_count = 1usize;
            while chars.peek() == Some(&'\\') {
                let _ = chars.next();
                bs_count += 1;
            }
            if chars.peek() == Some(&'"') {
                let _ = chars.next();
                for _ in 0..(bs_count / 2) {
                    cur.push('\\');
                }
                if bs_count.is_multiple_of(2) {
                    in_quotes = !in_quotes;
                } else {
                    cur.push('"');
                }
            } else {
                for _ in 0..bs_count {
                    cur.push('\\');
                }
            }
        } else if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// 纯函数：精确识别 `node.exe` / `bun.exe` 命令行是否正在运行官方 `@anthropic-ai/claude-code` CLI 主进程
/// 仅检查跳过解释器选项后的主入口脚本路径 Token，既绝不因用户 Prompt 含 `"vitest"`/`"mcp-server"` 漏杀，也绝不误杀把路径当普通参数的 Node 工具
pub fn is_claude_code_cli_interpreter_cmdline(exe_name: &str, cmdline: &str) -> bool {
    if !is_cli_script_interpreter_exe(exe_name) {
        return false;
    }
    let exe_low = exe_name.trim().to_ascii_lowercase();
    let is_bun = exe_low == "bun.exe" || exe_low == "bun";
    let tokens = split_win32_cmdline_tokens(cmdline.trim());
    if tokens.is_empty() {
        return false;
    }
    let first_norm = tokens[0].replace('/', "\\").to_ascii_lowercase();
    let start_idx = if first_norm.ends_with("node.exe")
        || first_norm.ends_with("\\node")
        || first_norm == "node"
        || first_norm.ends_with("bun.exe")
        || first_norm.ends_with("\\bun")
        || first_norm == "bun"
    {
        1
    } else {
        0
    };

    let mut idx = start_idx;
    let mut entry_script: Option<String> = None;
    while idx < tokens.len() {
        let tok = tokens[idx].trim();
        if tok.is_empty() {
            idx += 1;
            continue;
        }
        if tok == "--" {
            if idx + 1 < tokens.len() {
                entry_script = Some(tokens[idx + 1].clone());
            }
            break;
        }
        if tok.starts_with('-') {
            // `-e` / `--eval` / `-p` / `--print` 直接执行内联 JS 代码；`node -c/--check` 为语法检查退出（`bun -c` 则是 `--config <file>`）
            if matches!(tok, "-e" | "--eval" | "-p" | "--print" | "--check")
                || (!is_bun && tok == "-c")
            {
                return false;
            }
            // 带独立下一个参数值的 node/bun 解释器选项
            if matches!(
                tok,
                "-r"
                    | "--require"
                    | "--import"
                    | "--loader"
                    | "--experimental-loader"
                    | "--conditions"
                    | "-C"
                    | "--env-file"
                    | "--env-file-if-exists"
                    | "--watch-path"
                    | "--input-type"
                    | "--title"
                    | "--cwd"
                    | "--config"
            ) || (is_bun && tok == "-c")
            {
                idx += 2;
                continue;
            }
            idx += 1;
            continue;
        }
        // `bun run <script>` 跳过子命令 `run` / `x`
        if idx == start_idx && matches!(tok.to_ascii_lowercase().as_str(), "run" | "x") {
            idx += 1;
            continue;
        }
        entry_script = Some(tok.to_string());
        break;
    }

    let Some(script_raw) = entry_script else {
        return false;
    };
    let script = script_raw.replace('/', "\\").to_ascii_lowercase();
    script.contains("\\@anthropic-ai\\claude-code\\")
        || script.starts_with("@anthropic-ai\\claude-code\\")
        || script.ends_with("\\@anthropic-ai\\claude-code")
        || script == "@anthropic-ai\\claude-code"
        || script.ends_with("\\claude-code\\cli.js")
        || script.ends_with("\\claude-code\\cli.mjs")
        || script.ends_with("\\claude-code\\bin\\claude.js")
}

/// 判断进程名是否属于 Claude 可能衍生的关联辅助进程（需配合父进程或官方安装路径校验防误杀）
pub fn is_claude_helper_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "chrome-native-host.exe"
            | "cli-spawn-host.exe"
            | "claude-ssh.exe"
            | "claude-helper.exe"
            | "update.exe"
            | "crashpad_handler.exe"
            | "squirrel.exe"
    )
}

/// 判断完整映像路径是否属于 Claude 官方安装或数据目录（用于精准识别浏览器拉起的官方 `chrome-native-host.exe` 与官方组件，绝不误杀第三方）
pub fn is_claude_install_image_path(path: &str, include_cowork_svc: bool) -> bool {
    let norm = path.trim().replace('/', "\\").to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if norm.contains("fdtools") || norm.contains("fd-claude-guard") || norm.contains("fd claude guard") {
        return false;
    }
    if !include_cowork_svc && norm.ends_with("\\cowork-svc.exe") {
        return false;
    }
    norm.contains("\\anthropicclaude\\")
        || norm.contains("\\windowsapps\\claude_")
        || norm.contains("\\windowsapps\\anthropic")
        || norm.contains("\\.claude\\local\\")
        || (norm.contains("\\anthropic.claude-code-") && norm.ends_with("\\claude.exe"))
}

/// 强杀后代进程树时需避开的系统壳、浏览器与常见宿主 IDE（防止意外强杀用户的终端、编辑器或浏览器窗口）
fn is_protected_shell_or_ide_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "explorer.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "wt.exe"
            | "windowsterminal.exe"
            | "code.exe"
            | "cursor.exe"
            | "windsurf.exe"
            | "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "brave.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "opera.exe"
            | "services.exe"
            | "svchost.exe"
            | "system"
            | "clash-verge.exe"
            | "clash-verge-service.exe"
            | "verge-mihomo.exe"
            | "mihomo.exe"
    ) || surface::is_orca_process_name(&lower)
}

/// 包装层命令行壳（允许穿透其子进程以捕获 Claude → cmd.exe /c npx → node.exe 的 MCP 后代，但不强杀壳本身）
fn is_passthrough_wrapper_shell(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "cmd.exe" | "powershell.exe" | "pwsh.exe" | "conhost.exe")
}

#[cfg(windows)]
fn query_process_image_path_win32(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(handle);
        if ok && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

/// 枚举当前运行中的 Claude Desktop 及关联进程树
/// Windows 下直接调用 Win32 CreateToolhelp32Snapshot API（零子进程创建、耗时 <0.2ms）
pub fn list_claude_processes() -> Vec<ClaudeProcessInfo> {
    #[cfg(windows)]
    {
        list_claude_processes_win32()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// 扫描当前活跃的 Clash Verge / Mihomo 核心进程 PID（供零轮询内核退出守望者绑定句柄）
pub fn find_clash_kernel_pids() -> Vec<(u32, String)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        let mut found: Vec<(u32, String)> = Vec::new();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
                return found;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    let low = exe.to_ascii_lowercase();
                    if matches!(
                        low.as_str(),
                        "verge-mihomo.exe" | "clash-verge.exe" | "mihomo.exe" | "mihomo-alpha.exe"
                    ) {
                        found.push((entry.th32ProcessID, exe));
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
        }
        // 优先监听代理内核 verge-mihomo.exe，其次 clash-verge.exe
        found.sort_by_key(|(_, name)| {
            let low = name.to_ascii_lowercase();
            if low.contains("mihomo") { 0u8 } else { 1u8 }
        });
        found
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// 内核进程退出监听结果（区分“真正退出”与“无权限打开句柄/已提前消失”，防止非管理员态死循环刷屏）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessExitWatchOutcome {
    Exited,
    CannotAttach,
}

/// 零轮询内核级等待指定 PID 退出（仅在 OpenProcess 成功拿到有效句柄后才触发 on_attached 回调）
pub fn watch_process_exit_blocking<F: FnOnce()>(
    pid: u32,
    on_attached: F,
) -> ProcessExitWatchOutcome {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return ProcessExitWatchOutcome::CannotAttach;
            }
            on_attached();
            let wait_res = WaitForSingleObject(handle, INFINITE);
            CloseHandle(handle);
            if wait_res == WAIT_OBJECT_0 {
                ProcessExitWatchOutcome::Exited
            } else {
                ProcessExitWatchOutcome::CannotAttach
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, on_attached);
        ProcessExitWatchOutcome::CannotAttach
    }
}

/// 零轮询内核级等待指定 PID 退出（兼容旧调用方）
#[allow(dead_code)]
pub fn wait_for_process_exit_blocking(pid: u32) -> bool {
    watch_process_exit_blocking(pid, || {}) == ProcessExitWatchOutcome::Exited
}

/// 注册 Windows 原生 IP 网卡变动事件监听（NotifyIpInterfaceChange），Wintun 虚拟网卡下线或切网 <10ms 零轮询回调
pub fn start_ip_interface_change_watcher(on_change: std::sync::Arc<dyn Fn() + Send + Sync + 'static>) {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        };
        use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

        unsafe extern "system" fn ip_iface_callback(
            caller_context: *const c_void,
            _row: *const MIB_IPINTERFACE_ROW,
            _notification_type: MIB_NOTIFICATION_TYPE,
        ) {
            if caller_context.is_null() {
                return;
            }
            let cb = &*(caller_context as *const std::sync::Arc<dyn Fn() + Send + Sync + 'static>);
            cb();
        }

        // 进程生命周期常驻回调上下文，避免被提前释放导致悬垂指针
        let boxed = Box::new(on_change);
        let raw_ctx = Box::into_raw(boxed) as *const c_void;
        let mut notify_handle: HANDLE = std::ptr::null_mut();
        let rc = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(ip_iface_callback),
                raw_ctx,
                0,
                &mut notify_handle,
            )
        };
        if rc != NO_ERROR {
            logger::log_warn(
                "radar",
                format!("注册 Windows NotifyIpInterfaceChange 网卡事件失败 (code={rc})，自动降级至 1s 高频策略雷达"),
            );
            unsafe {
                let _ = Box::from_raw(raw_ctx as *mut std::sync::Arc<dyn Fn() + Send + Sync + 'static>);
            }
        } else {
            logger::log_info(
                "radar",
                "已启用 Windows NotifyIpInterfaceChange 毫秒级零轮询网卡变动监听",
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = on_change;
    }
}

#[cfg(windows)]
type ProcSnapshotCache = (Instant, Vec<(u32, u32, String)>);

#[cfg(windows)]
static PROC_SNAPSHOT_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<ProcSnapshotCache>>> =
    std::sync::OnceLock::new();

/// 200ms 极短共享进程快照缓存（严格小于 250ms Kill-Hold 与 500ms 雷达周期，避免防复活/防裸奔盲区；安全路径继续走 `_fresh` 直读）
#[cfg(windows)]
const PROC_SNAPSHOT_CACHE_TTL: Duration = Duration::from_millis(200);

#[cfg(windows)]
pub fn invalidate_process_snapshot_cache() {
    if let Some(lock) = PROC_SNAPSHOT_CACHE.get() {
        if let Ok(mut guard) = lock.lock() {
            *guard = None;
        }
    }
}

#[cfg(not(windows))]
pub fn invalidate_process_snapshot_cache() {}

#[cfg(windows)]
fn snapshot_all_processes_win32_raw() -> Vec<(u32, u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut raw_entries: Vec<(u32, u32, String)> = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return Vec::new();
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                raw_entries.push((entry.th32ProcessID, entry.th32ParentProcessID, exe_name));
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
    }
    raw_entries
}

#[cfg(windows)]
fn snapshot_all_processes_win32_cached(force_fresh: bool) -> Vec<(u32, u32, String)> {
    let lock = PROC_SNAPSHOT_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if !force_fresh {
        if let Ok(guard) = lock.lock() {
            if let Some((ts, ref cached)) = *guard {
                if ts.elapsed() < PROC_SNAPSHOT_CACHE_TTL {
                    return cached.clone();
                }
            }
        }
    }
    let fresh = snapshot_all_processes_win32_raw();
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

#[cfg(windows)]
fn snapshot_all_processes_win32() -> Vec<(u32, u32, String)> {
    snapshot_all_processes_win32_cached(false)
}

/// 通过 Win32 `NtQueryInformationProcess(ProcessCommandLineInformation = 60)` 读取解释器进程命令行，
/// 并按 `(pid, creation_filetime)` 缓存，确保单进程生命周期仅执行 1 次内核查询（耗时 <5μs）。
#[cfg(windows)]
fn query_interpreter_is_claude_cli_cached(pid: u32, exe_name: &str) -> bool {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut core::ffi::c_void,
            process_information_class: u32,
            process_information: *mut core::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    static CMDLINE_CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<(u32, u64), bool>>> =
        std::sync::OnceLock::new();

    if pid == 0 || !is_cli_script_interpreter_exe(exe_name) {
        return false;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut create_ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit_ft = create_ft;
        let mut kernel_ft = create_ft;
        let mut user_ft = create_ft;
        let has_time = GetProcessTimes(
            handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        ) != 0;
        let create_key = if has_time {
            ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64)
        } else {
            0
        };

        let cache = CMDLINE_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        if create_key != 0 {
            if let Ok(guard) = cache.lock() {
                if let Some(&hit) = guard.get(&(pid, create_key)) {
                    CloseHandle(handle);
                    return hit;
                }
            }
        }

        let mut ret_len: u32 = 0;
        let _ = NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut ret_len,
        );
        let matched = if ret_len > 0 && ret_len <= 65_536 {
            let word_len = (ret_len as usize).div_ceil(8);
            let mut aligned_words = vec![0u64; word_len];
            let byte_capacity = word_len * 8;
            let buf_ptr = aligned_words.as_mut_ptr() as *mut u8;
            let status = NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf_ptr as *mut core::ffi::c_void,
                ret_len,
                &mut ret_len,
            );
            if status >= 0 && byte_capacity >= std::mem::size_of::<UnicodeString>() {
                let us = std::ptr::read_unaligned(buf_ptr as *const UnicodeString);
                let char_len = (us.length as usize) / 2;
                let buf_start = buf_ptr as usize;
                let buf_end = buf_start + byte_capacity;
                let str_ptr = us.buffer as usize;
                if !us.buffer.is_null()
                    && char_len > 0
                    && str_ptr >= buf_start
                    && str_ptr.saturating_add(char_len * 2) <= buf_end
                {
                    let raw_bytes =
                        std::slice::from_raw_parts(us.buffer as *const u8, char_len * 2);
                    let u16_vec: Vec<u16> = raw_bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .copied()
                        .map(u16::from_le_bytes)
                        .collect();
                    let cmd = String::from_utf16_lossy(&u16_vec);
                    is_claude_code_cli_interpreter_cmdline(exe_name, &cmd)
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        CloseHandle(handle);
        if create_key != 0 {
            if let Ok(mut guard) = cache.lock() {
                if guard.len() > 512 {
                    guard.clear();
                }
                guard.insert((pid, create_key), matched);
            }
        }
        matched
    }
}

#[cfg(windows)]
fn list_claude_processes_win32() -> Vec<ClaudeProcessInfo> {
    list_claude_processes_from_snapshot(snapshot_all_processes_win32())
}

#[cfg(windows)]
fn list_claude_processes_from_snapshot(raw_entries: Vec<(u32, u32, String)>) -> Vec<ClaudeProcessInfo> {
    let mut base = filter_claude_process_tree(&raw_entries);
    let mut seen: HashSet<u32> = base.iter().map(|p| p.pid).collect();
    // 补充：官方目录辅助进程（排除 cowork-svc.exe）+ npm/bun 版 `@anthropic-ai/claude-code`
    for (pid, _ppid, name) in &raw_entries {
        if seen.contains(pid) {
            continue;
        }
        if is_claude_helper_exe(name) || is_primary_claude_exe(name) {
            if let Some(img) = query_process_image_path_win32(*pid) {
                if is_claude_install_image_path(&img, false) {
                    seen.insert(*pid);
                    base.push(ClaudeProcessInfo { pid: *pid, name: name.clone(), mem_kb: 0 });
                }
            }
        } else if is_cli_script_interpreter_exe(name) && query_interpreter_is_claude_cli_cached(*pid, name) {
            seen.insert(*pid);
            base.push(ClaudeProcessInfo { pid: *pid, name: name.clone(), mem_kb: 0 });
        }
    }
    base
}

/// 纯函数筛选 Claude 主进程与归属于 Claude 进程树的辅助子进程（便于单测与避免误杀普通浏览器扩展）
pub fn filter_claude_process_tree(entries: &[(u32, u32, String)]) -> Vec<ClaudeProcessInfo> {
    let mut claude_pids: HashSet<u32> = HashSet::new();
    for (pid, _ppid, name) in entries {
        if is_primary_claude_exe(name) {
            claude_pids.insert(*pid);
        }
    }

    // 多轮传播，捕获挂载在 Claude 进程树下的 chrome-native-host 等辅助子进程
    loop {
        let mut added = false;
        for (pid, ppid, name) in entries {
            if !claude_pids.contains(pid)
                && claude_pids.contains(ppid)
                && (is_primary_claude_exe(name) || is_claude_helper_exe(name))
            {
                claude_pids.insert(*pid);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    entries
        .iter()
        .filter(|(pid, _, _)| claude_pids.contains(pid))
        .map(|(pid, _, name)| ClaudeProcessInfo {
            pid: *pid,
            name: name.clone(),
            mem_kb: 0,
        })
        .collect()
}

/// 强杀专用纯函数：基于种子 PID 展开完整后代进程树（含穿透 `cmd.exe /c npx` 捕获的 MCP `node`/`python`/`uvx`/`bun` 后代，但绝不误杀系统壳、浏览器与 IDE）
pub fn filter_claude_process_tree_for_kill(
    entries: &[(u32, u32, String)],
    extra_seed_pids: &HashSet<u32>,
) -> Vec<ClaudeProcessInfo> {
    let mut visited_pids: HashSet<u32> = extra_seed_pids.clone();
    let mut kill_pids: HashSet<u32> = extra_seed_pids.clone();
    for (pid, _ppid, name) in entries {
        if is_primary_claude_exe(name) {
            visited_pids.insert(*pid);
            kill_pids.insert(*pid);
        }
    }
    loop {
        let mut added = false;
        for (pid, ppid, name) in entries {
            if !visited_pids.contains(pid) && visited_pids.contains(ppid) {
                if !is_protected_shell_or_ide_exe(name) {
                    visited_pids.insert(*pid);
                    kill_pids.insert(*pid);
                    added = true;
                } else if is_passthrough_wrapper_shell(name) {
                    // 穿透 cmd.exe/powershell.exe 包装层追踪其派生的 MCP 子进程，但壳本身不加入强杀集
                    visited_pids.insert(*pid);
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }
    entries
        .iter()
        .filter(|(pid, _, _)| kill_pids.contains(pid))
        .map(|(pid, _, name)| ClaudeProcessInfo {
            pid: *pid,
            name: name.clone(),
            mem_kb: 0,
        })
        .collect()
}

#[cfg(windows)]
fn list_claude_kill_targets_win32() -> Vec<ClaudeProcessInfo> {
    let raw_entries = snapshot_all_processes_win32_cached(true);
    let mut extra_seeds: HashSet<u32> = HashSet::new();
    for (pid, _ppid, name) in &raw_entries {
        if is_claude_helper_exe(name) || is_primary_claude_exe(name) {
            if let Some(img) = query_process_image_path_win32(*pid) {
                if is_claude_install_image_path(&img, false) {
                    extra_seeds.insert(*pid);
                }
            }
        } else if is_cli_script_interpreter_exe(name)
            && query_interpreter_is_claude_cli_cached(*pid, name)
        {
            extra_seeds.insert(*pid);
        }
    }
    filter_claude_process_tree_for_kill(&raw_entries, &extra_seeds)
}

/// 解析 Windows `tasklist /FO CSV /NH` 输出（保留用于兼容与单测验证）
pub fn parse_tasklist_csv(csv: &str) -> Vec<ClaudeProcessInfo> {
    let mut list = Vec::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('"') {
            continue;
        }
        let cols: Vec<&str> = trimmed.trim_matches('"').split("\",\"").collect();
        if cols.len() < 5 {
            continue;
        }
        let name = cols[0].to_string();
        if !is_primary_claude_exe(&name) {
            continue;
        }
        let Ok(pid) = cols[1].trim().parse::<u32>() else {
            continue;
        };
        let digits: String = cols[4].chars().filter(|c| c.is_ascii_digit()).collect();
        let mem_kb = digits.parse::<u64>().unwrap_or(0);
        list.push(ClaudeProcessInfo { pid, name, mem_kb });
    }
    list
}

/// 强制跳过进程快照缓存，直接采集内核实时存活 Claude 进程（供 Kill-Hold、500ms 雷达、热熔断、深度核验防撞与强杀计数使用）
pub fn list_claude_processes_fresh() -> Vec<ClaudeProcessInfo> {
    #[cfg(windows)]
    { list_claude_processes_from_snapshot(snapshot_all_processes_win32_cached(true)) }
    #[cfg(not(windows))]
    { invalidate_process_snapshot_cache(); list_claude_processes() }
}

pub(crate) mod surface;
pub use surface::{
    classify_claude_process_host_kind, classify_claude_process_surface,
    classify_connection_client_surface_with_hosts, classify_connection_client_surface_with_orca,
    has_active_orca_hosted_claude_cli, is_orca_process_name, should_attribute_claude_conn_to_orca,
    summarize_claude_process_hosts, ClaudeProcHostBreakdown,
};

/// 轻量识别当前存活本地 Claude 进程的来源端，返回 `(desktop_running, cli_running)`
pub fn detect_local_claude_process_surfaces() -> (bool, bool) {
    let procs = list_claude_processes();
    let mut has_desktop = false;
    let mut has_cli = false;
    for proc_info in procs {
        if has_desktop && has_cli {
            break;
        }
        let quick = classify_claude_process_surface(&proc_info.name, None);
        if quick == "cli" {
            has_cli = true;
            continue;
        }
        #[cfg(windows)]
        let img = query_process_image_path_win32(proc_info.pid);
        #[cfg(not(windows))]
        let img: Option<String> = None;

        if classify_claude_process_surface(&proc_info.name, img.as_deref()) == "cli" {
            has_cli = true;
        } else {
            has_desktop = true;
        }
    }
    (has_desktop, has_cli)
}

/// 强杀 Claude 进程树（先用 Win32 原生毫秒级急杀完整后代树，再用 taskkill 兜底；跳过 onQuitCleanup 丢弃内存待传队列），可选清扫 ~/.claude/telemetry/
pub fn kill_claude_process_tree(clean_telemetry: bool) -> KillReport {
    let procs = list_claude_processes_fresh();
    let mut before = procs.len() as u32;

    #[cfg(windows)]
    {
        let (fast_before, _fast_after) = terminate_claude_processes_fast();
        before = before.max(fast_before);
        if fast_before > 0 || before > 0 {
            let remaining = list_claude_kill_targets_win32();
            if !remaining.is_empty() {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                for p in &remaining {
                    // remaining 已由 list_claude_kill_targets_win32 精确展开安全后代树，移去 /T 防止绕过保护白名单连杀宿主终端/代理
                    crate::cmd_obs::swallow("process", "kill_claude_process_tree", "taskkill", crate::config::system_command("taskkill")
                        .creation_flags(CREATE_NO_WINDOW)
                        .args(["/F", "/PID", &p.pid.to_string()])
                        .output());
                }
            }
        }
    }

    let telemetry_cleared_bytes = if clean_telemetry {
        clear_claude_telemetry_cache()
    } else {
        0
    };

    let after = list_claude_processes_fresh().len() as u32;
    let message = if before == 0 && telemetry_cleared_bytes == 0 {
        "当前无运行中的 Claude 后台进程，离线遥测缓存已为 0 B。".into()
    } else {
        format!(
            "已强杀 {} 个 Claude 进程（跳过 onQuitCleanup），清扫离线遥测缓存 {} B，当前残留 {} 个。",
            before.saturating_sub(after),
            telemetry_cleared_bytes,
            after
        )
    };

    logger::log_info(
        "process",
        format!(
            "kill_claude_process_tree(clean_telemetry={clean_telemetry}): before={before}, after={after}, cleared_bytes={telemetry_cleared_bytes}"
        ),
    );

    KillReport {
        before_count: before,
        after_count: after,
        telemetry_cleared_bytes,
        message,
        kill_hold_active: false,
        kill_hold_remaining_secs: 0,
    }
}

/// 清空 ~/.claude/telemetry/（兼容 CLAUDE_CONFIG_DIR）目录内所有离线缓存文件并返回释放字节数
pub fn clear_claude_telemetry_cache() -> u64 {
    let Some(dir) = crate::config::resolve_claude_cli_dir().map(|d| d.join("telemetry")) else {
        return 0;
    };
    clear_directory_contents(&dir)
}

pub fn clear_directory_contents(dir: &Path) -> u64 {
    // 全仓统一委托防重解析点目录清空原语，同时校验目标目录与全部私有祖先链路（如 ~/.claude 或 CLAUDE_CONFIG_DIR）无 NTFS Junction / symlink
    crate::config::remove_dir_contents_safe(dir)
        .map(|(_, bytes)| bytes)
        .unwrap_or(0)
}

/// 动态追踪 Claude.exe 可执行文件路径（兼容传统 Electron 安装与 MSIX 安装包）
pub fn resolve_claude_exe_path() -> Option<PathBuf> {
    if let Some(local) = dirs::data_local_dir() {
        let classic = local.join("AnthropicClaude").join("Claude.exe");
        if classic.exists() {
            return Some(classic);
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = crate::config::system_command("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; foreach ($p in (Get-AppxPackage | Where-Object { $_.Name -match 'Anthropic|Claude' -and $_.PackageFamilyName -notmatch 'fdtools|claude-guard' })) { if ($p.InstallLocation) { $hit = Get-ChildItem -Path $p.InstallLocation -Filter 'Claude.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; if ($hit) { Write-Output $hit; break } } }",
            ])
            .output()
            .ok()?;
        let line = crate::startup_audit::decode_windows_cmd_output(&out.stdout)
            .trim()
            .to_string();
        if !line.is_empty() {
            let path = PathBuf::from(line);
            if path.exists() {
                return Some(path);
            }
        }
    }

    None
}

/// ND-04：从候选列表去重汇总全系 Claude 防火墙目标（`main` / `native_host` / `cli`，纯函数便于单测）
pub fn collect_claude_firewall_targets_from_candidates(
    candidates: Vec<(String, PathBuf)>,
) -> Vec<(String, PathBuf)> {
    let mut seen_paths = std::collections::HashSet::<String>::new();
    let mut out = Vec::new();
    for (slot, path) in candidates {
        let key = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        if !key.is_empty() && seen_paths.insert(key) {
            out.push((slot, path));
        }
    }
    out
}

/// 按数字版本号从传统 Squirrel 安装目录中挑选最高版本的 `app-*\claude.exe`（规避字典序 `0.9` > `0.10` 误选旧版）
pub fn resolve_best_classic_app_claude_exe(base_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(base_dir).ok()?;
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(raw) = name.strip_prefix("app-").or_else(|| name.strip_prefix("app_")) else {
            continue;
        };
        let Some(formatted) = format_claude_desktop_version(raw) else {
            continue;
        };
        let candidate = dir.join("claude.exe");
        if !candidate.exists() {
            continue;
        }
        let nums: Vec<u64> = formatted
            .trim_start_matches('v')
            .split('.')
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if best.as_ref().map(|(b, _)| &nums > b).unwrap_or(true) {
            best = Some((nums, candidate));
        }
    }
    best.map(|(_, p)| p)
}

/// ND-04 增强：全量枚举经典版 + 全部 MSIX 版 + 多位置 CLI + 当前运行中进程真实路径，彻底消除双版共存与多 CLI 漏防
pub fn resolve_all_claude_firewall_targets() -> Vec<(String, PathBuf)> {
    let mut raw: Vec<(String, PathBuf)> = Vec::new();

    // 1. 传统 Squirrel 安装（%LOCALAPPDATA%\AnthropicClaude）：扫描顶层与全部 app-* 目录，不提前 break
    if let Some(local) = dirs::data_local_dir() {
        let base = local.join("AnthropicClaude");
        if base.is_dir() {
            if let Some(best_app) = resolve_best_classic_app_claude_exe(&base) {
                raw.push(("main".into(), best_app));
            }
            let top_main = base.join("Claude.exe");
            if top_main.exists() {
                raw.push(("main".into(), top_main));
            }
            let updater = base.join("Update.exe");
            if updater.exists() {
                raw.push(("helper".into(), updater));
            }
            if let Ok(entries) = fs::read_dir(&base) {
                for e in entries.flatten() {
                    let dir = e.path();
                    if !dir.is_dir() {
                        continue;
                    }
                    for (slot, rel) in [
                        ("main", dir.join("claude.exe")),
                        ("native_host", dir.join("chrome-native-host.exe")),
                        ("native_host", dir.join("resources").join("chrome-native-host.exe")),
                        ("cowork_svc", dir.join("resources").join("cowork-svc.exe")),
                        ("cowork_svc", dir.join("cowork-svc.exe")),
                        ("helper", dir.join("cli-spawn-host.exe")),
                    ] {
                        if rel.exists() {
                            raw.push((slot.into(), rel));
                        }
                    }
                }
            }
        }
    }

    // 2. 全部 MSIX 安装包（不因命中经典版而跳过，确保双版本共存 100% 全覆盖）
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = crate::config::system_command("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; foreach ($p in (Get-AppxPackage | Where-Object { $_.Name -match 'Anthropic|Claude' -and $_.PackageFamilyName -notmatch 'fdtools|claude-guard' })) { if ($p.InstallLocation) { Write-Output $p.InstallLocation } }",
            ])
            .output()
        {
            let stdout = crate::startup_audit::decode_windows_cmd_output(&out.stdout);
            for loc in stdout.lines() {
                let loc = loc.trim();
                if loc.is_empty() {
                    continue;
                }
                let root = PathBuf::from(loc);
                for (slot, rel) in [
                    ("main", root.join("app").join("Claude.exe")),
                    ("main", root.join("Claude.exe")),
                    ("native_host", root.join("app").join("chrome-native-host.exe")),
                    ("native_host", root.join("app").join("resources").join("chrome-native-host.exe")),
                    ("cowork_svc", root.join("app").join("resources").join("cowork-svc.exe")),
                    ("cowork_svc", root.join("resources").join("cowork-svc.exe")),
                    ("helper", root.join("app").join("resources").join("cli-spawn-host.exe")),
                    ("helper", root.join("app").join("cli-spawn-host.exe")),
                ] {
                    if rel.exists() {
                        raw.push((slot.into(), rel));
                    }
                }
            }
        }
    }

    // 3. 多路径独立安装的 Claude Code CLI 二进制 + VS Code / Cursor / Windsurf 扩展内置二进制（不收集 node.exe 防误封开发环境）
    if let Some(home) = dirs::home_dir() {
        let mut cli_candidates = collect_known_cli_binary_candidates(&home);
        if let Some(roaming) = dirs::config_dir() {
            cli_candidates.push(roaming.join("npm").join("claude.exe"));
        }
        for cand in cli_candidates {
            if cand.exists() {
                raw.push(("cli".into(), cand));
            }
        }
    }

    // 4. 动态运行态进程真实映像路径兜底（覆盖自定义安装路径或新版改目录结构）
    append_running_claude_image_targets(&mut raw);

    let final_targets = collect_claude_firewall_targets_from_candidates(raw);
    update_cached_firewall_targets(&final_targets);
    final_targets
}

fn collect_known_cli_binary_candidates(home: &Path) -> Vec<PathBuf> {
    let mut out = vec![
        home.join(".local").join("bin").join("claude.exe"),
        home.join(".claude").join("local").join("claude.exe"),
        home.join(".bun").join("bin").join("claude.exe"),
        home.join("scoop").join("shims").join("claude.exe"),
        home.join(".volta").join("bin").join("claude.exe"),
    ];
    for ide_dir in [".vscode", ".vscode-insiders", ".cursor", ".windsurf"] {
        let ext_root = home.join(ide_dir).join("extensions");
        if let Ok(rd) = fs::read_dir(&ext_root) {
            for ent in rd.flatten() {
                let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.starts_with("anthropic.claude-code-") {
                    let p1 = ent
                        .path()
                        .join("resources")
                        .join("native-binary")
                        .join("claude.exe");
                    let p2 = ent.path().join("bin").join("claude.exe");
                    out.push(p1);
                    out.push(p2);
                }
            }
        }
    }
    out
}

fn append_running_claude_image_targets(raw: &mut Vec<(String, PathBuf)>) {
    #[cfg(windows)]
    {
        for (pid, _ppid, name) in snapshot_all_processes_win32_cached(true) {
            let low = name.to_ascii_lowercase();
            let slot = if is_primary_claude_exe(&name) {
                Some("main")
            } else if low == "cowork-svc.exe" {
                Some("cowork_svc")
            } else if low == "chrome-native-host.exe" {
                Some("native_host")
            } else if low == "cli-spawn-host.exe" {
                Some("helper")
            } else {
                None
            };
            if let Some(slot_name) = slot {
                if let Some(img) = query_process_image_path_win32(pid) {
                    let require_official =
                        slot_name == "native_host" || slot_name == "helper";
                    if !require_official || is_claude_install_image_path(&img, true) {
                        let p = PathBuf::from(&img);
                        if p.exists() {
                            raw.push((slot_name.into(), p));
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = raw;
    }
}

type FirewallTargetCache = (std::time::Instant, Vec<(String, PathBuf)>);
static CACHED_FIREWALL_TARGETS: std::sync::OnceLock<std::sync::Mutex<Option<FirewallTargetCache>>> =
    std::sync::OnceLock::new();
static FIREWALL_CACHE_REFRESHING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
const FIREWALL_TARGET_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

fn update_cached_firewall_targets(targets: &[(String, PathBuf)]) {
    let lock = CACHED_FIREWALL_TARGETS.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((std::time::Instant::now(), targets.to_vec()));
    }
}

/// 冷启动/周期异步预热完整防火墙目标缓存（含 MSIX / Squirrel / CLI / Cowork），
/// 彻底消除首次合盖休眠缓存未预热与版本更新后旧路径过期问题。
pub fn prewarm_claude_firewall_targets_cache_async() {
    if FIREWALL_CACHE_REFRESHING
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return;
    }
    std::thread::spawn(|| {
        let _ = resolve_all_claude_firewall_targets(); // 预热防火墙目标缓存，返回值无需使用
        FIREWALL_CACHE_REFRESHING.store(false, std::sync::atomic::Ordering::SeqCst);
    });
}

/// R2-P0-3 / P0-4 + NET-03：供 `PBT_APMSUSPEND` 2 秒硬超时窗口使用的 0ms 极速目标获取（仅读内存缓存 + 毫秒级运行中真实进程路径合并，绝不拉起 PowerShell！）
/// 即使命中缓存也无条件合并当前活跃 Claude 进程镜像路径，彻底封死 MSIX 商店后台静默升级变目录名后的睡前/唤醒裸奔窗口。
pub fn resolve_claude_firewall_targets_fast_no_ps() -> Vec<(String, PathBuf)> {
    if let Some(lock) = CACHED_FIREWALL_TARGETS.get() {
        if let Ok(guard) = lock.lock() {
            if let Some((updated_at, ref cached)) = *guard {
                if !cached.is_empty() {
                    let expired = updated_at.elapsed() >= FIREWALL_TARGET_CACHE_TTL;
                    let mut merged = cached.clone();
                    drop(guard);
                    append_running_claude_image_targets(&mut merged);
                    if expired {
                        // 超期仍立即返回合并后快照保证 0ms 不卡死睡前窗口，同时后台异步刷新供下次使用
                        prewarm_claude_firewall_targets_cache_async();
                    }
                    return collect_claude_firewall_targets_from_candidates(merged);
                }
            }
        }
    }
    // 缓存尚未预热时仅做毫秒级纯磁盘+运行进程路径扫描，严禁执行任何 powershell 子进程，且绝不拿残缺结果污染完整缓存
    let mut raw: Vec<(String, PathBuf)> = Vec::new();
    if let Some(local) = dirs::data_local_dir() {
        let base = local.join("AnthropicClaude");
        if let Some(best) = resolve_best_classic_app_claude_exe(&base) {
            raw.push(("main".into(), best));
        }
        let top = base.join("Claude.exe");
        if top.exists() {
            raw.push(("main".into(), top));
        }
    }
    if let Some(home) = dirs::home_dir() {
        for cand in collect_known_cli_binary_candidates(&home) {
            if cand.exists() {
                raw.push(("cli".into(), cand));
            }
        }
    }
    append_running_claude_image_targets(&mut raw);
    // 触发后台全量补齐（含 MSIX）供下次使用，但绝不把缺 MSIX 的残缺 fallback 回写覆盖完整缓存
    prewarm_claude_firewall_targets_cache_async();
    collect_claude_firewall_targets_from_candidates(raw)
}

static COWORK_STOPPED_BY_KILLSWITCH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// 紧急热熔断在管理员态下停止 CoworkVMService（该服务为 AUTO_START + LocalSystem，普通权限无权停服）
pub fn stop_cowork_vm_service_if_elevated() -> bool {
    #[cfg(windows)]
    {
        if !crate::rollback::is_current_process_elevated() {
            return false;
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ok = crate::config::system_command("sc")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["stop", "CoworkVMService"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            COWORK_STOPPED_BY_KILLSWITCH.store(true, std::sync::atomic::Ordering::SeqCst);
            logger::log_warn(
                "process",
                "紧急熔断已停止 CoworkVMService 系统服务（防 LocalSystem 服务后台重连）",
            );
        }
        ok
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 解除熔断后仅当本次熔断确实停止过 CoworkVMService 时才恢复拉起（绝不擅自启动原本未运行的服务）
pub fn start_cowork_vm_service_if_elevated() -> bool {
    if !COWORK_STOPPED_BY_KILLSWITCH.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    #[cfg(windows)]
    {
        if !crate::rollback::is_current_process_elevated() {
            return false;
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        crate::config::system_command("sc")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["start", "CoworkVMService"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// ND-07 + NET-P1-1：纯 Win32 原生极速强杀完整 Claude 进程树（零子进程创建、耗时 <2ms，供热熔断首步与关机急杀共用）
#[cfg(windows)]
pub fn terminate_claude_processes_fast() -> (u32, u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let procs = list_claude_kill_targets_win32();
    let before = procs.len() as u32;
    let mut terminated = 0u32;
    for p in procs {
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, p.pid);
            if !handle.is_null() {
                if TerminateProcess(handle, 1) != 0 {
                    terminated += 1;
                }
                CloseHandle(handle);
            }
        }
    }
    invalidate_process_snapshot_cache();
    (before, before.saturating_sub(terminated))
}

#[cfg(not(windows))]
pub fn terminate_claude_processes_fast() -> (u32, u32) {
    (0, 0)
}

static POWER_PREBLOCK_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);
/// 唤醒广播去抖时间戳（毫秒）：Windows 休眠唤醒会连续发 PBT_APMRESUMEAUTOMATIC + PBT_APMRESUMESUSPEND 双广播，2 秒内合并为单次唤醒
static LAST_POWER_RESUME_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static POWER_RESUME_NOTIFIER: std::sync::OnceLock<std::sync::Arc<tokio::sync::Notify>> =
    std::sync::OnceLock::new();

/// 同步配置中的休眠预锁开关到 Win32 电源事件监听窗口
pub fn set_power_preblock_enabled(enabled: bool) {
    POWER_PREBLOCK_ENABLED.store(enabled, std::sync::atomic::Ordering::SeqCst);
}

/// 获取全局 Win32 电源唤醒通知器（收到 PBT_APMRESUMEAUTOMATIC / PBT_APMRESUMESUSPEND 时立即触发）
pub fn power_resume_notifier() -> std::sync::Arc<tokio::sync::Notify> {
    POWER_RESUME_NOTIFIER
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Notify::new()))
        .clone()
}

static CLASH_EXIT_NOTIFIER: std::sync::OnceLock<std::sync::Arc<tokio::sync::Notify>> =
    std::sync::OnceLock::new();

/// 获取全局 Clash/Mihomo 核心代理进程退出内核事件通知器（进程退出/崩溃时 <1ms 立即唤醒代理状态雷达）
pub fn clash_process_exit_notifier() -> std::sync::Arc<tokio::sync::Notify> {
    CLASH_EXIT_NOTIFIER
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Notify::new()))
        .clone()
}

/// 判断进程名是否属于真正承载 TUN/路由的 Mihomo 核心内核进程
/// 刻意不含 GUI 壳（`clash-verge.exe`）与常驻系统服务（`clash-verge-service.exe`），
/// 确保内核单崩或 GUI 滞后收尾时不会把「内核已死」误判为代理仍在运行
pub fn is_mihomo_kernel_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "verge-mihomo.exe"
            | "verge-mihomo-alpha.exe"
            | "mihomo.exe"
            | "mihomo-alpha.exe"
            | "mihomo-windows-amd64.exe"
            | "mihomo-windows-amd64-compatible.exe"
            | "clash-meta.exe"
            | "nyanpasu-mihomo.exe"
            | "flclashcore.exe"
            | "clash-rs.exe"
    )
}

/// 判断进程名是否属于 Clash/Mihomo 代理核心或前端主进程（供内核退出守望监听）
/// 刻意不含 `clash-verge-service.exe` 常驻系统服务
pub fn is_clash_proxy_core_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    is_mihomo_kernel_exe(&lower)
        || matches!(
            lower.as_str(),
            "clash-verge.exe" | "mihomo-party.exe" | "clash-nyanpasu.exe" | "flclash.exe"
        )
}

#[cfg(windows)]
fn list_processes_matching(predicate: fn(&str) -> bool) -> Vec<(u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut out = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if predicate(&name) {
                    out.push((entry.th32ProcessID, name));
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
    out
}

/// 枚举当前存活的 Mihomo 内核进程（PID, 进程名），Win32 原生 ToolHelp 快照耗时 <0.2ms
#[cfg(windows)]
pub fn list_mihomo_kernel_pids() -> Vec<(u32, String)> {
    list_processes_matching(is_mihomo_kernel_exe)
}

#[cfg(not(windows))]
pub fn list_mihomo_kernel_pids() -> Vec<(u32, String)> {
    Vec::new()
}

/// 枚举当前存活的 Clash/Mihomo 代理进程（内核 + GUI 壳）
#[cfg(windows)]
pub fn list_clash_proxy_pids() -> Vec<(u32, String)> {
    list_processes_matching(is_clash_proxy_core_exe)
}

#[cfg(not(windows))]
pub fn list_clash_proxy_pids() -> Vec<(u32, String)> {
    Vec::new()
}

/// O(1) 校验指定 PID 仍处于 `STILL_ACTIVE` 且返回其精确 `CreationTime`（100ns 精度，彻底免疫 PID 复用误判）
#[cfg(windows)]
fn probe_pid_alive_creation_time_win32(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE_CODE: u32 = 259;

    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut code: u32 = 0;
        let ok_exit = GetExitCodeProcess(h, &mut code) != 0;
        let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut exit_ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut kernel_ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let mut user_ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let ok_times = GetProcessTimes(
            h,
            &mut creation,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        ) != 0;
        CloseHandle(h);
        if !ok_exit || code != STILL_ACTIVE_CODE || !ok_times {
            return None;
        }
        let ct = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
        if ct > 0 { Some(ct) } else { None }
    }
}

/// 快速判断本机是否仍有真正承载路由/TUN 的 Mihomo 内核进程存活
/// 用于 0ms 秒断判定：优先通过 `(PID, CreationTime)` O(1) 精确探活（单次 <0.01ms，避免单次 ~10ms 的 ToolHelp 全进程快照），失效时即时穿透全表复核
pub fn has_live_mihomo_kernel_process() -> bool {
    #[cfg(windows)]
    {
        static CACHED_KERNEL_INSTANCE: std::sync::OnceLock<std::sync::Mutex<Option<(u32, u64)>>> =
            std::sync::OnceLock::new();
        let cache = CACHED_KERNEL_INSTANCE.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some((pid, expected_ct)) = *guard {
                if probe_pid_alive_creation_time_win32(pid) == Some(expected_ct) {
                    return true;
                }
            }
        }
        let pids = list_mihomo_kernel_pids();
        let next_cached = pids
            .first()
            .and_then(|(pid, _)| probe_pid_alive_creation_time_win32(*pid).map(|ct| (*pid, ct)));
        if let Ok(mut guard) = cache.lock() {
            *guard = next_cached;
        }
        !pids.is_empty()
    }
    #[cfg(not(windows))]
    {
        !list_mihomo_kernel_pids().is_empty()
    }
}

/// 快速判断本机是否仍有核心 Clash/Mihomo 代理进程存活（内核或 GUI 壳）
pub fn has_live_clash_proxy_process() -> bool {
    !list_clash_proxy_pids().is_empty()
}

/// O(1) 零快照判定指定 PID 是否仍在运行（兼容 SYSTEM 服务进程）：
/// - 能打开 `PROCESS_QUERY_LIMITED_INFORMATION` 时检查 `GetExitCodeProcess == STILL_ACTIVE (259)`；
/// - 若返回 `ERROR_ACCESS_DENIED (5)`，说明该 SYSTEM/PPL 内核对象依然存在于内核进程表中（已退出的 PID 必返回 `ERROR_INVALID_PARAMETER (87)`）。
#[cfg(windows)]
fn is_pid_alive_fast_win32(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE_CODE: u32 = 259;

    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !h.is_null() {
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            CloseHandle(h);
            return !ok || code == STILL_ACTIVE_CODE;
        }
        GetLastError() == ERROR_ACCESS_DENIED
    }
}

/// 方案 A+ + PERF-01c：启动 Windows 原生进程退出内核事件守望线程（OpenProcess + WaitForMultipleObjects）
/// - 正常提权态：句柄直接挂在 Mihomo 内核与 Clash GUI 进程上，任意核心进程退出 <1ms 立即唤醒雷达；
/// - 非提权态面对 SYSTEM 权限 Service Mode 内核（`ERROR_ACCESS_DENIED`）：采用 250ms `is_pid_alive_fast_win32` O(1) 零快照探活（每 2000ms 才刷一次全表吸收新 PID），彻底消除每秒 4 次全机进程快照；
/// - 维护跨轮 PID 集合差集，彻底消除「GUI 先退、内核在 150ms 防抖窗内退出被静默吞掉」的竞态。
#[cfg(windows)]
pub fn start_clash_process_exit_watcher() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE, WAIT_FAILED, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForMultipleObjects, PROCESS_SYNCHRONIZE};

    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    struct HandleGuard(Vec<(HANDLE, u32, String)>);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            for (h, _, _) in self.0.drain(..) {
                if !h.is_null() {
                    unsafe {
                        CloseHandle(h);
                    }
                }
            }
        }
    }

    let notify = clash_process_exit_notifier();
    crate::cmd_obs::swallow("process", "start_clash_exit_watcher", "fd-clash-exit-watcher", std::thread::Builder::new()
        .name("fd-clash-exit-watcher".into())
        .spawn(move || {
            let mut prev_kernel_pids: HashSet<u32> = HashSet::new();
            let mut logged_access_denied = false;

            loop {
                let pids = list_clash_proxy_pids();
                let cur_kernel_pids: HashSet<u32> = pids
                    .iter()
                    .filter(|(_, name)| is_mihomo_kernel_exe(name))
                    .map(|(pid, _)| *pid)
                    .collect();

                // 若上轮已知的任意 Mihomo 内核 PID 在本轮已消失（含防抖窗口内退出或 SYSTEM 进程降级检出），立刻补发唤醒
                let vanished_kernel = prev_kernel_pids.iter().any(|p| !cur_kernel_pids.contains(p));
                prev_kernel_pids = cur_kernel_pids;
                if vanished_kernel {
                    invalidate_process_snapshot_cache();
                    logger::log_warn(
                        "radar",
                        "进程守望检测到已知 Mihomo 内核 PID 已消失，立即唤醒代理状态雷达",
                    );
                    notify.notify_one();
                }

                if pids.is_empty() {
                    std::thread::sleep(Duration::from_millis(1500));
                    continue;
                }

                let mut guard = HandleGuard(Vec::new());
                let mut denied_kernel_pids: Vec<u32> = Vec::new();
                let mut vanished_kernel_during_open = false;
                // R3-P2-1 修复：内核进程严格置顶且放宽上限至 64 (MAXIMUM_WAIT_OBJECTS)，防止 Electron 多进程 GUI 挤掉内核句柄
                let mut sorted_pids = pids;
                sorted_pids.sort_by_key(|(_, name)| usize::from(!is_mihomo_kernel_exe(name)));
                for (pid, name) in sorted_pids.into_iter().take(64) {
                    let is_kernel = is_mihomo_kernel_exe(&name);
                    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
                    if !h.is_null() {
                        guard.0.push((h, pid, name));
                    } else {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_ACCESS_DENIED && is_kernel {
                            denied_kernel_pids.push(pid);
                            if !logged_access_denied {
                                logged_access_denied = true;
                                logger::log_info(
                                    "radar",
                                    format!(
                                        "Mihomo 内核 {name} (pid={pid}) 以高权限/SYSTEM 运行导致 OpenProcess(SYNCHRONIZE) 被拒，已自动启用 250ms O(1) 零快照探活"
                                    ),
                                );
                            }
                        } else if err != ERROR_ACCESS_DENIED && is_kernel {
                            vanished_kernel_during_open = true;
                        }
                    }
                }

                // P2-1 + R3-P2-1 修复：仅当内核进程恰在快照到 OpenProcess 间微秒窗口退出时立即唤醒，并清空 prev_kernel_pids 防下一轮重复触发
                if vanished_kernel_during_open && !has_live_mihomo_kernel_process() {
                    prev_kernel_pids.clear();
                    invalidate_process_snapshot_cache();
                    logger::log_warn(
                        "radar",
                        "Win32 进程守望在打开句柄瞬间确认 Mihomo 内核进程已消失，立即唤醒代理状态雷达",
                    );
                    drop(guard);
                    notify.notify_one();
                    std::thread::sleep(Duration::from_millis(120));
                    continue;
                }

                if guard.0.is_empty() {
                    if !denied_kernel_pids.is_empty() {
                        // PERF-01c：8 × 250ms = 2000ms 内仅做 O(1) 单 PID 句柄探活，零 CreateToolhelp32Snapshot
                        for _ in 0..8 {
                            std::thread::sleep(Duration::from_millis(250));
                            if denied_kernel_pids.iter().any(|&kp| !is_pid_alive_fast_win32(kp)) {
                                prev_kernel_pids.clear();
                                invalidate_process_snapshot_cache();
                                logger::log_warn(
                                    "radar",
                                    "O(1) 探活捕获 SYSTEM Mihomo 内核进程已退出，毫秒级唤醒代理状态雷达",
                                );
                                notify.notify_one();
                                break;
                            }
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(800));
                    }
                    continue;
                }

                let raw_handles: Vec<HANDLE> = guard.0.iter().map(|(h, _, _)| *h).collect();
                let count = raw_handles.len() as u32;
                if !denied_kernel_pids.is_empty() {
                    // 同时存在可挂句柄的 GUI 与不可挂 SYNCHRONIZE 的 SYSTEM 内核：8 × 250ms 混合等待 + O(1) 探活，满 2s 才重扫全表
                    let mut triggered = false;
                    for _ in 0..8 {
                        let wait_res = unsafe {
                            WaitForMultipleObjects(count, raw_handles.as_ptr(), 0, 250)
                        };
                        if wait_res < count {
                            let idx = wait_res as usize;
                            let (_, exited_pid, ref exited_name) = guard.0[idx];
                            prev_kernel_pids.remove(&exited_pid);
                            invalidate_process_snapshot_cache();
                            logger::log_warn(
                                "radar",
                                format!(
                                    "Win32 内核进程退出事件捕获核心代理进程退出: {exited_name} (pid={exited_pid})，毫秒级唤醒代理状态雷达"
                                ),
                            );
                            triggered = true;
                            break;
                        }
                        if denied_kernel_pids.iter().any(|&kp| !is_pid_alive_fast_win32(kp)) {
                            prev_kernel_pids.clear();
                            invalidate_process_snapshot_cache();
                            logger::log_warn(
                                "radar",
                                "O(1) 探活捕获 SYSTEM Mihomo 内核进程已退出，毫秒级唤醒代理状态雷达",
                            );
                            triggered = true;
                            break;
                        }
                        if wait_res != WAIT_TIMEOUT {
                            break;
                        }
                    }
                    drop(guard);
                    if triggered {
                        notify.notify_one();
                        std::thread::sleep(Duration::from_millis(120));
                    }
                    continue;
                }

                // 正常提权态等待 2000ms 以定期吸收重载订阅后新生成的 Mihomo PID，并在任意句柄退出时 <1ms 立即返回
                let wait_res = unsafe {
                    WaitForMultipleObjects(count, raw_handles.as_ptr(), 0, 2000)
                };
                if wait_res < count {
                    let idx = wait_res as usize;
                    let (_, exited_pid, ref exited_name) = guard.0[idx];
                    prev_kernel_pids.remove(&exited_pid);
                    invalidate_process_snapshot_cache();
                    logger::log_warn(
                        "radar",
                        format!(
                            "Win32 内核进程退出事件捕获核心代理进程退出: {exited_name} (pid={exited_pid})，毫秒级唤醒代理状态雷达"
                        ),
                    );
                    drop(guard);
                    notify.notify_one();
                    std::thread::sleep(Duration::from_millis(120));
                } else if wait_res == WAIT_TIMEOUT {
                    drop(guard);
                } else if wait_res == WAIT_FAILED {
                    drop(guard);
                    std::thread::sleep(Duration::from_millis(1000));
                } else {
                    drop(guard);
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        }));
}

#[cfg(not(windows))]
pub fn start_clash_process_exit_watcher() {}

/// ND-07 + NET-P0-6：Windows 关机/注销极速强杀 + 休眠前 0ms 预锁防火墙 + 唤醒即时通知守望线程
#[cfg(windows)]
#[cfg(windows)]
static LAST_POWER_SUSPEND_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(windows)]
fn handle_power_suspend_signal(source: &str) {
    use std::sync::atomic::Ordering;
    if !POWER_PREBLOCK_ENABLED.load(Ordering::SeqCst) {
        return;
    }
    // 1.5s 去抖合并 S3 WM_POWERBROADCAST 与 S0 PowerRegisterSuspendResumeNotification 同次挂起双通知
    let now_ms = crate::state::now_epoch_ms();
    let prev_ms = LAST_POWER_SUSPEND_MS.load(Ordering::Acquire);
    if now_ms.saturating_sub(prev_ms) < 1_500 {
        return;
    }
    if LAST_POWER_SUSPEND_MS
        .compare_exchange(prev_ms, now_ms, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    // 睡前 2 秒硬超时窗口内严禁同步拉起 PowerShell，使用内存缓存+实时运行路径极速立墙并受世代号保护
    let applied = crate::killswitch::set_wake_preblock_rule_fast_for_suspend();
    crate::logger::log_warn(
        "wake_guard",
        format!(
            "NET-03 捕获系统即将进入待机/休眠 ({source})，已在睡前极速预挂防火墙出站锁 (fw={applied})"
        ),
    );
}

#[cfg(windows)]
fn handle_power_resume_signal() {
    // WAKE-01 修复：改用单调时钟 Instant 2500ms 去抖（免疫唤醒后 NTP w32time 向前跳钟），
    // 且不在信号源头盲目 bump WAKE_RULE_GENERATION（世代号统一由雷达主循环确认启动新 1A 恢复协程时递增，彻底根除孤儿世代永久残墙死锁）
    static LAST_RESUME_INSTANT: std::sync::OnceLock<std::sync::Mutex<Option<Instant>>> =
        std::sync::OnceLock::new();
    let lock = LAST_RESUME_INSTANT.get_or_init(|| std::sync::Mutex::new(None));
    {
        let mut guard = crate::killswitch::safety::lock_mutex_recover(lock, "wake_guard", "LAST_RESUME_INSTANT");
        if guard.is_some_and(|prev| prev.elapsed() < Duration::from_millis(2500)) {
            return;
        }
        *guard = Some(Instant::now());
    }
    LAST_POWER_RESUME_MS.store(crate::state::now_epoch_ms(), std::sync::atomic::Ordering::Release);
    power_resume_notifier().notify_one();
}

pub fn start_windows_shutdown_claude_killer() {
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
        WM_ENDSESSION, WM_POWERBROADCAST, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
    };

    #[repr(C)]
    struct DeviceNotifySubscribeParameters {
        callback: unsafe extern "system" fn(
            context: *const core::ffi::c_void,
            notify_type: u32,
            setting: *const core::ffi::c_void,
        ) -> u32,
        context: *mut core::ffi::c_void,
    }

    #[link(name = "powrprof")]
    extern "system" {
        fn PowerRegisterSuspendResumeNotification(
            flags: u32,
            recipient: *const core::ffi::c_void,
            registration_handle: *mut *mut core::ffi::c_void,
        ) -> u32;
    }

    const DEVICE_NOTIFY_CALLBACK_FLAG: u32 = 2;

    unsafe extern "system" fn modern_standby_power_callback(
        _context: *const core::ffi::c_void,
        notify_type: u32,
        _setting: *const core::ffi::c_void,
    ) -> u32 {
        if notify_type == PBT_APMSUSPEND {
            handle_power_suspend_signal("ModernStandby/PowerCallback");
        } else if notify_type == PBT_APMRESUMEAUTOMATIC || notify_type == PBT_APMRESUMESUSPEND {
            handle_power_resume_signal();
        }
        0
    }

    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    // WAKE-01：注册 Win8+/Win11 S0 Modern Standby（现代待机）系统级回调，彻底封堵合盖不发传统窗口 PBT_APMSUSPEND 的睡前零预锁盲区
    unsafe {
        let params = Box::new(DeviceNotifySubscribeParameters {
            callback: modern_standby_power_callback,
            context: null_mut(),
        });
        let raw_params = Box::into_raw(params);
        let mut reg_handle: *mut core::ffi::c_void = null_mut();
        let rc = PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK_FLAG,
            raw_params as *const core::ffi::c_void,
            &mut reg_handle,
        );
        if rc == 0 {
            crate::logger::log_info(
                "wake_guard",
                "已注册 Windows S0 Modern Standby (PowerRegisterSuspendResumeNotification) 挂起/唤醒双模保护",
            );
        } else {
            let _ = Box::from_raw(raw_params);
            crate::logger::log_warn(
                "wake_guard",
                format!("PowerRegisterSuspendResumeNotification 返回 code={rc}，使用传统 WM_POWERBROADCAST 守护"),
            );
        }
    }

    unsafe extern "system" fn shutdown_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_QUERYENDSESSION || (msg == WM_ENDSESSION && wparam != 0) {
            let (before, after) = terminate_claude_processes_fast();
            if before > 0 {
                crate::logger::log_warn(
                    "shutdown_guard",
                    format!(
                        "ND-07 捕获系统关机/注销事件 (msg=0x{msg:x})，已通过 Win32 原生极速强杀 Claude 进程树防退出裸连 (before={before} after={after})"
                    ),
                );
            }
            // 返回 1 (TRUE) 允许系统继续关机，绝不弹窗阻塞关机流程
            return 1;
        }
        if msg == WM_POWERBROADCAST {
            let event = wparam as u32;
            if event == PBT_APMSUSPEND {
                handle_power_suspend_signal("WM_POWERBROADCAST/PBT_APMSUSPEND");
                return 1;
            }
            if event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND {
                handle_power_resume_signal();
                return 1;
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    std::thread::spawn(|| unsafe {
        // 0x3FF 为非系统应用最高关机响应优先级，确保早于 Clash Verge 收到关机通知
        let _ = SetProcessShutdownParameters(0x3FF, 0);

        let hinstance = GetModuleHandleW(null());
        let class_name: Vec<u16> = "FDClaudeGuard_ShutdownGuard_v1\0".encode_utf16().collect();
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(shutdown_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        let atom = RegisterClassW(&wc);
        if atom == 0 {
            crate::logger::log_warn("shutdown_guard", "ND-07 RegisterClassW 返回 0（可能已注册或受限）");
        }
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            crate::logger::log_warn("shutdown_guard", "ND-07 关机守望隐藏窗口创建失败");
            return;
        }
        crate::logger::log_info("shutdown_guard", "ND-07 Windows 关机/注销极速强杀守望线程已就绪");
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, hwnd, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

#[cfg(not(windows))]
pub fn start_windows_shutdown_claude_killer() {}

/// Claude Desktop 客户端本机安装识别与版本快照（仅检测桌面端，不扫描 CLI）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeDesktopInstallInfo {
    pub installed: bool,
    pub version: Option<String>,
    /// 安装形态："msix"（商店/MSIX 包）或 "classic"（传统 exe 安装）
    pub install_kind: Option<String>,
    pub exe_path: Option<String>,
}

/// 规范化版本号展示：去除多余前导 v 与 MSIX 四段末尾的 `.0`（如 `0.10.28.0` -> `v0.10.28`）
pub fn format_claude_desktop_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 2 || !parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let normalized = if parts.len() == 4 && parts[3] == "0" {
        format!("{}.{}.{}", parts[0], parts[1], parts[2])
    } else {
        parts.join(".")
    };
    Some(format!("v{normalized}"))
}

/// 从 MSIX WindowsApps 路径提取包版本号（如 `...\WindowsApps\Claude_0.10.28.0_x64__pzs8sxrjxfjjc\app\claude.exe`）
pub fn extract_msix_version_from_path(path: &Path) -> Option<String> {
    let normalized = path.to_string_lossy().replace('/', "\\");
    for seg in normalized.split('\\') {
        let lower = seg.to_ascii_lowercase();
        if lower.contains("claude") && seg.contains('_') {
            for token in seg.split('_').skip(1) {
                if let Some(ver) = format_claude_desktop_version(token) {
                    return Some(ver);
                }
            }
        }
    }
    None
}

/// 从传统 Squirrel 安装目录的 `app-*` 子目录名中挑选最高版本号（零子进程、纯文件扫描）
pub fn extract_classic_app_version_in_dir(dir: &Path) -> Option<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return None;
    };
    let mut best: Option<(Vec<u64>, String)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(raw) = name.strip_prefix("app-").or_else(|| name.strip_prefix("app_")) else {
            continue;
        };
        let Some(formatted) = format_claude_desktop_version(raw) else {
            continue;
        };
        let nums: Vec<u64> = formatted
            .trim_start_matches('v')
            .split('.')
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if best.as_ref().map(|(b, _)| &nums > b).unwrap_or(true) {
            best = Some((nums, formatted));
        }
    }
    best.map(|(_, v)| v)
}

/// 探测本机 Claude Desktop 安装状态、安装形态（MSIX / 传统安装）与版本号
pub fn inspect_claude_desktop_install() -> ClaudeDesktopInstallInfo {
    let Some(exe_path) = resolve_claude_exe_path() else {
        return ClaudeDesktopInstallInfo::default();
    };
    let is_msix = is_msix_windows_apps_path(&exe_path);
    let install_kind = Some(if is_msix { "msix" } else { "classic" }.to_string());
    let version = if is_msix {
        extract_msix_version_from_path(&exe_path)
    } else {
        exe_path.parent().and_then(|parent| {
            // 若 exe 本身位于 app-x.y.z 目录内，优先直接解析该目录名，否则扫描其下的 app-* 子目录
            parent
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|name| name.strip_prefix("app-").or_else(|| name.strip_prefix("app_")))
                .and_then(format_claude_desktop_version)
                .or_else(|| extract_classic_app_version_in_dir(parent))
        })
    };
    ClaudeDesktopInstallInfo {
        installed: true,
        version,
        install_kind,
        exe_path: Some(exe_path.to_string_lossy().to_string()),
    }
}

/// Claude Desktop 降权启动目标（严格区分 MSIX 包激活与传统 exe 安装，双版本共存不串台）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaudeLaunchTarget {
    /// Windows MSIX / Store 安装版：通过 `explorer.exe shell:AppsFolder\<AUMID>` 以普通用户权限 + 完整 AppX 包身份激活
    MsixAppUserModelId { aumid: String, exe_path: PathBuf },
    /// 传统安装版（如 `%LOCALAPPDATA%\AnthropicClaude\Claude.exe`）：通过 `explorer.exe <exe>` 交由普通权限桌面外壳启动
    ClassicExe(PathBuf),
}

/// 判断可执行文件路径是否属于 Windows MSIX/Store `WindowsApps` 目录
pub fn is_msix_windows_apps_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    normalized.contains("\\windowsapps\\")
}

/// 校验 MSIX AppUserModelId（如 `Claude_pzs8sxrjxfjjc!Claude`）格式合法且不含命令注入字符
pub fn is_valid_msix_aumid(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((family, app_id)) = trimmed.split_once('!') else {
        return false;
    };
    if family.is_empty() || app_id.is_empty() || app_id.contains('!') {
        return false;
    }
    trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '!')
    })
}

/// 动态查询本机已安装 MSIX 版 Claude 的 AppUserModelId（绝不硬编码版本号与发布者哈希，且严格排除本工具自身）
pub fn resolve_claude_msix_aumid() -> Option<String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;
$hit = Get-StartApps | Where-Object { $_.AppID -match 'Claude' -and $_.AppID -match '!' -and $_.AppID -notmatch 'fdtools|claude-guard' } | Select-Object -First 1 -ExpandProperty AppID;
if ($hit) { Write-Output $hit; exit 0 }
foreach ($p in (Get-AppxPackage | Where-Object { $_.Name -match 'Anthropic|Claude' -and $_.PackageFamilyName -notmatch 'fdtools|claude-guard' })) {
  $manifest = Join-Path $p.InstallLocation 'AppxManifest.xml';
  if (Test-Path $manifest) {
    try {
      [xml]$xml = Get-Content $manifest -Raw -Encoding UTF8;
      $appId = $xml.Package.Applications.Application | Select-Object -First 1 -ExpandProperty Id;
      if ($appId) { Write-Output "$($p.PackageFamilyName)!$appId"; exit 0 }
    } catch {}
  }
}"#;
        let out = crate::config::system_command("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-Command", script])
            .output()
            .ok()?;
        let stdout = crate::startup_audit::decode_windows_cmd_output(&out.stdout);
        let candidate = stdout
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(ToString::to_string)?;
        if is_valid_msix_aumid(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// 根据现有 `resolve_claude_exe_path()` 命中路径精准分流：
/// - 命中 `\WindowsApps\` 时优先解析 MSIX AUMID 走 AppX 官方包激活；
/// - 命中传统安装目录时走普通 `.exe` 降权启动。
pub fn resolve_claude_launch_target() -> Option<ClaudeLaunchTarget> {
    let exe_path = resolve_claude_exe_path()?;
    if is_msix_windows_apps_path(&exe_path) {
        if let Some(aumid) = resolve_claude_msix_aumid() {
            return Some(ClaudeLaunchTarget::MsixAppUserModelId { aumid, exe_path });
        }
    }
    Some(ClaudeLaunchTarget::ClassicExe(exe_path))
}

/// 构造交由普通权限桌面外壳 `explorer.exe` 拉起的单一参数
pub fn build_unelevated_explorer_arg(target: &ClaudeLaunchTarget) -> String {
    match target {
        ClaudeLaunchTarget::MsixAppUserModelId { aumid, .. } => {
            format!("shell:AppsFolder\\{aumid}")
        }
        ClaudeLaunchTarget::ClassicExe(path) => path.to_string_lossy().to_string(),
    }
}

/// 解析受系统 ACL 保护的 `%SystemRoot%\explorer.exe` 绝对路径（杜绝管理员进程因 CWD 搜索顺序命中恶意相对名 `explorer.exe`）
pub fn resolve_system_explorer_exe() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        let mut roots: Vec<PathBuf> = Vec::with_capacity(3);
        if let Ok(nt) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ)
        {
            if let Ok(sr) = nt.get_value::<String, _>("SystemRoot") {
                if !sr.trim().is_empty() {
                    roots.push(PathBuf::from(sr.trim()));
                }
            }
        }
        if let Ok(sr) = std::env::var("SystemRoot") {
            if !sr.trim().is_empty() {
                roots.push(PathBuf::from(sr.trim()));
            }
        }
        roots.push(PathBuf::from(r"C:\Windows"));

        for root in roots {
            let candidate = root.join("explorer.exe");
            if candidate.is_file()
                && crate::config::ensure_no_reparse_point_in_path(
                    &candidate,
                    "校验系统 explorer.exe 路径失败",
                )
                .is_ok()
            {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 检测**当前登录会话**的 Windows 桌面外壳 `explorer.exe` 是否处于运行状态：
/// - 使用 `ProcessIdToSessionId` 严格限定为与当前进程相同的非 0 登录会话（杜绝多用户/RDP 跨会话误判与 Session 0 服务态提权）；
/// - 不依赖 `GetShellWindow()`，确保在 Tokio 后台线程及管理员提权态下同样稳定可靠，绝不误杀正常桌面启动。
pub fn is_windows_explorer_running() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        #[link(name = "kernel32")]
        extern "system" {
            fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
        }
        unsafe {
            let mut cur_session_id: u32 = 0;
            if ProcessIdToSessionId(std::process::id(), &mut cur_session_id) == 0
                || cur_session_id == 0
            {
                return false;
            }
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut alive = false;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    if name.eq_ignore_ascii_case("explorer.exe") {
                        let mut proc_session_id: u32 = 0;
                        if ProcessIdToSessionId(entry.th32ProcessID, &mut proc_session_id) != 0
                            && proc_session_id == cur_session_id
                        {
                            // Fail-Closed 精确镜像路径校验：仅接受真实 %SystemRoot%\explorer.exe，防同名伪造进程或收紧 DACL 绕过
                            let expected = crate::config::resolve_system_exe("explorer.exe")
                                .to_string_lossy()
                                .to_ascii_lowercase();
                            let path_ok = query_process_image_path_win32(entry.th32ProcessID)
                                .map(|p| p.trim().to_ascii_lowercase() == expected)
                                .unwrap_or(false);
                            if path_ok {
                                alive = true;
                                break;
                            }
                        }
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
            alive
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// ENV-01：在委托 `explorer.exe` 降权派生子进程前，定向向当前会话桌面外壳窗口（`GetShellWindow` 与 `Shell_TrayWnd`）
/// 同步发送 `WM_SETTINGCHANGE("Environment")`，强制常驻 `explorer.exe` 刷新其内存环境块，彻底杜绝外部已删注册表但未广播导致的脏代理/反代变量遗传。
pub fn refresh_shell_environment_sync() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowW, GetShellWindow, SendMessageTimeoutW, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
        };
        let env_wide: Vec<u16> = "Environment\0".encode_utf16().collect();
        let tray_cls: Vec<u16> = "Shell_TrayWnd\0".encode_utf16().collect();
        let shell_hwnd = GetShellWindow();
        let tray_hwnd = FindWindowW(tray_cls.as_ptr(), std::ptr::null());
        for hwnd in [shell_hwnd, tray_hwnd] {
            if !hwnd.is_null() {
                let mut res: usize = 0;
                let _ = SendMessageTimeoutW(
                    hwnd,
                    WM_SETTINGCHANGE,
                    0,
                    env_wide.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    1200,
                    &mut res,
                );
            }
        }
    }
}

/// 通过当前会话普通权限桌面外壳 `%SystemRoot%\explorer.exe` 降权启动 Claude Desktop：
/// - 彻底杜绝管理员进程直接 `Command::new(claude.exe).spawn()` 继承 High IL 权限或 CWD 劫持；
/// - 解决 Windows UIPI 拦截普通权限浏览器 `claude://` 授权回调与拖拽文件失效问题；
/// - MSIX 版同时保留完整 AppX Package Identity。
pub fn launch_claude_desktop_unelevated(target: &ClaudeLaunchTarget) -> Result<String, String> {
    #[cfg(windows)]
    {
        if !is_windows_explorer_running() {
            return Err(
                "未检测到当前桌面会话运行中的 Windows 桌面外壳（explorer.exe），无法安全降权拉起 Claude Desktop；请先恢复系统桌面或从开始菜单手动启动 Claude。".into(),
            );
        }
        let explorer_exe = resolve_system_explorer_exe().ok_or_else(|| {
            "无法定位受系统保护的 %SystemRoot%\\explorer.exe，已中止降权拉起 Claude Desktop。".to_string()
        })?;
        // 启动前强制定向刷新 explorer.exe 内存环境块，杜绝陈旧 HTTP_PROXY / ANTHROPIC_BASE_URL 遗传
        refresh_shell_environment_sync();
        invalidate_process_snapshot_cache();
        let arg = build_unelevated_explorer_arg(target);
        Command::new(&explorer_exe)
            .arg(&arg)
            .spawn()
            .map_err(|e| crate::cmd_obs::errm("process", "launch_claude_desktop_unelevated", format!("通过系统桌面外壳降权拉起 Claude Desktop 失败: {e}")))?;

        // 异步委派后做短暂进程确认（最多 2.5s），确认 claude.exe 已实际拉起；P2-2：0 进程绝不假报成功
        let mut observed_procs = 0usize;
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(250));
            let procs = list_claude_processes();
            if !procs.is_empty() {
                observed_procs = procs.len();
                break;
            }
        }
        if observed_procs == 0 {
            return Err(
                "已向 Windows 桌面外壳派发启动指令，但 2.5 秒内未观测到 Claude 进程启动；请检查 Claude Desktop 是否安装完整、是否正在更新或被安全软件拦截。".into(),
            );
        }
        let desc = match target {
            ClaudeLaunchTarget::MsixAppUserModelId { aumid, .. } => {
                format!("MSIX 普通用户激活（{aumid}，observed_procs={observed_procs}）")
            }
            ClaudeLaunchTarget::ClassicExe(path) => {
                format!(
                    "普通用户降权拉起（{}，observed_procs={observed_procs}）",
                    path.display()
                )
            }
        };
        Ok(desc)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Ok("非 Windows 平台跳过降权拉起".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_windows_tasklist_csv_accurately() {
        let sample = "\"Claude.exe\",\"12340\",\"Console\",\"1\",\"145,280 K\"\r\n\"Claude.exe\",\"12388\",\"Console\",\"1\",\"38,120 K\"\r\n\"notepad.exe\",\"999\",\"Console\",\"1\",\"5,000 K\"\r\n";
        let procs = parse_tasklist_csv(sample);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 12340);
        assert_eq!(procs[0].mem_kb, 145280);
        assert_eq!(procs[1].pid, 12388);
    }

    #[test]
    fn win32_process_enumeration_runs_without_error() {
        let start = Instant::now();
        let _procs = list_claude_processes();
        assert!(start.elapsed().as_millis() < 500);
    }

    #[test]
    fn filters_claude_tree_without_touching_unrelated_chrome_native_host() {
        let entries = vec![
            (100, 1, "chrome.exe".to_string()),
            (101, 100, "chrome-native-host.exe".to_string()),
            (200, 1, "Claude.exe".to_string()),
            (201, 200, "chrome-native-host.exe".to_string()),
            (300, 1, "claude-code.exe".to_string()),
        ];
        let matched = filter_claude_process_tree(&entries);
        let pids: Vec<u32> = matched.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&200));
        assert!(pids.contains(&201));
        assert!(pids.contains(&300));
        assert!(!pids.contains(&101));
    }

    #[test]
    fn kill_hold_lifecycle_respawn_extend_and_tx_lock() {
        let mut ctrl = KillHoldController::default();
        let t0 = Instant::now();

        ctrl.start_hold(45, "手动强杀", t0);
        let s0 = ctrl.snapshot_and_sweep(t0);
        assert!(s0.active);
        assert_eq!(s0.remaining_secs, 45);
        assert_eq!(s0.blocked_count, 0);

        // 10s 后拦截到复活，剩余 35s 顺延 +15s -> 50s
        let t1 = t0 + Duration::from_secs(10);
        ctrl.record_respawn_blocked(2, t1);
        let s1 = ctrl.snapshot_and_sweep(t1);
        assert!(s1.active);
        assert_eq!(s1.remaining_secs, 50);
        assert_eq!(s1.blocked_count, 2);

        // 事务级锁在倒计时耗尽后依然保持激活
        ctrl.acquire_tx_lock("快照还原中", t1);
        let t2 = t1 + Duration::from_secs(120);
        let s2 = ctrl.snapshot_and_sweep(t2);
        assert!(s2.active);
        assert!(s2.tx_locked);

        // 释放事务锁并衔接到 45s 盯防
        ctrl.release_tx_lock(Some(45), t2);
        let s3 = ctrl.snapshot_and_sweep(t2);
        assert!(s3.active);
        assert!(!s3.tx_locked);
        assert_eq!(s3.remaining_secs, 45);

        // 安全启动前优雅释放
        ctrl.release();
        let s4 = ctrl.snapshot_and_sweep(t2);
        assert!(!s4.active);
        assert_eq!(s4.remaining_secs, 0);
        assert_eq!(s4.blocked_count, 0);
    }

    #[test]
    fn clears_telemetry_directory_and_reports_freed_bytes() {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("event1.json");
        fs::write(&f1, b"1234567890").unwrap();
        let freed = clear_directory_contents(dir.path());
        assert_eq!(freed, 10);
        assert!(!f1.exists());
    }

    #[test]
    fn unelevated_launch_target_splits_msix_and_classic_safely() {
        assert!(is_msix_windows_apps_path(Path::new(
            r"C:\Program Files\WindowsApps\Claude_6.28899.6.0_x64__pzs8sxrjxfjjc\app\claude.exe"
        )));
        assert!(!is_msix_windows_apps_path(Path::new(
            r"C:\Users\demo\AppData\Local\AnthropicClaude\Claude.exe"
        )));

        assert!(is_valid_msix_aumid("Claude_pzs8sxrjxfjjc!Claude"));
        assert!(!is_valid_msix_aumid("Claude_pzs8sxrjxfjjc"));
        assert!(!is_valid_msix_aumid("Claude_pzs8sxrjxfjjc!Claude & calc"));
        assert!(!is_valid_msix_aumid("Claude_pzs8sxrjxfjjc!Claude\""));

        let msix = ClaudeLaunchTarget::MsixAppUserModelId {
            aumid: "Claude_pzs8sxrjxfjjc!Claude".into(),
            exe_path: PathBuf::from(
                r"C:\Program Files\WindowsApps\Claude_6.28899.6.0_x64__pzs8sxrjxfjjc\app\claude.exe",
            ),
        };
        assert_eq!(
            build_unelevated_explorer_arg(&msix),
            r"shell:AppsFolder\Claude_pzs8sxrjxfjjc!Claude"
        );

        let classic = ClaudeLaunchTarget::ClassicExe(PathBuf::from(
            r"C:\Users\demo\AppData\Local\AnthropicClaude\Claude.exe",
        ));
        assert_eq!(
            build_unelevated_explorer_arg(&classic),
            r"C:\Users\demo\AppData\Local\AnthropicClaude\Claude.exe"
        );
    }

    #[test]
    #[ignore = "真机只读验收：校验本机 MSIX Claude AUMID 解析与桌面外壳状态"]
    fn live_resolve_claude_msix_launch_target() {
        let target = resolve_claude_launch_target();
        let explorer_alive = is_windows_explorer_running();
        println!("target={target:?}, explorer_alive={explorer_alive}");
        assert!(explorer_alive, "Windows 桌面外壳 explorer.exe 应处于运行状态");
        assert!(target.is_some(), "本机应解析到 Claude 启动目标");
    }

    #[test]
    fn nd04_collect_firewall_targets_deduplicates_paths_case_insensitively() {
        let list = collect_claude_firewall_targets_from_candidates(vec![
            ("main".into(), PathBuf::from(r"C:\Apps\Claude\Claude.exe")),
            ("native_host".into(), PathBuf::from(r"C:\Apps\Claude\chrome-native-host.exe")),
            ("cli".into(), PathBuf::from(r"c:/apps/claude/claude.exe")),
            ("cli".into(), PathBuf::from(r"C:\Users\demo\.local\bin\claude.exe")),
        ]);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].0, "main");
        assert_eq!(list[1].0, "native_host");
        assert_eq!(list[2].0, "cli");
    }

    #[test]
    #[ignore = "真机只读验收：校验本机 Claude Desktop 安装识别与版本解析"]
    fn live_inspect_claude_desktop_install() {
        let info = inspect_claude_desktop_install();
        println!("claude_desktop_install={info:?}");
        if info.installed {
            assert!(info.exe_path.is_some(), "已安装时应返回真实可执行路径");
            assert!(
                matches!(info.install_kind.as_deref(), Some("msix") | Some("classic")),
                "安装形态应为 msix 或 classic"
            );
        }
    }

    #[test]
    fn extracts_claude_desktop_versions_from_msix_and_classic_dirs() {
        assert_eq!(
            extract_msix_version_from_path(Path::new(
                r"C:\Program Files\WindowsApps\Claude_0.10.28.0_x64__pzs8sxrjxfjjc\app\claude.exe"
            )),
            Some("v0.10.28".into())
        );
        assert_eq!(
            extract_msix_version_from_path(Path::new(
                r"C:\Program Files\WindowsApps\Claude_6.28899.6.0_x64__pzs8sxrjxfjjc\app\claude.exe"
            )),
            Some("v6.28899.6".into())
        );

        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("app-0.9.14")).unwrap();
        fs::create_dir_all(dir.path().join("app-0.10.28")).unwrap();
        fs::write(dir.path().join("app-0.9.14").join("claude.exe"), b"old").unwrap();
        fs::write(dir.path().join("app-0.10.28").join("claude.exe"), b"new").unwrap();
        assert_eq!(
            extract_classic_app_version_in_dir(dir.path()),
            Some("v0.10.28".into())
        );
        assert_eq!(
            resolve_best_classic_app_claude_exe(dir.path()),
            Some(dir.path().join("app-0.10.28").join("claude.exe"))
        );
    }

    #[test]
    fn v0418_redteam_kill_tree_catches_mcp_descendants_and_protects_shells() {
        let entries = vec![
            (100, 1, "Claude.exe".to_string()),
            (200, 100, "node.exe".to_string()),
            (201, 200, "python.exe".to_string()),
            (202, 100, "crashpad_handler.exe".to_string()),
            (203, 100, "explorer.exe".to_string()),
            (300, 1, "chrome.exe".to_string()),
            (301, 300, "chrome-native-host.exe".to_string()),
        ];
        let mut extra_seeds = HashSet::new();
        extra_seeds.insert(301); // 模拟通过官方路径命中的浏览器拉起 chrome-native-host.exe
        let killed = filter_claude_process_tree_for_kill(&entries, &extra_seeds);
        let pids: HashSet<u32> = killed.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&100));
        assert!(pids.contains(&200), "MCP node.exe 后代必须被捕获");
        assert!(pids.contains(&201), "MCP 孙进程 python.exe 必须被捕获");
        assert!(pids.contains(&202), "crashpad_handler.exe 必须被捕获");
        assert!(pids.contains(&301), "官方路径 chrome-native-host.exe 必须被捕获");
        assert!(!pids.contains(&203), "系统壳 explorer.exe 绝不得误杀");
        assert!(!pids.contains(&300), "宿主 chrome.exe 绝不得误杀");

        assert!(is_claude_install_image_path(
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__abc\app\chrome-native-host.exe",
            false
        ));
        assert!(!is_claude_install_image_path(
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__abc\app\resources\cowork-svc.exe",
            false
        ));
        assert!(is_claude_install_image_path(
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__abc\app\resources\cowork-svc.exe",
            true
        ));

        // 方案 A+：核心 Mihomo 内核与 GUI 壳分离判定（绝不误将 clash-verge-service.exe 算作活体代理）
        assert!(is_mihomo_kernel_exe("VERGE-MIHOMO.EXE"));
        assert!(is_mihomo_kernel_exe("mihomo.exe"));
        assert!(is_mihomo_kernel_exe("FlClashCore.exe"));
        assert!(!is_mihomo_kernel_exe("clash-verge.exe"), "GUI 壳滞后收尾绝不可拖死内核死亡 0ms 秒断");
        assert!(is_clash_proxy_core_exe("clash-verge.exe"));
        assert!(is_clash_proxy_core_exe("mihomo-party.exe"));
        assert!(!is_clash_proxy_core_exe("clash-verge-service.exe"));
        assert!(!is_clash_proxy_core_exe("Claude.exe"));
    }

    #[test]
    fn proc01_identifies_npm_and_bun_claude_code_cli_without_touching_dev_servers() {
        // 正例：Windows npm / bun / nvm 安装的 @anthropic-ai/claude-code
        assert!(is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#""C:\Program Files\nodejs\node.exe" "C:\Users\demo\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js" --resume"#
        ));
        assert!(is_claude_code_cli_interpreter_cmdline(
            "bun.exe",
            r#"C:\Users\demo\.bun\bin\bun.exe C:/Users/demo/.bun/install/global/node_modules/@anthropic-ai/claude-code/cli.mjs"#
        ));

        // 负例：绝不可误杀 Vite / Vitest / MCP Server / 本工具构建或其他 AI CLI
        assert!(!is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#""C:\Program Files\nodejs\node.exe" "C:\workspace\fd-claude-guard\node_modules\vite\bin\vite.js""#
        ));
        assert!(!is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#"node C:\project\node_modules\vitest\vitest.mjs run"#
        ));
        assert!(!is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#"node C:\Users\demo\AppData\Local\npm-cache\_npx\123\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js"#
        ));
        assert!(!is_claude_code_cli_interpreter_cmdline(
            "python.exe",
            r#"python C:\scripts\@anthropic-ai\claude-code\cli.js"#
        ));
        // Zone-A P1-4：用户 Prompt 参数含 "vitest" / "mcp-server" / "fd-claude-guard" 时绝不可豁免漏杀活跃 Claude Code CLI；
        // 普通 Node 工具将 @anthropic-ai\claude-code 作为后续数据参数读取时也绝不可误杀！
        assert!(is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#""C:\Program Files\nodejs\node.exe" --no-warnings "C:\Users\demo\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js" -p "fix vitest and mcp-server in fd-claude-guard""#
        ));
        assert!(!is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#"node C:\tools\read-pkg.js "C:\Users\demo\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\package.json""#
        ));

        // cli-spawn-host.exe 移出无条件 primary，仅在 Claude 父树或官方安装路径下匹配，防误杀无关同名进程
        assert!(!is_primary_claude_exe("cli-spawn-host.exe"));
        assert!(is_claude_helper_exe("cli-spawn-host.exe"));
        let entries = vec![
            (50, 1, "other-ide.exe".to_string()),
            (51, 50, "cli-spawn-host.exe".to_string()),
            (60, 1, "Claude.exe".to_string()),
            (61, 60, "cli-spawn-host.exe".to_string()),
        ];
        let matched = filter_claude_process_tree(&entries);
        let pids: HashSet<u32> = matched.iter().map(|p| p.pid).collect();
        assert!(!pids.contains(&51), "无关工具下的同名 cli-spawn-host.exe 绝不误判");
        assert!(pids.contains(&61), "Claude 父树下的 cli-spawn-host.exe 正常捕获");

        // VS Code / Cursor 扩展内置 native-binary/claude.exe 识别为官方安装路径
        assert!(is_claude_install_image_path(
            r"C:\Users\demo\.vscode\extensions\anthropic.claude-code-1.0.24\resources\native-binary\claude.exe",
            false
        ));

        // Win32 CommandLineToArgvW 双反斜杠结尾引号与 bun -c/--cwd 选项精确识别
        assert!(is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#"node -C "C:\custom cond\\" "C:\Users\demo\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js""#
        ));
        assert!(!is_claude_code_cli_interpreter_cmdline(
            "node.exe",
            r#"node "C:\workspace\tool.js" "C:\dir\\" "C:\Users\demo\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\package.json""#
        ));
        assert!(is_claude_code_cli_interpreter_cmdline(
            "bun.exe",
            r#"bun -c bunfig.toml --cwd "C:\proj\\" "C:\Users\demo\.bun\install\global\node_modules\@anthropic-ai\claude-code\cli.js""#
        ));

        // 进程来源端分类：区分桌面客户端 vs CLI（含 npm/bun 托管与 native-binary/local 安装）
        assert_eq!(classify_claude_process_surface("node.exe", None), "cli");
        assert_eq!(classify_claude_process_surface("bun.exe", None), "cli");
        assert_eq!(
            classify_claude_process_surface(
                "claude.exe",
                Some(r"C:\Users\demo\.claude\local\claude.exe")
            ),
            "cli"
        );
        assert_eq!(
            classify_claude_process_surface(
                "claude.exe",
                Some(r"C:\Users\demo\.vscode\extensions\anthropic.claude-code-1.0.24\resources\native-binary\claude.exe")
            ),
            "cli"
        );
        assert_eq!(
            classify_claude_process_surface(
                "claude.exe",
                Some(r"C:\Users\demo\AppData\Local\AnthropicClaude\app-0.9.0\claude.exe")
            ),
            "desktop"
        );
        assert_eq!(classify_claude_process_surface("claude.exe", None), "desktop");
    }

    #[test]
    fn orca_host_processes_are_protected_and_never_enter_kill_set() {
        for exe in ["orca.exe", "Orca.exe", "orca-sidecar.exe", "orca-terminal-host.exe"] {
            assert!(is_protected_shell_or_ide_exe(exe), "{exe} 必须受保护不可强杀");
        }
        let entries = vec![
            (100, 1, "orca.exe".to_string()),
            (101, 100, "orca-sidecar.exe".to_string()),
            (102, 101, "orca-terminal-host.exe".to_string()),
            (103, 102, "claude.exe".to_string()),
            (104, 103, "orca-terminal-host.exe".to_string()),
            (105, 103, "mcp-helper.exe".to_string()),
        ];
        let pids: HashSet<u32> = filter_claude_process_tree_for_kill(&entries, &HashSet::new())
            .into_iter()
            .map(|p| p.pid)
            .collect();
        assert!(pids.contains(&103) && pids.contains(&105));
        for protected_pid in [100, 101, 102, 104] {
            assert!(!pids.contains(&protected_pid), "Orca 进程 PID={protected_pid} 永不得进入强杀集");
        }
    }
}
