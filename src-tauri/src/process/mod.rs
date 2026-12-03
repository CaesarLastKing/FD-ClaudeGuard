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

/// 判断进程名是否属于 Claude 关联主程序
pub fn is_primary_claude_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "claude.exe" | "claude-code.exe" | "claude-code" | "claude_desktop.exe"
    )
}

/// 判断进程名是否属于 Claude 可能衍生的关联辅助进程（需配合父进程校验防误杀）
pub fn is_claude_helper_exe(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "chrome-native-host.exe" | "claude-ssh.exe" | "claude-helper.exe"
    )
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
fn list_claude_processes_win32() -> Vec<ClaudeProcessInfo> {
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

    filter_claude_process_tree(&raw_entries)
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

/// 强杀 Claude 进程树（跳过 onQuitCleanup 丢弃内存待传队列），可选清扫 ~/.claude/telemetry/
pub fn kill_claude_process_tree(clean_telemetry: bool) -> KillReport {
    let procs = list_claude_processes();
    let before = procs.len() as u32;

    #[cfg(windows)]
    if before > 0 {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("taskkill")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/F", "/T", "/IM", "Claude.exe"])
            .output();
        for p in &procs {
            if !p.name.eq_ignore_ascii_case("Claude.exe") {
                let _ = Command::new("taskkill")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args(["/F", "/T", "/PID", &p.pid.to_string()])
                    .output();
            }
        }
    }

    let telemetry_cleared_bytes = if clean_telemetry {
        clear_claude_telemetry_cache()
    } else {
        0
    };

    let after = list_claude_processes().len() as u32;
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

/// 清空 ~/.claude/telemetry/ 目录内所有离线缓存文件并返回释放字节数
pub fn clear_claude_telemetry_cache() -> u64 {
    let Some(dir) = dirs::home_dir().map(|h| h.join(".claude").join("telemetry")) else {
        return 0;
    };
    clear_directory_contents(&dir)
}

pub fn clear_directory_contents(dir: &Path) -> u64 {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return 0;
    };
    // 严禁跟随符号链接 / NTFS Junction，防止递归误删外部目录
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return 0;
    }
    let mut cleared = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                cleared += clear_directory_contents(&path);
                let _ = fs::remove_dir(&path);
            } else if meta.is_file() {
                let sz = meta.len();
                if fs::remove_file(&path).is_ok() {
                    cleared += sz;
                }
            }
        }
    }
    cleared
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
        let out = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; foreach ($p in (Get-AppxPackage | Where-Object { $_.Name -match 'Anthropic|Claude' -and $_.PackageFamilyName -notmatch 'fdtools|claude-guard' })) { if ($p.InstallLocation) { $hit = Get-ChildItem -Path $p.InstallLocation -Filter 'Claude.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName; if ($hit) { Write-Output $hit; break } } }",
            ])
            .output()
            .ok()?;
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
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

/// ND-04：解析全部需要防火墙出站锁定的 Claude 相关可执行文件（Desktop `Claude.exe` + 官方桥接 `chrome-native-host.exe` + 独立 CLI `claude.exe`）
pub fn resolve_all_claude_firewall_targets() -> Vec<(String, PathBuf)> {
    let mut raw: Vec<(String, PathBuf)> = Vec::new();

    // 1. 主客户端 Claude.exe（唯一 "main" 槽位：MSIX 保留 MSIX 主程序；传统 Squirrel 版优先替换为最高版本 app-*\claude.exe，绝不双压 "main" 互相删规则）
    if let Some(main_exe) = resolve_claude_exe_path() {
        let effective_main = if !is_msix_windows_apps_path(&main_exe) {
            main_exe
                .parent()
                .and_then(resolve_best_classic_app_claude_exe)
                .unwrap_or(main_exe)
        } else {
            main_exe
        };
        // 顺带在同一安装目录下查找官方 chrome-native-host.exe
        if let Some(parent) = effective_main.parent() {
            for rel in [
                parent.join("chrome-native-host.exe"),
                parent.join("resources").join("chrome-native-host.exe"),
            ] {
                if rel.exists() {
                    raw.push(("native_host".into(), rel));
                    break;
                }
            }
            if !raw.iter().any(|(slot, _)| slot == "native_host") {
                if let Some(grand) = parent.parent() {
                    let g_native = grand.join("chrome-native-host.exe");
                    if g_native.exists() {
                        raw.push(("native_host".into(), g_native));
                    }
                }
            }
        }
        raw.push(("main".into(), effective_main));
    }

    // 2. 传统 AppData\Local\AnthropicClaude\app-*\chrome-native-host.exe 补查
    if !raw.iter().any(|(slot, _)| slot == "native_host") {
        if let Some(local) = dirs::data_local_dir() {
            let base = local.join("AnthropicClaude");
            if let Ok(entries) = fs::read_dir(&base) {
                for e in entries.flatten() {
                    let candidate = e.path().join("chrome-native-host.exe");
                    if candidate.exists() {
                        raw.push(("native_host".into(), candidate));
                        break;
                    }
                }
            }
        }
    }

    // 3. 独立安装的 Claude Code CLI 二进制（~/.local/bin/claude.exe、%USERPROFILE%\.claude\local\claude.exe 等）
    if let Some(home) = dirs::home_dir() {
        let cli_candidates = [
            home.join(".local").join("bin").join("claude.exe"),
            home.join(".claude").join("local").join("claude.exe"),
            home.join(".bun").join("bin").join("claude.exe"),
        ];
        for cand in cli_candidates {
            if cand.exists() {
                raw.push(("cli".into(), cand));
                break;
            }
        }
    }

    collect_claude_firewall_targets_from_candidates(raw)
}

/// ND-07：纯 Win32 原生极速强杀 Claude 进程（零子进程创建、耗时 <2ms，专用于关机/注销阶段）
#[cfg(windows)]
fn terminate_claude_processes_fast() -> (u32, u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let procs = list_claude_processes();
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
    (before, before.saturating_sub(terminated))
}

/// ND-07：Windows 关机 / 注销前极速先杀 Claude 守望线程（提升关机通知优先级 + 隐藏顶级窗口监听 WM_QUERYENDSESSION，绝不阻塞系统关机）
#[cfg(windows)]
pub fn start_windows_shutdown_claude_killer() {
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
    };

    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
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
                        "ND-07 捕获系统关机/注销事件 (msg=0x{msg:x})，已通过 Win32 原生极速强杀 Claude 防退出裸连 (before={before} after={after})"
                    ),
                );
            }
            // 返回 1 (TRUE) 允许系统继续关机，绝不弹窗阻塞关机流程
            return 1;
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
        let out = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-Command", script])
            .output()
            .ok()?;
        let candidate = String::from_utf8_lossy(&out.stdout)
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

/// 检测 Windows 桌面外壳 `explorer.exe` 是否处于运行状态（Win32 Toolhelp 快照，零弹窗）
pub fn is_windows_explorer_running() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        unsafe {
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
                        alive = true;
                        break;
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

/// 通过桌面普通权限外壳 `explorer.exe` 降权启动 Claude Desktop：
/// - 彻底杜绝管理员进程直接 `Command::new(claude.exe).spawn()` 继承 High IL 权限；
/// - 解决 Windows UIPI 拦截普通权限浏览器 `claude://` 授权回调与拖拽文件失效问题；
/// - MSIX 版同时保留完整 AppX Package Identity。
pub fn launch_claude_desktop_unelevated(target: &ClaudeLaunchTarget) -> Result<String, String> {
    #[cfg(windows)]
    {
        if !is_windows_explorer_running() {
            return Err(
                "未检测到运行中的 Windows 桌面外壳（explorer.exe），无法安全降权拉起 Claude Desktop；请先恢复系统桌面或从开始菜单手动启动 Claude。".into(),
            );
        }
        let arg = build_unelevated_explorer_arg(target);
        Command::new("explorer.exe")
            .arg(&arg)
            .spawn()
            .map_err(|e| format!("通过系统桌面外壳降权拉起 Claude Desktop 失败: {e}"))?;

        // 异步委派后做短暂进程确认（最多 2.5s），确认 claude.exe 已实际拉起
        let mut observed_procs = 0usize;
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(250));
            let procs = list_claude_processes();
            if !procs.is_empty() {
                observed_procs = procs.len();
                break;
            }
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
}
