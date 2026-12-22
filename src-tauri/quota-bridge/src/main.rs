use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// 脱敏后落盘的状态栏额度结构（与主程序 statusline_bridge.rs 保持 100% 契约一致）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusLineQuotaFile {
    version: u32,
    captured_at_ms: i64,
    org_prefix8: Option<String>,
    five_hour_pct: Option<f64>,
    five_hour_resets_at: Option<String>,
    seven_day_pct: Option<f64>,
    seven_day_resets_at: Option<String>,
    model_display_name: Option<String>,
}

/// 链式透传配置（保留用户原本自定义的 statusLine 命令）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StatusLineChainConfig {
    captured_at_ms: i64,
    original_command: Option<String>,
}

/// 5h 滚动窗口最大允许超前时长（5 小时 + 15 分钟时钟误差宽限，防止异常或测试载荷污染真实数据）
const FIVE_HOUR_MAX_FUTURE_MS: i64 = 5 * 3_600_000 + 15 * 60_000;
/// 7d 滚动窗口最大允许超前时长（7 天 + 1 小时时钟误差宽限）
const SEVEN_DAY_MAX_FUTURE_MS: i64 = 7 * 86_400_000 + 60 * 60_000;
/// 同数值心跳续期写盘间隔（5 分钟）：与主程序 statusline_bridge.rs 保持 100% 契约一致，杜绝 CLI 重绘高频写盘
const SAME_VALUE_REFRESH_MS: i64 = 5 * 60_000;
/// 测试隔离目录环境变量（仅非提权态生效，防止发版冒烟/自动化测试污染用户生产数据目录）
const DATA_DIR_OVERRIDE_ENV: &str = "FD_QUOTA_BRIDGE_DATA_DIR";

fn now_epoch_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn default_app_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("FDClaudeGuard")
}

/// 解析 Windows System32 绝对路径下的系统命令（严禁裸名触发仓库 CWD 劫持 RCE）
#[cfg(windows)]
fn resolve_system32_exe(exe_name: &str) -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let candidate = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])).join(exe_name);
        if candidate.exists() {
            return candidate;
        }
    }
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let candidate = PathBuf::from(sysroot).join("System32").join(exe_name);
        if candidate.exists() {
            return candidate;
        }
    }
    PathBuf::from(r"C:\Windows\System32").join(exe_name)
}

/// 校验用户可控目录环境变量（`FD_QUOTA_BRIDGE_DATA_DIR` / `CLAUDE_CONFIG_DIR`）安全边界：
/// - 必须为标准本地盘符绝对路径，拒绝 UNC / 设备命名空间 / `..` / `.` / 盘符根 / 系统保护目录 / 重解析点
fn is_safe_local_dir(dir: &Path) -> bool {
    use std::path::Component;
    let raw = dir.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || !dir.is_absolute() || dir.parent().is_none() {
        return false;
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return false;
    }
    let normalized_sep = trimmed.replace('/', "\\");
    if normalized_sep.contains("\\\\") {
        return false;
    }
    let mut has_normal = false;
    for comp in dir.components() {
        match comp {
            Component::Prefix(p) => {
                use std::path::Prefix;
                if !matches!(p.kind(), Prefix::Disk(_)) {
                    return false;
                }
            }
            Component::RootDir => {}
            Component::Normal(_) => {
                has_normal = true;
            }
            Component::CurDir | Component::ParentDir => return false,
        }
    }
    if !has_normal || is_reparse_or_symlink_path(dir) {
        return false;
    }
    // 对最深已存在祖先执行 fs::canonicalize 归一化，彻底拦截 8.3 短路径（PROGRA~1/PROGRA~3）与尾随空格/点号绕过
    let resolved_path = {
        let mut probe = dir.to_path_buf();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        while !probe.exists() {
            let Some(name) = probe.file_name() else {
                break;
            };
            tail.push(name.to_os_string());
            if !probe.pop() {
                break;
            }
        }
        if probe.exists() {
            let Ok(mut canon) = fs::canonicalize(&probe) else {
                return false;
            };
            for seg in tail.into_iter().rev() {
                canon.push(seg);
            }
            canon
        } else {
            dir.to_path_buf()
        }
    };
    let norm_of = |p: &Path| -> String {
        let s = p.to_string_lossy().replace('/', "\\");
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        // 同时裁剪各段尾随空格/点号，防 Windows Win32 路径归一化绕过前缀比对
        stripped
            .trim_end_matches('\\')
            .split('\\')
            .map(|seg| seg.trim_end_matches([' ', '.']))
            .collect::<Vec<_>>()
            .join("\\")
            .to_ascii_lowercase()
    };
    let candidate_norms = [norm_of(dir), norm_of(&resolved_path)];
    if candidate_norms.iter().any(|n| n.is_empty() || n.ends_with(':')) {
        return false;
    }
    let mut blocked: Vec<String> = vec![
        r"c:\windows".into(),
        r"c:\program files".into(),
        r"c:\program files (x86)".into(),
        r"c:\programdata".into(),
    ];
    let mut push_blocked = |val: &str| {
        let s = val.trim().replace('/', "\\");
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let lower = stripped.trim_end_matches('\\').to_ascii_lowercase();
        if !lower.is_empty() && !blocked.contains(&lower) {
            blocked.push(lower);
        }
    };
    #[cfg(windows)]
    {
        // 通过权威 Win32 GetSystemDirectoryW 反推系统盘根目录（防非 C 盘安装或环境变量被污染）
        let sys32 = resolve_system32_exe("cmd.exe");
        if let Some(win_dir) = sys32.parent().and_then(|p| p.parent()) {
            push_blocked(&win_dir.to_string_lossy());
            if let Some(drive_root) = win_dir.parent() {
                let root_s = drive_root.to_string_lossy();
                let root_trim = root_s.trim_end_matches('\\');
                for sub in ["Windows", "Program Files", "Program Files (x86)", "ProgramData"] {
                    push_blocked(&format!(r"{root_trim}\{sub}"));
                }
            }
        }
    }
    for key in ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Ok(val) = std::env::var(key) {
            push_blocked(&val);
        }
    }
    for cand in &candidate_norms {
        for root in &blocked {
            if cand == root || cand.starts_with(&format!("{root}\\")) {
                return false;
            }
        }
    }
    true
}

/// 解析数据落盘目录：非提权态下允许通过 `FD_QUOTA_BRIDGE_DATA_DIR` 指定安全的本地绝对隔离目录，提权态严格忽略环境变量防劫持
fn resolve_data_dir_with(override_dir: Option<&str>, elevated: bool) -> PathBuf {
    if !elevated {
        if let Some(raw) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let candidate = PathBuf::from(raw);
            if is_safe_local_dir(&candidate) {
                return candidate;
            }
        }
    }
    default_app_data_dir()
}

fn app_data_dir() -> PathBuf {
    let env_dir = std::env::var(DATA_DIR_OVERRIDE_ENV).ok();
    resolve_data_dir_with(env_dir.as_deref(), is_current_process_elevated())
}

fn epoch_to_iso(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    let dt = if raw > 100_000_000_000 {
        DateTime::<Utc>::from_timestamp_millis(raw)
    } else {
        DateTime::<Utc>::from_timestamp(raw, 0)
    }?;
    Some(dt.to_rfc3339())
}

/// 严格规范化 `resets_at`（Fail-Closed）：
/// - 缺省、`null` 或纯空串返回 `Ok(None)`；
/// - 合法 RFC3339 或有效正时间戳返回 `Ok(Some(iso))`；
/// - 任意非空畸形字符串、负数/0、溢出时间戳或非法 JSON 类型一律返回 `Err(())` 整份拒收，杜绝静默降级为 `None` 绕过物理上界校验。
fn normalize_resets_at(val: Option<&Value>) -> Result<Option<String>, ()> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if DateTime::parse_from_rfc3339(trimmed).is_ok() {
            return Ok(Some(trimmed.to_string()));
        }
        if let Ok(num) = trimmed.parse::<i64>() {
            return epoch_to_iso(num).map(Some).ok_or(());
        }
        return Err(());
    }
    if let Some(n) = v.as_i64() {
        return epoch_to_iso(n).map(Some).ok_or(());
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f > 0.0 && f <= (i64::MAX as f64) {
            return epoch_to_iso(f.round() as i64).map(Some).ok_or(());
        }
        return Err(());
    }
    Err(())
}

fn extract_rate_bucket(bucket: Option<&Value>) -> Result<(Option<f64>, Option<String>), ()> {
    let Some(obj) = bucket.and_then(|v| v.as_object()) else {
        return Ok((None, None));
    };
    let pct = obj
        .get("used_percentage")
        .or_else(|| obj.get("usedPercentage"))
        .or_else(|| obj.get("utilization"))
        .or_else(|| obj.get("pct"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 100.0));
    let resets = normalize_resets_at(obj.get("resets_at").or_else(|| obj.get("resetsAt")))?;
    Ok((pct, resets))
}

fn read_current_cli_org_prefix8() -> Option<String> {
    let path = std::env::var("CLAUDE_CONFIG_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|dir| is_safe_local_dir(dir))
        .map(|dir| dir.join(".claude.json"))
        .filter(|p| p.exists())
        .or_else(|| dirs::home_dir().map(|h| h.join(".claude.json")))?;
    if is_reparse_or_symlink_path(&path) {
        return None;
    }
    let file = fs::File::open(&path).ok()?;
    let mut buf = Vec::new();
    // 与主程序 statusline_bridge 保持一致（8 MiB 上限），防止重度用户大 `.claude.json` 静默丢失项目历史
    file.take(8 * 1024 * 1024 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > 8 * 1024 * 1024 {
        return None;
    }
    let raw = String::from_utf8_lossy(&buf);
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let org = val
        .get("oauthAccount")
        .and_then(|o| o.get("organizationUuid"))
        .and_then(|v| v.as_str())?;
    let trimmed = org.trim();
    let prefix: String = trimmed.chars().take(8).collect();
    if prefix.chars().count() == 8 {
        Some(prefix.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_reset_out_of_bounds(resets_at: Option<&str>, now_ms: i64, max_future_ms: i64) -> bool {
    let Some(iso) = resets_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| dt.timestamp_millis().saturating_sub(now_ms) > max_future_ms)
        .unwrap_or(true)
}

fn parse_stdin_payload(raw: &str, now_ms: i64) -> Option<StatusLineQuotaFile> {
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let rl = val.get("rate_limits").or_else(|| val.get("rateLimits"))?;
    let (five_pct, five_resets) =
        extract_rate_bucket(rl.get("five_hour").or_else(|| rl.get("fiveHour"))).ok()?;
    let (seven_pct, seven_resets) =
        extract_rate_bucket(rl.get("seven_day").or_else(|| rl.get("sevenDay"))).ok()?;
    // 任一窗口重置时间超出物理上界（如 5h 窗口 > 5h15m 或 7d 窗口 > 7d1h）即判定整份载荷异常，整体拒收防污染
    if is_reset_out_of_bounds(five_resets.as_deref(), now_ms, FIVE_HOUR_MAX_FUTURE_MS)
        || is_reset_out_of_bounds(seven_resets.as_deref(), now_ms, SEVEN_DAY_MAX_FUTURE_MS)
    {
        return None;
    }
    if five_pct.is_none() && seven_pct.is_none() {
        return None;
    }
    let model_display_name = val
        .get("model")
        .and_then(|m| m.get("display_name").or_else(|| m.get("displayName")))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(48).collect::<String>())
        .filter(|s| !s.is_empty());

    Some(StatusLineQuotaFile {
        version: 1,
        captured_at_ms: now_ms,
        org_prefix8: read_current_cli_org_prefix8(),
        five_hour_pct: five_pct,
        five_hour_resets_at: five_resets,
        seven_day_pct: seven_pct,
        seven_day_resets_at: seven_resets,
        model_display_name,
    })
}

#[cfg(windows)]
fn atomic_replace_file_win32(src: &Path, dst: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    extern "system" {
        fn MoveFileExW(existing_file_name: *const u16, new_file_name: *const u16, flags: u32)
            -> i32;
    }
    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) != 0
    }
}

fn is_reparse_or_symlink_path(path: &Path) -> bool {
    fn normalize_cmp(p: &Path) -> String {
        let raw = p.to_string_lossy().replace('/', "\\");
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped.trim_end_matches('\\').to_ascii_lowercase()
    }
    fn is_public_ancestor(dir: &Path) -> bool {
        let cur = normalize_cmp(dir);
        let mut roots: Vec<PathBuf> = Vec::with_capacity(8);
        if let Some(home) = dirs::home_dir() {
            if let Some(up) = home.parent() {
                roots.push(up.to_path_buf());
            }
            roots.push(home.join("AppData"));
            roots.push(home);
        }
        if let Some(local) = dirs::data_local_dir() {
            roots.push(local);
        }
        if let Some(roam) = dirs::config_dir() {
            roots.push(roam);
        }
        roots.push(std::env::temp_dir());
        roots.iter().any(|r| normalize_cmp(r) == cur)
    }
    fn check(p: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(p) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
        false
    }
    if check(path) {
        return true;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.parent().is_none() || dir.as_os_str().is_empty() || is_public_ancestor(dir) {
            break;
        }
        if check(dir) {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn atomic_write_text(path: &Path, text: &str) {
    if is_reparse_or_symlink_path(path) {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if is_reparse_or_symlink_path(path) {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp.{}.{nanos:09x}", std::process::id()));
    let write_ok = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
        .is_ok();
    if write_ok {
        #[cfg(windows)]
        let moved = atomic_replace_file_win32(&tmp, path);
        #[cfg(not(windows))]
        let moved = fs::rename(&tmp, path).is_ok();
        if !moved {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(windows)]
fn is_current_process_elevated() -> bool {
    use std::ffi::c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            // Fail-Closed：无法确认非提权态时保守拒绝链式执行用户命令
            return true;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevation as *mut TokenElevation).cast::<c_void>(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok == 0 || elevation.token_is_elevated != 0
    }
}

#[cfg(not(windows))]
fn is_current_process_elevated() -> bool {
    false
}

fn forward_to_original_chain(chain_path: &Path, raw_stdin: &str) -> Option<Vec<u8>> {
    // 环境变量深度守卫防短名/包装脚本自递归
    if std::env::var_os("FD_QUOTA_BRIDGE_CHAIN").is_some() {
        return None;
    }
    // R2-P1-2：若本进程处于管理员提权态，严禁执行用户可写目录里的原始链式命令（彻底阻断提权跳板）
    if is_current_process_elevated() {
        return None;
    }
    if is_reparse_or_symlink_path(chain_path) {
        return None;
    }
    let file = fs::File::open(chain_path).ok()?;
    let mut raw_bytes = Vec::new();
    file.take(256 * 1024 + 1).read_to_end(&mut raw_bytes).ok()?;
    if raw_bytes.len() > 256 * 1024 {
        return None;
    }
    let raw = String::from_utf8(raw_bytes).ok()?;
    let cfg: StatusLineChainConfig = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let orig_cmd = cfg.original_command?.trim().to_string();
    if orig_cmd.is_empty()
        || orig_cmd.contains("--statusline-bridge")
        || orig_cmd.to_ascii_lowercase().contains("fd-quota-bridge")
    {
        return None;
    }

    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut c = Command::new(resolve_system32_exe("cmd.exe"));
        // P1-10：使用 /S /C "{orig_cmd}" 严格剥离最外层双引号，完整保留内部含空格的双引号路径与参数
        c.raw_arg(format!("/S /C \"{orig_cmd}\""));
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", &orig_cmd]);
        c
    };

    let mut child = cmd
        .env("FD_QUOTA_BRIDGE_CHAIN", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // P2-1 + P1-B7 + Zone-B P2-2：通过有界 sync_channel + recv_timeout 异步排空 stdout，即使外层 cmd.exe 退出后其派生的后台子进程继承持有 stdout 句柄不关闭，也绝不卡死在 join()
    let stdout_rx = child.stdout.take().map(|mut out| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            // 收集前 64KB 返回给 statusLine，并继续排空丢弃剩余输出，防子进程输出 >64KB 时管道写满死锁拖满 8s 超时
            if let Err(err) = (&mut out).take(64 * 1024).read_to_end(&mut buf) {
                eprintln!("[fd-quota-bridge] 读取原状态栏 stdout 失败: {err}");
            }
            if let Err(err) = tx.send(buf) {
                eprintln!("[fd-quota-bridge] 回传原状态栏 stdout 失败: {err}");
            }
            if let Err(err) = io::copy(&mut out, &mut io::sink()) {
                eprintln!("[fd-quota-bridge] 排空原状态栏剩余 stdout 失败: {err}");
            }
        });
        rx
    });
    if let Some(mut stdin) = child.stdin.take() {
        let payload = raw_stdin.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        });
    }
    // ANTI-IOC-01：与主程序保持一致，放宽用户原自定义状态栏脚本等待上限至 8 秒，超时优雅放弃等待不暴力 taskkill 用户脚本树
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let wait_rem = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(std::time::Duration::from_millis(300));
                let bytes = stdout_rx
                    .and_then(|rx| rx.recv_timeout(wait_rem).ok())
                    .unwrap_or_default();
                if status.success() && !bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    return Some(bytes);
                }
                return None;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

fn opt_pct_same(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => (x - y).abs() < 1e-6,
        _ => false,
    }
}

/// 低频去重写盘判定（与主程序 statusline_bridge.rs 保持 100% 一致）：
/// 仅当首次写入、核心额度字段变化、时钟回拨或满 5 分钟心跳续期时才执行原子落盘
fn should_persist_quota(
    existing: Option<&StatusLineQuotaFile>,
    incoming: &StatusLineQuotaFile,
) -> bool {
    let Some(prev) = existing else {
        return true;
    };
    let same_core = prev.org_prefix8 == incoming.org_prefix8
        && opt_pct_same(prev.five_hour_pct, incoming.five_hour_pct)
        && prev.five_hour_resets_at == incoming.five_hour_resets_at
        && opt_pct_same(prev.seven_day_pct, incoming.seven_day_pct)
        && prev.seven_day_resets_at == incoming.seven_day_resets_at
        && prev.model_display_name == incoming.model_display_name;
    if !same_core {
        return true;
    }
    let elapsed_ms = incoming.captured_at_ms.saturating_sub(prev.captured_at_ms);
    !(0..SAME_VALUE_REFRESH_MS).contains(&elapsed_ms)
}

fn load_existing_quota(path: &Path) -> Option<StatusLineQuotaFile> {
    if is_reparse_or_symlink_path(path) {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(256 * 1024 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > 256 * 1024 {
        return None;
    }
    let raw = String::from_utf8(buf).ok()?;
    serde_json::from_str::<StatusLineQuotaFile>(raw.trim_start_matches('\u{feff}')).ok()
}

/// 同值跳过计数文件最大字节上限（1 MiB），与主程序 statusline_bridge.rs 保持 100% 契约一致
const SKIP_COUNTER_MAX_BYTES: u64 = 1024 * 1024;

/// 校验已打开追加句柄非重解析点/目录、无硬链接（Windows nNumberOfLinks <= 1）且体积未超上限（防硬链接追加攻击与 TOCTOU）
fn is_safe_append_file_handle(file: &fs::File) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct FileTime {
            dw_low_date_time: u32,
            dw_high_date_time: u32,
        }
        #[repr(C)]
        struct ByHandleFileInformation {
            dw_file_attributes: u32,
            ft_creation_time: FileTime,
            ft_last_access_time: FileTime,
            ft_last_write_time: FileTime,
            dw_volume_serial_number: u32,
            n_file_size_high: u32,
            n_file_size_low: u32,
            n_number_of_links: u32,
            n_file_index_high: u32,
            n_file_index_low: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(
                h_file: *mut core::ffi::c_void,
                lp_file_information: *mut ByHandleFileInformation,
            ) -> i32;
        }
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return false;
        }
        if (info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
            return false;
        }
        let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        info.n_number_of_links <= 1 && size < SKIP_COUNTER_MAX_BYTES
    }
    #[cfg(not(windows))]
    {
        let Ok(meta) = file.metadata() else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return false;
            }
        }
        meta.is_file() && meta.len() < SKIP_COUNTER_MAX_BYTES
    }
}

/// 记录一次 statusLine 同值跳过：向 `metrics/statusline-skip.cnt` 追加 1 字节
/// （放在子目录中可避免触发主进程非递归 FindFirstChangeNotificationW 假唤醒，拒绝重解析点与硬链接）
fn record_same_value_skip_at(path: &Path) {
    if is_reparse_or_symlink_path(path) {
        return;
    }
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if is_reparse_or_symlink_path(path) {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() >= SKIP_COUNTER_MAX_BYTES {
            return;
        }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        if !is_safe_append_file_handle(&f) {
            return;
        }
        let _ = f.write_all(b"1");
    }
}

/// stdin 载荷单次读取上限（256 KB）
const STDIN_MAX_BYTES: usize = 256 * 1024;

fn main() {
    let mut raw_bytes = Vec::new();
    if let Err(err) = io::stdin()
        .take((STDIN_MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw_bytes)
    {
        eprintln!("[fd-quota-bridge] 读取 stdin 失败: {err}");
        return;
    }
    if raw_bytes.len() > STDIN_MAX_BYTES {
        eprintln!(
            "[fd-quota-bridge] stdin 载荷超过 {} 字节上限已截断，跳过解析与链式转发以防透传残缺 JSON",
            STDIN_MAX_BYTES
        );
        return;
    }
    let raw = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("[fd-quota-bridge] stdin 非有效 UTF-8，跳过解析与链式转发: {err}");
            return;
        }
    };
    let data_dir = app_data_dir();
    let quota_path = data_dir.join("statusline-quota.json");
    let chain_path = data_dir.join("statusline-chain.json");
    let skip_counter_path = data_dir.join("metrics").join("statusline-skip.cnt");

    if !raw.trim().is_empty() {
        if let Some(parsed) = parse_stdin_payload(&raw, now_epoch_ms_i64()) {
            let existing = load_existing_quota(&quota_path);
            if should_persist_quota(existing.as_ref(), &parsed) {
                if let Ok(json_text) = serde_json::to_string_pretty(&parsed) {
                    atomic_write_text(&quota_path, &json_text);
                }
            } else {
                record_same_value_skip_at(&skip_counter_path);
            }
        }
        if let Some(forwarded) = forward_to_original_chain(&chain_path, &raw) {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(&forwarded);
            let _ = stdout.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stdin_payload_handles_standard_and_camel_fields() {
        let raw = r#"{"rate_limits":{"five_hour":{"used_percentage":42.5,"resets_at":1796260000},"seven_day":{"used_percentage":18.0}},"model":{"display_name":"Claude Opus"}}"#;
        let parsed = parse_stdin_payload(raw, 1_796_250_000_000).expect("should parse");
        assert_eq!(parsed.five_hour_pct, Some(42.5));
        assert_eq!(parsed.seven_day_pct, Some(18.0));
        assert_eq!(parsed.model_display_name.as_deref(), Some("Claude Opus"));
    }

    #[test]
    fn utf8_multibyte_org_prefix_does_not_panic() {
        let s = "中文组织标识符测试1234";
        let prefix: String = s.trim().chars().take(8).collect();
        assert_eq!(prefix.chars().count(), 8);
    }

    #[test]
    fn elevation_check_links_and_runs_cleanly() {
        let _ = is_current_process_elevated();
    }

    #[test]
    fn parse_stdin_payload_rejects_out_of_bounds_reset_windows() {
        // 复现线上污染场景：5h 重置时间距当前超过 20 小时，即使 7d 在 4 天内也必须整份拒收
        let now_ms = 1_796_614_215_106i64; // 2026-12-07T03:30:15Z
        let poisoned_5h = r#"{"rate_limits":{"five_hour":{"used_percentage":27.4,"resets_at":"2026-12-08T00:00:00Z"},"seven_day":{"used_percentage":15.0,"resets_at":"2026-12-12T00:00:00Z"}}}"#;
        assert!(
            parse_stdin_payload(poisoned_5h, now_ms).is_none(),
            "5h 窗口超过 5h15m 时必须整份拒收防污染"
        );

        // 7d 重置时间超过 7d1h（10 天后）同样必须整份拒收
        let poisoned_7d = r#"{"rate_limits":{"five_hour":{"used_percentage":3.0,"resets_at":"2026-12-07T06:20:00Z"},"seven_day":{"used_percentage":1.0,"resets_at":"2026-12-18T00:00:00Z"}}}"#;
        assert!(
            parse_stdin_payload(poisoned_7d, now_ms).is_none(),
            "7d 窗口超过 7d1h 时必须整份拒收防污染"
        );

        // 合法 5h(2h50m后) + 7d(4d后) 必须正常通过
        let valid_payload = r#"{"rate_limits":{"five_hour":{"used_percentage":3.0,"resets_at":"2026-12-07T06:20:00Z"},"seven_day":{"used_percentage":0.0,"resets_at":"2026-12-11T18:00:00Z"}}}"#;
        let parsed = parse_stdin_payload(valid_payload, now_ms).expect("合法窗口应正常解析");
        assert_eq!(parsed.five_hour_pct, Some(3.0));
        assert_eq!(parsed.seven_day_pct, Some(0.0));
    }

    #[test]
    fn resolve_data_dir_isolates_only_when_non_elevated_and_absolute() {
        let isolated = std::env::temp_dir().join("fd-quota-bridge-test-isolated");
        let isolated_str = isolated.to_string_lossy().to_string();
        assert_eq!(
            resolve_data_dir_with(Some(&isolated_str), false),
            isolated,
            "非提权态绝对隔离目录必须生效"
        );
        assert_eq!(
            resolve_data_dir_with(Some(&isolated_str), true),
            default_app_data_dir(),
            "管理员提权态必须忽略环境变量，严防劫持"
        );
        assert_eq!(
            resolve_data_dir_with(Some("relative/path"), false),
            default_app_data_dir(),
            "相对路径必须拒绝并回退默认目录"
        );
        assert_eq!(
            resolve_data_dir_with(Some(r"\\attacker\share\fd"), false),
            default_app_data_dir(),
            "UNC 网络路径必须拒绝"
        );
        assert_eq!(
            resolve_data_dir_with(Some(r"C:\Temp\..\Windows\System32"), false),
            default_app_data_dir(),
            "含 .. 穿越段必须拒绝"
        );
        assert_eq!(
            resolve_data_dir_with(Some(r"C:\Windows\Temp"), false),
            default_app_data_dir(),
            "系统保护目录必须拒绝"
        );
        assert_eq!(
            resolve_data_dir_with(Some(r"C:\PROGRA~1\FDTest"), false),
            default_app_data_dir(),
            "8.3 短路径 PROGRA~1 必须经 canonicalize 拦截"
        );
        assert_eq!(
            resolve_data_dir_with(Some(r"C:\ProgramData.\FDTest"), false),
            default_app_data_dir(),
            "尾随点号/空格绕过 ProgramData 必须拦截"
        );
        assert!(
            is_reset_out_of_bounds(Some("not-a-timestamp"), 1_796_614_215_106, FIVE_HOUR_MAX_FUTURE_MS),
            "非空畸形 RFC3339 必须 Fail-Closed 拦截"
        );
        // 端到端 parse_stdin_payload 必须整份拒收非空畸形、负数/0、超大溢出与非标类型 resets_at
        let now_ms = 1_796_614_215_106i64;
        for bad_payload in [
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":"not-a-date"}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":99999999999999999}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":-1}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":0}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":{}}}}"#,
        ] {
            assert!(
                parse_stdin_payload(bad_payload, now_ms).is_none(),
                "异常 resets_at 载荷必须端到端整份拒收: {bad_payload}"
            );
        }
    }

    #[test]
    fn should_persist_quota_throttles_unchanged_redraws() {
        let base = StatusLineQuotaFile {
            version: 1,
            captured_at_ms: 1_796_800_000_000,
            org_prefix8: Some("a4722ea6".into()),
            five_hour_pct: Some(28.0),
            five_hour_resets_at: Some("2026-12-09T10:30:00Z".into()),
            seven_day_pct: Some(28.0),
            seven_day_resets_at: Some("2026-12-12T18:00:00Z".into()),
            model_display_name: Some("Claude Opus".into()),
        };
        assert!(should_persist_quota(None, &base));

        let mut redraw = base.clone();
        redraw.captured_at_ms += 10_000;
        assert!(!should_persist_quota(Some(&base), &redraw));

        let mut changed = base.clone();
        changed.captured_at_ms += 10_000;
        changed.five_hour_pct = Some(30.0);
        assert!(should_persist_quota(Some(&base), &changed));

        let mut heartbeat = base.clone();
        heartbeat.captured_at_ms += SAME_VALUE_REFRESH_MS;
        assert!(should_persist_quota(Some(&base), &heartbeat));

        // 同值跳过计数落盘验证（隔离临时目录，零污染生产目录）
        let ts = now_epoch_ms_i64();
        let tmp_dir = std::env::temp_dir().join(format!(
            "fd-quota-bridge-skip-test-{}-{ts}",
            std::process::id()
        ));
        let skip_path = tmp_dir.join("metrics").join("statusline-skip.cnt");
        record_same_value_skip_at(&skip_path);
        record_same_value_skip_at(&skip_path);
        assert_eq!(fs::metadata(&skip_path).map(|m| m.len()).unwrap_or(0), 2);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
