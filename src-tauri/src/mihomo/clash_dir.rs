//! Clash Verge Rev 配置目录与控制端配置探测（带硬超时、单飞锁与 `spawn_blocking` 异步入口）。
//!
//! B10 修复：
//! - 进程扫描 PowerShell 子进程加硬超时（3s），独立线程读取 stdout 防管道满死锁，超时强制 `kill` 并记 `timeout` 原因码；
//! - 缓存未命中时通过单飞锁串行化探测，并发调用方直接复用刚刷新的 30s 缓存，杜绝 PowerShell 风暴；
//! - 异步路径（`endpoint_probe`、`mihomo_request_inner`）统一经 `spawn_blocking` 执行，绝不阻塞 Tokio 工作线程。

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{log_throttle, parse_all_clash_config_dirs_from_cmdlines, parse_external_controller_and_secret_yaml};

const CLASH_DIR_CACHE_TTL: Duration = Duration::from_secs(30);
#[cfg(windows)]
const POWERSHELL_SCAN_TIMEOUT: Duration = Duration::from_secs(3);

/// 判断路径是否为真正的 Clash Verge Rev 用户配置目录（排除服务模式临时运行沙箱 `ProgramData\clash-verge-service\...\runtime`）
pub fn is_valid_clash_verge_config_dir(dir: &Path) -> bool {
    let lower = dir.to_string_lossy().to_ascii_lowercase();
    if lower.contains("clash-verge-service") {
        return false;
    }
    if !dir.is_dir() {
        return false;
    }
    dir.join("clash-verge.yaml").exists()
        || dir.join("profiles.yaml").exists()
        || dir.join("verge.yaml").exists()
}

/// 带硬超时执行外部命令并读取 stdout（独立线程抽干管道防死锁；Windows 绑定 Job Object 并在超时强制终结整棵进程树、不阻塞等孙进程句柄）。
pub(crate) fn run_command_stdout_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    event_name: &str,
) -> Result<Vec<u8>, String> {
    use std::io::Read;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| {
        log_throttle::failure(event_name, "io_error", "", None, format!("启动子进程失败: {e}"));
        format!("spawn_failed: {e}")
    })?;

    #[cfg(windows)]
    let mut job_guard = {
        use std::os::windows::io::AsRawHandle;
        match super::agy_infer_probe::win_job::ProcessJobGuard::create_and_assign_raw(Some(
            child.as_raw_handle(),
        )) {
            Ok(g) => Some(g),
            Err(e) => {
                log_throttle::swallow("clash_dir_job_assign_failed", "io_error", &e);
                None
            }
        }
    };

    let stdout_pipe = child.stdout.take();
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            if let Err(e) = pipe.read_to_end(&mut buf) {
                log_throttle::swallow("clash_dir_stdout_read_failed", "io_error", &e);
            }
        }
        buf
    });

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                let bytes = match reader_handle.join() {
                    Ok(b) => b,
                    Err(_) => {
                        log_throttle::failure(event_name, "io_error", "", None, "读取子进程 stdout 线程异常");
                        Vec::new()
                    }
                };
                return Ok(bytes);
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    #[cfg(windows)]
                    drop(job_guard.take()); // 立即关闭 Job Handle 由内核原子终结整棵子/孙进程树
                    if let Err(e) = child.kill() {
                        log_throttle::swallow("clash_dir_child_kill_failed", "io_error", &e);
                    }
                    if let Err(e) = child.wait() {
                        log_throttle::swallow("clash_dir_child_wait_failed", "io_error", &e);
                    }
                    drop(reader_handle);
                    let ms = started.elapsed().as_millis() as u64;
                    log_throttle::failure(
                        event_name,
                        "timeout",
                        "",
                        Some(ms),
                        format!("子进程执行超过 {}ms 已强杀中止", timeout.as_millis()),
                    );
                    return Err(format!("timeout_after_{}ms", timeout.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                #[cfg(windows)]
                drop(job_guard.take());
                if let Err(ke) = child.kill() {
                    log_throttle::swallow("clash_dir_child_kill_failed", "io_error", &ke);
                }
                if let Err(we) = child.wait() {
                    log_throttle::swallow("clash_dir_child_wait_failed", "io_error", &we);
                }
                drop(reader_handle);
                log_throttle::failure(event_name, "io_error", "", None, format!("等待子进程失败: {e}"));
                return Err(format!("wait_failed: {e}"));
            }
        }
    }
}

#[cfg(windows)]
fn detect_live_clash_verge_config_dir() -> Option<PathBuf> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = crate::config::system_command("powershell");
    cmd.creation_flags(CREATE_NO_WINDOW).args([
        "-NoProfile",
        "-Command",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-CimInstance Win32_Process -Filter \"Name LIKE '%mihomo%' OR Name LIKE '%clash-verge%'\" | ForEach-Object { $_.CommandLine; if ($_.ExecutablePath) { 'EXE::' + $_.ExecutablePath } }",
    ]);
    let raw_stdout = match run_command_stdout_with_timeout(
        &mut cmd,
        POWERSHELL_SCAN_TIMEOUT,
        "clash_process_scan_failed",
    ) {
        Ok(bytes) => bytes,
        Err(_) => return None,
    };
    let text = crate::startup_audit::decode_windows_cmd_output(&raw_stdout);
    let mut cmdlines = Vec::new();
    let mut exe_paths = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(p) = t.strip_prefix("EXE::") {
            exe_paths.push(PathBuf::from(p.trim()));
        } else {
            cmdlines.push(t.to_string());
        }
    }
    // 遍历全部 -d 候选目录，自动跳过 clash-verge-service 服务模式沙箱找到真正的用户配置目录
    for dir in parse_all_clash_config_dirs_from_cmdlines(&cmdlines) {
        if is_valid_clash_verge_config_dir(&dir) {
            return Some(dir);
        }
    }
    // 兼容 Clash Verge Rev 便携版：安装目录旁存在 .config\PORTABLE
    for exe in exe_paths {
        if let Some(parent) = exe.parent() {
            let portable = parent.join(".config").join("PORTABLE");
            if is_valid_clash_verge_config_dir(&portable) || portable.is_dir() {
                return Some(portable);
            }
        }
    }
    None
}

type CachedDirSlot = (Option<Instant>, Option<PathBuf>);

fn cached_dir_slot() -> &'static Mutex<CachedDirSlot> {
    static CACHED_DIR: OnceLock<Mutex<CachedDirSlot>> = OnceLock::new();
    CACHED_DIR.get_or_init(|| Mutex::new((None, None)))
}

fn dir_probe_singleflight() -> &'static Mutex<()> {
    static SF: OnceLock<Mutex<()>> = OnceLock::new();
    SF.get_or_init(|| Mutex::new(()))
}

fn try_read_cached_dir_from(
    slot: &Mutex<CachedDirSlot>,
    now: Instant,
    ttl: Duration,
) -> Option<Option<PathBuf>> {
    let guard = match slot.lock() {
        Ok(g) => g,
        Err(e) => {
            log_throttle::swallow("clash_dir_cache_poisoned", "io_error", &e);
            return None;
        }
    };
    let ts = guard.0?;
    if now.saturating_duration_since(ts) < ttl {
        match guard.1 {
            Some(ref p) if p.exists() => return Some(Some(p.clone())),
            None => return Some(None),
            _ => {}
        }
    }
    None
}

/// 纯单飞核心：并发缓存未命中时仅允许一个调用方运行 `probe_fn`，其余调用方复用刚写入的缓存。
pub(crate) fn resolve_with_singleflight_cache<F>(
    cache: &Mutex<CachedDirSlot>,
    singleflight: &Mutex<()>,
    ttl: Duration,
    probe_fn: F,
) -> Option<PathBuf>
where
    F: FnOnce() -> Option<PathBuf>,
{
    if let Some(hit) = try_read_cached_dir_from(cache, Instant::now(), ttl) {
        return hit;
    }
    let _sf_guard = match singleflight.lock() {
        Ok(g) => Some(g),
        Err(e) => {
            log_throttle::swallow("clash_dir_singleflight_poisoned", "io_error", &e);
            None
        }
    };
    // 双检锁：拿到单飞锁后再查一次缓存，避免前一个并发探测刚完成时重复拉起 PowerShell
    if let Some(hit) = try_read_cached_dir_from(cache, Instant::now(), ttl) {
        return hit;
    }
    let resolved = probe_fn();
    match cache.lock() {
        Ok(mut guard) => *guard = (Some(Instant::now()), resolved.clone()),
        Err(e) => log_throttle::swallow("clash_dir_cache_write_poisoned", "io_error", &e),
    }
    resolved
}

fn detect_clash_verge_config_dir_uncached() -> Option<PathBuf> {
    let default_dir = dirs::config_dir().map(|d| d.join("io.github.clash-verge-rev.clash-verge-rev"));
    #[cfg(windows)]
    let detected = detect_live_clash_verge_config_dir().or_else(|| {
        if default_dir
            .as_ref()
            .is_some_and(|d| d.join("clash-verge.yaml").exists() || d.join("profiles.yaml").exists())
        {
            return None;
        }
        let users_root = Path::new(r"C:\Users");
        let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
        if let Ok(rd) = std::fs::read_dir(users_root) {
            for entry in rd.flatten() {
                let cand = entry
                    .path()
                    .join("AppData")
                    .join("Roaming")
                    .join("io.github.clash-verge-rev.clash-verge-rev");
                let probe = cand.join("clash-verge.yaml");
                if let Ok(meta) = std::fs::metadata(&probe) {
                    if let Ok(mod_t) = meta.modified() {
                        if best.as_ref().is_none_or(|(bt, _)| mod_t > *bt) {
                            best = Some((mod_t, cand));
                        }
                    }
                }
            }
        }
        best.map(|(_, p)| p)
    });
    #[cfg(not(windows))]
    let detected: Option<PathBuf> = None;

    detected.or(default_dir)
}

/// Clash Verge Rev 真实配置目录（带 30s 缓存、3s PowerShell 硬超时与单飞合并）。
pub fn clash_verge_config_dir() -> Option<PathBuf> {
    resolve_with_singleflight_cache(
        cached_dir_slot(),
        dir_probe_singleflight(),
        CLASH_DIR_CACHE_TTL,
        detect_clash_verge_config_dir_uncached,
    )
}

/// 异步获取 Clash Verge Rev 配置目录：缓存命中时零阻塞直接返回，未命中时移交 `spawn_blocking`（单飞 + 硬超时）。
pub async fn clash_verge_config_dir_async() -> Option<PathBuf> {
    if let Some(hit) = try_read_cached_dir_from(cached_dir_slot(), Instant::now(), CLASH_DIR_CACHE_TTL) {
        return hit;
    }
    match tokio::task::spawn_blocking(clash_verge_config_dir).await {
        Ok(dir) => dir,
        Err(e) => {
            log_throttle::swallow("clash_dir_spawn_blocking_failed", "io_error", &e);
            None
        }
    }
}

type ClashExtCtrlCache = (PathBuf, u64, u64, (Option<String>, Option<String>));
static CLASH_EXT_CTRL_CACHE: OnceLock<Mutex<Option<ClashExtCtrlCache>>> = OnceLock::new();

fn read_external_controller_from_dir(dir: &Path) -> (Option<String>, Option<String>) {
    let yaml_path = dir.join("clash-verge.yaml");
    let meta = match std::fs::metadata(&yaml_path) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                log_throttle::swallow("clash_yaml_meta_failed", "io_error", &e);
            }
            return (None, None);
        }
    };
    let len = meta.len();
    let mtime = meta
        .modified()
        .map_err(|e| log_throttle::swallow("clash_yaml_mtime_failed", "io_error", &e))
        .ok() // swallow-ok: 已通过 map_err 留痕，mtime 不可读时按 0 回退重读
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()) // swallow-ok: 异常早于 1970 时间按 0 处理
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cache = CLASH_EXT_CTRL_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref p, c_mtime, c_len, ref val)) = *guard {
            if *p == yaml_path && c_mtime == mtime && c_len == len {
                return val.clone();
            }
        }
    }
    let raw = match crate::config::read_text_bounded_safe(&yaml_path, 8 * 1024 * 1024) {
        Ok(s) => s,
        Err(e) => {
            log_throttle::swallow("clash_yaml_read_failed", "io_error", &e);
            return (None, None);
        }
    };
    let parsed = parse_external_controller_and_secret_yaml(&raw);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((yaml_path, mtime, len, parsed.clone()));
    }
    parsed
}

/// 无阻塞读取最近一次已缓存的 `(external-controller, secret)`（供紧急短超时请求在 WMI 单飞重扫期间零等待兜底复用）。
pub(super) fn peek_cached_external_controller_and_secret() -> (Option<String>, Option<String>) {
    let Some(cache) = CLASH_EXT_CTRL_CACHE.get() else {
        return (None, None);
    };
    match cache.lock() {
        Ok(guard) => guard
            .as_ref()
            .map(|(_, _, _, val)| val.clone())
            .unwrap_or((None, None)),
        Err(e) => {
            log_throttle::swallow("clash_ext_ctrl_peek_poisoned", "io_error", &e);
            (None, None)
        }
    }
}

/// 带超时预算与无阻塞缓存兜底的 HTTP 控制端密钥解析：
/// - 防止无标准目录或 30s 缓存重扫时后台 WMI PowerShell 慢探测（最高 3s）饿死 2s 紧急断流请求；
/// - 仅在未配置 `external-controller` 或其地址与目标 `base` 同源时附加 `Bearer` 密钥，杜绝跨端口泄露。
pub(crate) async fn resolve_http_bearer_secret_bounded<Fut>(
    base: &str,
    budget: Duration,
    fetch_fut: Fut,
    peek_fn: impl FnOnce() -> (Option<String>, Option<String>),
) -> Option<String>
where
    Fut: std::future::Future<Output = (Option<String>, Option<String>)>,
{
    let (ctrl_opt, sec_opt) = tokio::time::timeout(budget, fetch_fut)
        .await
        .unwrap_or_else(|_| peek_fn());
    let sec = sec_opt.filter(|s| !s.is_empty())?;
    let base_norm = base.trim_end_matches('/');
    ctrl_opt
        .as_deref()
        .is_none_or(|c| c.trim_end_matches('/').eq_ignore_ascii_case(base_norm))
        .then_some(sec)
}

/// 异步读取 `clash-verge.yaml` 中的 `external-controller` 与 `secret`（全链路 `spawn_blocking`，绝不阻塞 Tokio 工作线程）。
pub(super) async fn read_clash_external_controller_and_secret_async() -> (Option<String>, Option<String>) {
    let Some(dir) = clash_verge_config_dir_async().await else {
        return (None, None);
    };
    match tokio::task::spawn_blocking(move || read_external_controller_from_dir(&dir)).await {
        Ok(res) => res,
        Err(e) => {
            log_throttle::swallow("clash_ext_ctrl_blocking_failed", "io_error", &e);
            (None, None)
        }
    }
}
