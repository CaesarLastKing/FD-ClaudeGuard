//! Claude Code 原生 `statusLine` 零依赖被动额度桥接模块（F-12）。
//!
//! 核心原则：
//! 1. **零额外外网请求、零封号风险**：仅被动接收 Claude Code（v2.1.80+）每次正常对话后通过 `stdin`
//!    推送的官方 `rate_limits` JSON（含 `five_hour` / `seven_day` 百分比与精确 `resets_at`）；
//! 2. **零外部脚本依赖、无黑窗闪烁**：由主程序入口在 GUI 初始化前拦截 `--statusline-bridge` 直接同步执行，
//!    `<10ms` 原子落盘到 `%LOCALAPPDATA%\FDClaudeGuard\statusline-quota.json`；
//! 3. **链式无损透传 + First-Write-Wins 可撤回**：若用户原本配置了自定义 `statusLine`，原样转发 `stdin`/`stdout`
//!    不破坏原有状态栏，且开启前锁定首次基线，关闭或撤回时 100% 干净还原 `~/.claude/settings.json`。
//!
//! 可观测性（AGENTS.md 第 5 节）说明：`run_statusline_bridge_cli` 及其调用链（stdin 解析、配额落盘、链式透传）运行在
//! 每次状态栏重绘都新起的短命子进程里，`stdout` 即状态栏通道，且异步日志写线程随进程退出不可靠、进程内节流也无法跨进程，
//! 故该热路径**刻意不记日志**（吞错点均以行尾注释写明理由）；GUI 侧的开关/还原/状态检测失败则经 `obs` 留痕。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use super::atomic_write_text;

/// 命令行拦截参数（在 `main.rs` 最顶部早于 Tauri 初始化拦截）
pub const STATUSLINE_BRIDGE_ARG: &str = "--statusline-bridge";
/// NSIS 卸载前无窗快速清理参数（仅精准还原指向本工具的 statusLine 并移除桥接缓存，不触发外部链式命令）
pub const UNINSTALL_CLEANUP_ARG: &str = "--uninstall-cleanup";

/// 最大读取 `stdin` 字节上限（256KB），防止异常超大流拖慢退出
const MAX_STDIN_BYTES: u64 = 256 * 1024;
/// 同数值心跳续期写盘间隔（5 分钟）：CLI 终端重绘频繁触发 statusLine 时，数值未变则跳过写盘，彻底杜绝无意义磁盘抖动与 OS 假唤醒
pub const STATUSLINE_SAME_VALUE_REFRESH_MS: i64 = 5 * 60_000;
/// 5h 滚动窗口最大允许超前时长（5 小时 + 15 分钟时钟误差宽限，拦截异常或脏重置时间）
pub const FIVE_HOUR_MAX_FUTURE_MS: i64 = 5 * 3_600_000 + 15 * 60_000;
/// 7d 滚动窗口最大允许超前时长（7 天 + 1 小时时钟误差宽限）
pub const SEVEN_DAY_MAX_FUTURE_MS: i64 = 7 * 86_400_000 + 60 * 60_000;

/// 单一真源校验：判断重置时间是否超出对应额度窗口的物理上界（例如 5h 窗口超过 5h15m 必为异常数据；非空畸形 RFC3339 严格 Fail-Closed 拦截）
pub fn is_quota_reset_out_of_bounds(
    resets_at: Option<&str>,
    now_ms: i64,
    max_future_ms: i64,
) -> bool {
    let Some(iso) = resets_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| dt.timestamp_millis().saturating_sub(now_ms) > max_future_ms)
        .unwrap_or(true)
}

/// 落盘的脱敏官方 `statusLine` 额度快照（绝不含聊天正文、本地路径与凭据）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StatusLineQuotaFile {
    pub version: u32,
    pub captured_at_ms: i64,
    #[serde(default)]
    pub org_prefix8: Option<String>,
    pub five_hour_pct: Option<f64>,
    pub five_hour_resets_at: Option<String>,
    pub seven_day_pct: Option<f64>,
    pub seven_day_resets_at: Option<String>,
    #[serde(default)]
    pub model_display_name: Option<String>,
}

/// 链式透传配置：保存用户原本的 `statusLine` 以便桥接执行后透明转发
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusLineChainConfig {
    pub captured_at_ms: i64,
    pub original_command: Option<String>,
}

/// 默认桥接额度快照路径：`%LOCALAPPDATA%\FDClaudeGuard\statusline-quota.json`
pub fn default_statusline_quota_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("FDClaudeGuard").join("statusline-quota.json")
}

/// 默认链式透传配置路径：`%LOCALAPPDATA%\FDClaudeGuard\statusline-chain.json`
pub fn default_statusline_chain_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("FDClaudeGuard").join("statusline-chain.json")
}

/// 同值跳过轻量观测计数文件路径：`%LOCALAPPDATA%\FDClaudeGuard\metrics\statusline-skip.cnt`
/// 放在 `metrics` 子目录下，配合主进程 `FindFirstChangeNotificationW(bWatchSubtree=0)` 非递归监听，绝不触发 OS 假唤醒
pub fn default_statusline_skip_counter_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("FDClaudeGuard")
        .join("metrics")
        .join("statusline-skip.cnt")
}

/// 同值跳过计数文件最大字节上限（1 MiB），以及按小时对账后的轮转清理阈值（512 KiB）
const STATUSLINE_SKIP_COUNTER_MAX_BYTES: u64 = 1024 * 1024;
const STATUSLINE_SKIP_COUNTER_COMPACT_BYTES: u64 = 512 * 1024;

/// 记录一次 statusLine 同值跳过（追加 1 字节，零读改写竞态、零临时文件、拒绝重解析点）
pub fn record_statusline_same_value_skip_at(path: &Path) {
    if crate::config::ensure_no_reparse_point_in_path(path, "statusLine 同值跳过计数路径异常")
        .is_err()
    {
        return;
    }
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if crate::config::ensure_no_reparse_point_in_path(path, "statusLine 同值跳过计数路径异常")
        .is_err()
    {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if crate::config::is_reparse_or_symlink_meta(&meta)
            || !meta.is_file()
            || meta.len() >= STATUSLINE_SKIP_COUNTER_MAX_BYTES
        {
            return;
        }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        if !crate::config::is_safe_append_file_handle(
            &f,
            STATUSLINE_SKIP_COUNTER_MAX_BYTES.saturating_sub(1),
        ) {
            crate::logger::log_failure(
                "statusline_bridge",
                "skip_counter_unsafe_handle",
                "security_rejected",
                None,
                "statusLine 同值跳过计数文件句柄安全复检未通过（硬链接/重解析点/超限），已拒绝写入",
                None,
            );
            return;
        }
        let _ = f.write_all(b"1"); // 热路径独立进程：不记日志（见模块级说明），丢一次计数仅影响统计
    }
}

/// 读取当前累计的 statusLine 同值跳过计数（文件字节长度即为累计次数；拒绝重解析点）
pub fn read_statusline_same_value_skip_count_at(path: &Path) -> u64 {
    if crate::config::ensure_no_reparse_point_in_path(path, "读取 statusLine 同值跳过计数异常")
        .is_err()
    {
        return 0;
    }
    fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// 读取默认路径的累计 statusLine 同值跳过次数（供主进程额度同步按小时做差值统计）
pub fn read_default_statusline_same_value_skip_count() -> u64 {
    read_statusline_same_value_skip_count_at(&default_statusline_skip_counter_path())
}

/// 读取并在体积达到 512 KiB 时安全轮转清理同值跳过计数文件，返回 `(count, compacted)`
pub fn read_and_compact_default_statusline_skip_count() -> (u64, bool) {
    let path = default_statusline_skip_counter_path();
    let count = read_statusline_same_value_skip_count_at(&path);
    if count >= STATUSLINE_SKIP_COUNTER_COMPACT_BYTES
        && crate::config::remove_file_safe(&path).is_ok()
    {
        return (count, true);
    }
    (count, false)
}

fn now_epoch_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 严格将 Unix 秒/毫秒时间戳或 RFC3339 字符串规范化为 ISO-8601 UTC 字符串（Fail-Closed）：
/// 仅缺省 / `null` / 空串返回 `Ok(None)`；非空畸形字符串、负数/0、溢出时间戳或非法类型返回 `Err(())` 整份拒收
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

fn epoch_to_iso(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    // 大于 1e11 视为毫秒，否则视为秒
    let dt = if raw > 100_000_000_000 {
        DateTime::<Utc>::from_timestamp_millis(raw)
    } else {
        DateTime::<Utc>::from_timestamp(raw, 0)
    }?;
    Some(dt.to_rfc3339())
}

/// 从 `rate_limits` 子对象中提取百分比（0..=100）与规范化重置时间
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

/// 从本机受安全校验的 `CLAUDE_CONFIG_DIR/.claude.json` 或 `~/.claude.json` 快速读取当前 `oauthAccount.organizationUuid` 前 8 位（防多号串账）
fn read_current_cli_org_prefix8() -> Option<String> {
    let path = crate::config::resolve_claude_json_path()?;
    let raw = crate::config::read_text_bounded_safe(&path, 8 * 1024 * 1024).ok()?;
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

/// 纯函数：解析 Claude Code 推入 `stdin` 的 `statusLine` JSON，仅提取脱敏白名单额度字段
pub fn parse_statusline_stdin_payload(
    raw: &str,
    now_ms: i64,
    org_prefix8: Option<String>,
) -> Option<StatusLineQuotaFile> {
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let rl = val.get("rate_limits").or_else(|| val.get("rateLimits"))?;
    let (five_pct, five_resets) =
        extract_rate_bucket(rl.get("five_hour").or_else(|| rl.get("fiveHour"))).ok()?;
    let (seven_pct, seven_resets) =
        extract_rate_bucket(rl.get("seven_day").or_else(|| rl.get("sevenDay"))).ok()?;
    // 任一窗口重置时间超出物理上界（如 5h > 5h15m 或 7d > 7d1h）即判定整份载荷异常，整体拒收防污染
    if is_quota_reset_out_of_bounds(five_resets.as_deref(), now_ms, FIVE_HOUR_MAX_FUTURE_MS)
        || is_quota_reset_out_of_bounds(seven_resets.as_deref(), now_ms, SEVEN_DAY_MAX_FUTURE_MS)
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
        org_prefix8,
        five_hour_pct: five_pct,
        five_hour_resets_at: five_resets,
        seven_day_pct: seven_pct,
        seven_day_resets_at: seven_resets,
        model_display_name,
    })
}

/// 若用户原本配置了自定义 `statusLine` 命令，将其透明链式转发并回传 `stdout`
/// ACC-P1-4：若当前进程处于管理员提权态，严禁执行用户可写目录里的链式命令（阻断普通用户→管理员提权跳板）
fn forward_chained_statusline(raw_stdin: &str, chain_path: &Path) {
    // Fail-Closed：只要当前进程处于管理员提权态或令牌状态未知，严禁执行用户可写目录里的链式命令
    if crate::rollback::is_current_process_elevated_fail_closed() {
        return;
    }
    let Ok(raw_chain) = crate::config::read_text_bounded_safe(chain_path, 256 * 1024) else {
        return;
    };
    let Ok(cfg) = serde_json::from_str::<StatusLineChainConfig>(raw_chain.trim_start_matches('\u{feff}')) else {
        return;
    };
    let Some(orig_cmd) = cfg.original_command.as_deref().map(str::trim) else {
        return;
    };
    if orig_cmd.is_empty()
        || orig_cmd.contains(STATUSLINE_BRIDGE_ARG)
        || orig_cmd.to_ascii_lowercase().contains("fd-quota-bridge")
    {
        return;
    }

    if std::env::var_os("FD_QUOTA_BRIDGE_CHAIN").is_some() {
        return;
    }
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut c = crate::config::system_command("cmd.exe");
        c.creation_flags(CREATE_NO_WINDOW)
            .raw_arg(format!("/S /C \"{orig_cmd}\""));
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", orig_cmd]);
        c
    };

    let Ok(mut child) = cmd
        .env("FD_QUOTA_BRIDGE_CHAIN", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };

    // P2-1 + P1-B7 + Zone-B P2-2：通过有界 sync_channel + recv_timeout 异步排空 stdout，免疫后台派生子进程继承持有 stdout 句柄导致 join() 永久卡死
    let stdout_rx = child.stdout.take().map(|mut out| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            // 收集前 64KB 返回给 statusLine，并继续排空丢弃剩余输出，防子进程输出 >64KB 时管道写满死锁拖满 8s 超时
            let _ = (&mut out).take(64 * 1024).read_to_end(&mut buf); // 热路径：链式子进程读失败按空输出透传，不记日志
            let _ = tx.send(buf); // 接收端已超时放弃时发送必然失败，属预期
            let _ = std::io::copy(&mut out, &mut std::io::sink()); // 热路径：排空超 64KB 剩余 stdout 防管道写满死锁，失败无须记日志
        });
        rx
    });
    if let Some(mut child_in) = child.stdin.take() {
        let payload = raw_stdin.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = child_in.write_all(&payload); // 子进程提前退出导致管道关闭，属预期
        });
    }
    // ANTI-IOC-01：放宽用户原自定义 statusLine 脚本等待上限至 8 秒，超时仅放弃等待立即返回，绝不暴力 taskkill /F /T 强杀用户大仓库慢速 git 脚本
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let wait_rem = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(std::time::Duration::from_millis(300));
                let bytes = stdout_rx
                    .and_then(|rx| rx.recv_timeout(wait_rem).ok())
                    .unwrap_or_default();
                if !bytes.is_empty() {
                    let _ = std::io::stdout().write_all(&bytes); // stdout 即状态栏通道，写失败无处可报
                    let _ = std::io::stdout().flush(); // 同上
                }
                break;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => break,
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

/// 纯函数：判定新收到的 `statusLine` 额度快照是否需要原子落盘（低频去重节流）：
/// - 首次落盘，或组织/百分比/重置时间/模型名任一核心字段发生变化 → 立即落盘；
/// - 核心字段完全一致且距上次落盘不足 5 分钟（且无时钟回拨）→ 跳过写盘，避免 CLI 重绘刷屏写盘与唤醒后台监听；
/// - 距上次落盘已满 5 分钟 → 续期时间戳 1 次。
pub fn should_persist_statusline_quota(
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
    !(0..STATUSLINE_SAME_VALUE_REFRESH_MS).contains(&elapsed_ms)
}

fn load_existing_statusline_quota(path: &Path) -> Option<StatusLineQuotaFile> {
    let raw = crate::config::read_text_bounded_safe(path, 256 * 1024).ok()?;
    serde_json::from_str::<StatusLineQuotaFile>(raw.trim_start_matches('\u{feff}')).ok()
}

/// 命令行无窗入口：由 `main.rs` 在 GUI 初始化前调用，`<10ms` 完成去重落盘并安全退出
pub fn run_statusline_bridge_cli() {
    let mut buf = String::new();
    let stdin = std::io::stdin();
    let _ = stdin.take(MAX_STDIN_BYTES).read_to_string(&mut buf); // 热路径：读失败/非 UTF-8 时 buf 为空即整体跳过

    if !buf.trim().is_empty() {
        let now_ms = now_epoch_ms_i64();
        let org_prefix8 = read_current_cli_org_prefix8();
        if let Some(parsed) = parse_statusline_stdin_payload(&buf, now_ms, org_prefix8) {
            let target = default_statusline_quota_path();
            let existing = load_existing_statusline_quota(&target);
            if should_persist_statusline_quota(existing.as_ref(), &parsed) {
                if let Ok(text) = serde_json::to_string_pretty(&parsed) {
                    let _ = atomic_write_text(&target, &text, "写入 statusline-quota.json 失败"); // 热路径独立进程：日志写线程随进程退出不可靠，失败表现为额度快照缺失（GUI 侧 scan 已有读取失败留痕）
                }
            } else {
                record_statusline_same_value_skip_at(&default_statusline_skip_counter_path());
            }
        }
        forward_chained_statusline(&buf, &default_statusline_chain_path());
    }
}

/// 构造写入 `~/.claude/settings.json` 的 `statusLine.command` 字符串
pub fn build_bridge_command_string(exe_path: &Path) -> String {
    format!("\"{}\" {}", exe_path.display(), STATUSLINE_BRIDGE_ARG)
}

/// 从 `statusLine` JSON 值中提取命令行字符串（兼容 `{ type: "command", command: "..." }` 与字符串写法）
fn extract_statusline_command(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.trim().to_string()).filter(|x| !x.is_empty());
    }
    val.get("command")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|x| !x.is_empty())
}

/// 优先解析主程序同目录的独立无 UAC 桥接可执行文件（`fd-quota-bridge.exe`），
/// 彻底规避非管理员 Claude Code 终端拉起带 `requireAdministrator` 清单的主程序时触发 Windows 740 权限拒绝；
/// 开发态若同目录不存在则回退至主程序自身。
pub fn resolve_bridge_executable_path(main_exe: &Path) -> PathBuf {
    #[cfg(windows)]
    const SIDECAR_NAME: &str = "fd-quota-bridge.exe";
    #[cfg(not(windows))]
    const SIDECAR_NAME: &str = "fd-quota-bridge";

    if let Some(dir) = main_exe.parent() {
        let sidecar = dir.join(SIDECAR_NAME);
        if sidecar.exists() {
            return sidecar;
        }
    }
    main_exe.to_path_buf()
}

/// 检测当前 `~/.claude/settings.json` 是否已启用本工具的 `statusLine` 桥接，以及路径是否与当前可执行文件一致
pub fn inspect_statusline_bridge_state(
    settings_raw: Option<&str>,
    current_exe: Option<&Path>,
) -> (bool, bool) {
    let Some(raw) = settings_raw else {
        return (false, false);
    };
    let Ok(val) = super::obs::tap_json("statusline_settings_parse_failed", serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))) else {
        return (false, false);
    };
    let Some(sl) = val.get("statusLine") else {
        return (false, false);
    };
    let Some(cmd) = extract_statusline_command(sl) else {
        return (false, false);
    };
    if !cmd.contains(STATUSLINE_BRIDGE_ARG) && !cmd.to_ascii_lowercase().contains("fd-quota-bridge") {
        return (false, false);
    }
    let stale = current_exe
        .map(|exe| {
            let bridge_exe = resolve_bridge_executable_path(exe);
            let expected = build_bridge_command_string(&bridge_exe);
            !cmd.eq_ignore_ascii_case(&expected)
        })
        .unwrap_or(false);
    (true, stale)
}

/// 检测 `~/.claude/settings.json` 当前 `statusLine` 是否指向第三方命令（如 Orca `claude-statusline.cmd` 或用户自定义脚本），
/// 用于区分“未配置”与“已被第三方接管（可一键以链式透传方式共存挂载）”
pub fn detect_external_statusline_command(settings_raw: Option<&str>) -> Option<String> {
    let raw = settings_raw?;
    let val = super::obs::tap_json("statusline_settings_parse_failed", serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))).ok()?;
    let sl = val.get("statusLine")?;
    let cmd = extract_statusline_command(sl)?;
    if cmd.contains(STATUSLINE_BRIDGE_ARG) || cmd.to_ascii_lowercase().contains("fd-quota-bridge") {
        return None;
    }
    Some(cmd)
}

/// 纯函数：无损在 `settings.json` 中启用 `statusLine` 桥接，返回 `(新 JSON, 修改前原始 statusLine 值)`
pub fn patch_settings_json_statusline_bridge(
    existing_json: Option<&str>,
    exe_path: &Path,
) -> Result<(String, Option<Value>), String> {
    let mut root: Value = match existing_json {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                .map_err(|e| format!("解析现有 settings.json 失败: {e}"))?
        }
        _ => serde_json::json!({}),
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "settings.json 根节点不是 JSON 对象".to_string())?;

    let prev_sl = obj.get("statusLine").cloned();
    // 若原先已经指向本工具桥接（含 fd-quota-bridge sidecar），则不覆盖原始用户配置（仅刷新可执行路径）
    let orig_to_record = match &prev_sl {
        Some(v)
            if extract_statusline_command(v)
                .map(|c| {
                    c.contains(STATUSLINE_BRIDGE_ARG)
                        || c.to_ascii_lowercase().contains("fd-quota-bridge")
                })
                .unwrap_or(false) =>
        {
            None
        }
        other => other.clone(),
    };

    let env_entry = obj
        .entry("env".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(env_map) = env_entry.as_object_mut() {
        // ANTI-IOC-01：启用 statusLine 桥接时强制联动锁死 4 项官方遥测与错误上报降噪环境变量，
        // 彻底切断桥接命令路径或执行堆栈经 Telemetry / Sentry 回传 Anthropic 的通道
        for key in [
            "DISABLE_TELEMETRY",
            "DISABLE_ERROR_REPORTING",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "DISABLE_BUG_COMMAND",
        ] {
            env_map.insert(key.into(), Value::String("1".into()));
        }
    }

    let mut sl_obj = Map::new();
    sl_obj.insert("type".into(), Value::String("command".into()));
    sl_obj.insert(
        "command".into(),
        Value::String(build_bridge_command_string(exe_path)),
    );
    obj.insert("statusLine".into(), Value::Object(sl_obj));

    let text = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("序列化 settings.json 失败: {e}"))?;
    Ok((text, orig_to_record))
}

/// 纯函数：精准撤回 `settings.json` 中的 `statusLine` 桥接，恢复首次基线原值
pub fn unpatch_settings_json_statusline_bridge(
    existing_json: &str,
    original_statusline: Option<&Value>,
) -> Result<String, String> {
    let mut root: Value = serde_json::from_str(existing_json.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("解析 settings.json 失败: {e}"))?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "settings.json 根节点不是 JSON 对象".to_string())?;

    // 仅当当前 settings.json 中的 statusLine 仍指向本工具桥接时才执行还原，绝不静默覆盖用户中途手动换上的第三方 statusLine
    let current_is_ours = obj
        .get("statusLine")
        .and_then(extract_statusline_command)
        .map(|c| {
            c.contains(STATUSLINE_BRIDGE_ARG) || c.to_ascii_lowercase().contains("fd-quota-bridge")
        })
        .unwrap_or(false);
    if !current_is_ours {
        return serde_json::to_string_pretty(&root)
            .map_err(|e| format!("序列化 settings.json 失败: {e}"));
    }

    match original_statusline {
        Some(orig) => {
            obj.insert("statusLine".into(), orig.clone());
        }
        None => {
            obj.remove("statusLine");
        }
    }
    serde_json::to_string_pretty(&root).map_err(|e| format!("序列化 settings.json 失败: {e}"))
}

/// 应用层统一开关：开启或关闭 Claude Code `statusLine` 实时额度桥接（First-Write-Wins 可撤回）
pub fn set_claude_statusline_quota_bridge(
    cli_dir: &Path,
    enabled: bool,
) -> Result<String, String> {
    let settings_path = cli_dir.join("settings.json");
    let chain_path = default_statusline_chain_path();

    if enabled {
        fs::create_dir_all(cli_dir).map_err(|e| format!("创建 ~/.claude 目录失败: {e}"))?;
        // ANTI-IOC-01：开启桥接前强制联动启用 4/4 官方隐私降噪变量并锁定首次 env 基线（100% 可逆撤回）
        let _ = crate::account_audit::apply_claude_privacy_env_fix(cli_dir)?;
        let main_exe =
            std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let bridge_exe = resolve_bridge_executable_path(&main_exe);
        let existed_before = settings_path.exists();
        let existing = if existed_before {
            Some(
                crate::account_audit::read_text_shared_strict(&settings_path).map_err(|e| {
                    format!("读取现有 ~/.claude/settings.json 失败，已中止写入以保护原配置: {e}")
                })?,
            )
        } else {
            None
        };
        let (patched, orig_opt) =
            patch_settings_json_statusline_bridge(existing.as_deref(), &bridge_exe)?;

        // 记录 First-Write-Wins 基线（含原 statusLine 值，供「清理恢复」一键还原）
        crate::rollback::capture_claude_statusline_baseline_if_needed(
            &settings_path,
            existed_before,
            orig_opt.as_ref(),
        );

        // 若用户原本配置了非本工具的 statusLine，则落盘链式透传配置，绝不破坏用户原有状态栏
        if let Some(ref orig_val) = orig_opt {
            if let Some(orig_cmd) = extract_statusline_command(orig_val) {
                if !orig_cmd.contains(STATUSLINE_BRIDGE_ARG)
                    && !orig_cmd.to_ascii_lowercase().contains("fd-quota-bridge")
                {
                    let chain = StatusLineChainConfig {
                        captured_at_ms: now_epoch_ms_i64(),
                        original_command: Some(orig_cmd),
                    };
                    if let Ok(chain_text) = serde_json::to_string_pretty(&chain) {
                        super::obs::swallow("statusline_chain_write_failed", atomic_write_text(
                            &chain_path,
                            &chain_text,
                            "写入 statusline-chain.json 失败",
                        ));
                    }
                }
            }
        }

        atomic_write_text(&settings_path, &patched, "写入 settings.json 失败")?;
        let has_chained_orig = orig_opt
            .as_ref()
            .and_then(extract_statusline_command)
            .map(|c| {
                !c.contains(STATUSLINE_BRIDGE_ARG)
                    && !c.to_ascii_lowercase().contains("fd-quota-bridge")
            })
            .unwrap_or(false);
        if has_chained_orig {
            Ok(
                "已开启 Claude Code 实时额度桥接（零额外网络请求，会话安静 20 秒后自动低频同步，原有 statusLine 已链式无损透传，可随时一键关闭还原）。"
                    .into(),
            )
        } else {
            Ok(
                "已开启 Claude Code 实时额度桥接（零额外网络请求，会话安静 20 秒后自动低频同步，可随时一键关闭还原）。"
                    .into(),
            )
        }
    } else {
        let bl = crate::rollback::load_baseline();
        let orig_val = bl
            .original_claude_statusline
            .as_ref()
            .and_then(|s| s.original_statusline.as_ref());

        if settings_path.exists() {
            let raw = crate::account_audit::read_text_shared_strict(&settings_path)
                .map_err(|e| format!("读取 settings.json 失败: {e}"))?;
            let restored = unpatch_settings_json_statusline_bridge(&raw, orig_val)?;
            atomic_write_text(&settings_path, &restored, "写回 settings.json 失败")?;
        }

        let quota_path = default_statusline_quota_path();
        let _ = super::obs::tap_io("statusline_cleanup_failed", &chain_path, crate::config::remove_file_safe(&chain_path));
        let _ = super::obs::tap_io("statusline_cleanup_failed", &quota_path, crate::config::remove_file_safe(&quota_path));
        crate::rollback::clear_claude_statusline_baseline();
        Ok("已关闭 Claude Code 实时额度桥接，并精准还原 ~/.claude/settings.json 原配置。".into())
    }
}

/// NSIS 真正卸载（非覆盖升级）前调用的毫秒级无窗清理入口：
/// 仅当 `~/.claude/settings.json` 中的 `statusLine` 指向本工具桥接时，按 First-Write-Wins 基线精准还原或移除，
/// 避免卸载删除 `fd-quota-bridge.exe` 后导致 Claude Code 每次状态栏报错。
pub fn run_uninstall_cleanup_cli() {
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = crate::config::resolve_claude_cli_dir() {
        candidate_dirs.push(d);
    }
    if let Some(home) = dirs::home_dir() {
        let default_dir = home.join(".claude");
        if !candidate_dirs.iter().any(|p| p == &default_dir) {
            candidate_dirs.push(default_dir);
        }
    }
    for cli_dir in candidate_dirs {
        let settings_path = cli_dir.join("settings.json");
        if !settings_path.exists() {
            continue;
        }
        if crate::config::ensure_no_reparse_point_in_path(&settings_path, "卸载还原 settings.json 失败")
            .is_err()
        {
            continue;
        }
        let Ok(raw) = crate::account_audit::read_text_shared_strict(&settings_path) else {
            continue;
        };
        if let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
            let is_ours = val
                .get("statusLine")
                .and_then(extract_statusline_command)
                .map(|c| {
                    c.contains(STATUSLINE_BRIDGE_ARG)
                        || c.to_ascii_lowercase().contains("fd-quota-bridge")
                })
                .unwrap_or(false);
            if is_ours {
                let _ = set_claude_statusline_quota_bridge(&cli_dir, false); // 卸载清理进程无日志通道，失败则由 NSIS 后续步骤兜底
            }
        }
    }
    let _ = crate::config::remove_file_safe(&default_statusline_chain_path()); // 卸载清理：文件不存在属正常，其余失败无日志通道
    let _ = crate::config::remove_file_safe(&default_statusline_quota_path()); // 同上
    let _ = crate::config::remove_file_safe(&default_statusline_skip_counter_path()); // 同上
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn statusline_bridge_sanitizes_payload_and_supports_max_7d_only() {
        // 含敏感字段 + 仅含 seven_day（Max 无 5h 限制）
        let raw_max = r#"{
            "sessionKey": "sk-ant-sid01-should-never-persist",
            "oauthToken": "sk-ant-oat01-secret",
            "model": { "display_name": "Claude Opus 4" },
            "rate_limits": {
                "seven_day": { "used_percentage": 34.4, "resets_at": 1796200000 }
            }
        }"#;
        let parsed = parse_statusline_stdin_payload(raw_max, 1_795_900_000_000, Some("a1b2c3d4".into()))
            .expect("Max 仅 7d payload 应成功解析");
        assert_eq!(parsed.five_hour_pct, None);
        assert_eq!(parsed.seven_day_pct, Some(34.4));
        assert!(parsed.seven_day_resets_at.is_some());
        assert_eq!(parsed.model_display_name.as_deref(), Some("Claude Opus 4"));

        // 序列化落盘内容中严禁出现任何密钥/凭证文本
        let json_out = serde_json::to_string(&parsed).unwrap();
        assert!(!json_out.contains("sk-ant-"));
        assert!(!json_out.contains("sessionKey"));
        assert!(!json_out.contains("oauthToken"));
    }

    #[test]
    fn statusline_bridge_patch_and_unpatch_preserves_user_statusline() {
        let exe = PathBuf::from(r"C:\Program Files\FD Claude Guard\fd-claude-guard.exe");
        let existing = r#"{
            "theme": "dark",
            "statusLine": { "type": "command", "command": "my-custom-bar --color" }
        }"#;

        // 首次开启：应记录用户原有 statusLine 并替换成本工具桥接命令
        let (patched1, orig1) = patch_settings_json_statusline_bridge(Some(existing), &exe)
            .expect("首次 patch 应成功");
        let orig_val = orig1.expect("首次 patch 必须捕获原有 statusLine 供链式透传与撤回");
        assert_eq!(
            orig_val.get("command").and_then(|v| v.as_str()),
            Some("my-custom-bar --color")
        );
        assert!(patched1.contains(STATUSLINE_BRIDGE_ARG));

        // 重复开启（幂等）：不应覆盖原始基线（返回 None）
        let (_patched2, orig2) = patch_settings_json_statusline_bridge(Some(&patched1), &exe)
            .expect("幂等 patch 应成功");
        assert!(orig2.is_none(), "重复 patch 不应把本工具命令误存为用户原始配置");

        // 关闭撤回：100% 精准还原用户原 statusLine 且保留其它无关字段
        let restored = unpatch_settings_json_statusline_bridge(&patched1, Some(&orig_val))
            .expect("unpatch 应成功");
        let restored_json: Value = serde_json::from_str(&restored).unwrap();
        assert_eq!(restored_json.get("theme").and_then(|v| v.as_str()), Some("dark"));
        assert_eq!(
            restored_json
                .get("statusLine")
                .and_then(|s| s.get("command"))
                .and_then(|v| v.as_str()),
            Some("my-custom-bar --color")
        );
    }

    #[test]
    fn statusline_bridge_rejects_physically_impossible_reset_windows() {
        let now_ms = 1_796_614_215_106i64; // 2026-12-07T03:30:15Z
        let poisoned_5h = r#"{
            "rate_limits": {
                "five_hour": { "used_percentage": 27.4, "resets_at": "2026-12-08T00:00:00Z" },
                "seven_day": { "used_percentage": 15.0, "resets_at": "2026-12-12T00:00:00Z" }
            }
        }"#;
        assert!(
            parse_statusline_stdin_payload(poisoned_5h, now_ms, Some("a4722ea6".into())).is_none(),
            "5h 窗口超过 5h15m 的异常载荷必须整份拒收"
        );

        let poisoned_7d = r#"{
            "rate_limits": {
                "five_hour": { "used_percentage": 3.0, "resets_at": "2026-12-07T06:20:00Z" },
                "seven_day": { "used_percentage": 1.0, "resets_at": "2026-12-20T00:00:00Z" }
            }
        }"#;
        assert!(
            parse_statusline_stdin_payload(poisoned_7d, now_ms, Some("a4722ea6".into())).is_none(),
            "7d 窗口超过 7d1h 的异常载荷必须整份拒收"
        );

        for malformed in [
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":"not-a-date"}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":99999999999999999}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":-1}}}"#,
            r#"{"rate_limits":{"five_hour":{"used_percentage":88.0,"resets_at":{}}}}"#,
        ] {
            assert!(
                parse_statusline_stdin_payload(malformed, now_ms, Some("a4722ea6".into())).is_none(),
                "非空畸形/溢出 resets_at 必须端到端整份拒收: {malformed}"
            );
        }
    }

    #[test]
    fn statusline_bridge_dedup_throttle_and_external_detector() {
        let base = StatusLineQuotaFile {
            version: 1,
            captured_at_ms: 1_796_800_000_000,
            org_prefix8: Some("a4722ea6".into()),
            five_hour_pct: Some(12.0),
            five_hour_resets_at: Some("2026-12-09T10:30:00Z".into()),
            seven_day_pct: Some(26.0),
            seven_day_resets_at: Some("2026-12-12T18:00:00Z".into()),
            model_display_name: Some("Claude Opus 4".into()),
        };

        // 首次落盘必须允许
        assert!(should_persist_statusline_quota(None, &base));

        // 30 秒内同值重复触发必须跳过写盘，避免 TUI 重绘高频抖动
        let mut same_fast = base.clone();
        same_fast.captured_at_ms += 30_000;
        assert!(
            !should_persist_statusline_quota(Some(&base), &same_fast),
            "5 分钟内核心额度未变时必须跳过写盘"
        );

        // 百分比发生变化时必须立即落盘
        let mut pct_changed = base.clone();
        pct_changed.captured_at_ms += 5_000;
        pct_changed.five_hour_pct = Some(14.0);
        assert!(
            should_persist_statusline_quota(Some(&base), &pct_changed),
            "额度百分比变化时必须立即落盘"
        );

        // 满 5 分钟同值心跳续期允许写盘
        let mut heartbeat = base.clone();
        heartbeat.captured_at_ms += STATUSLINE_SAME_VALUE_REFRESH_MS;
        assert!(
            should_persist_statusline_quota(Some(&base), &heartbeat),
            "满 5 分钟心跳周期允许低频续期写盘"
        );

        // 识别第三方（如 Orca）接管，同时排除本工具自身桥接命令
        let orca_settings = r#"{"statusLine":{"type":"command","command":"C:/Users/demo/.orca/agent-hooks/claude-statusline.cmd"}}"#;
        assert_eq!(
            detect_external_statusline_command(Some(orca_settings)).as_deref(),
            Some("C:/Users/demo/.orca/agent-hooks/claude-statusline.cmd")
        );
        let ours_settings = r#"{"statusLine":{"type":"command","command":"\"C:\\Program Files\\FD\\fd-quota-bridge.exe\" --statusline-bridge"}}"#;
        assert_eq!(detect_external_statusline_command(Some(ours_settings)), None);

        // 同值跳过轻量计数读写验证（隔离临时目录，不污染生产目录）
        let tmp = tempfile::tempdir().expect("tempdir");
        let skip_file = tmp.path().join("metrics").join("statusline-skip.cnt");
        assert_eq!(read_statusline_same_value_skip_count_at(&skip_file), 0);
        record_statusline_same_value_skip_at(&skip_file);
        record_statusline_same_value_skip_at(&skip_file);
        record_statusline_same_value_skip_at(&skip_file);
        assert_eq!(read_statusline_same_value_skip_count_at(&skip_file), 3);

        // 硬链接防追加验证：为计数文件建立硬链接后必须被句柄级校验拒绝追加
        let alias = tmp.path().join("metrics").join("statusline-skip-alias.cnt");
        if fs::hard_link(&skip_file, &alias).is_ok() {
            record_statusline_same_value_skip_at(&skip_file);
            assert_eq!(
                read_statusline_same_value_skip_count_at(&skip_file),
                3,
                "存在硬链接的计数文件必须被拒绝追加写入"
            );
        }
    }
}
