//! 系统基线快照、6 项精准可撤回引擎与无门槛「一键网络急救」模块。
//!
//! 设计原则：
//! 1. First-Write-Wins（首次改动前锁定原始基线）：同一项重复修复绝不覆盖最初记录的原始值。
//! 2. 精准去痕：撤回 Clash 策略组时不整文件覆盖 `profiles.yaml`，100% 保留用户后续新增订阅。
//! 3. 绝不静默吞权限错：管理员态直接调用原生命令，非管理员态按需提权并校验退出码。
//! 4. 网络急救无付费墙：无论是否激活、无论 Clash 是否在线，一键拯救“关 TUN 断网 / 无法导入订阅”。

use crate::killswitch::{has_active_guard_firewall_rules, FIREWALL_HELPER_TASK_NAME};
use crate::mihomo::{
    clash_verge_config_dir, discover_endpoint, extract_proxy_group, fetch_configs,
    fetch_proxies_raw, patch_clash_mode_rule, patch_tun_enabled, reload_config_via_payload,
    select_proxy_in_group,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod obs;

const BASELINE_VERSION: u32 = 1;
const ROLLBACK_INSPECT_CACHE_TTL: Duration = Duration::from_secs(15);

static BASELINE_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static ROLLBACK_OVERVIEW_CACHE: OnceLock<Mutex<Option<(Instant, RollbackOverview)>>> =
    OnceLock::new();

fn baseline_io_lock() -> &'static Mutex<()> {
    BASELINE_IO_LOCK.get_or_init(|| Mutex::new(()))
}

fn rollback_overview_cache() -> &'static Mutex<Option<(Instant, RollbackOverview)>> {
    ROLLBACK_OVERVIEW_CACHE.get_or_init(|| Mutex::new(None))
}

/// 写操作（基线变更、撤回、网络急救、熔断开关）后立即失效 15s 状态查询缓存
pub fn invalidate_rollback_overview_cache() {
    if let Ok(mut guard) = rollback_overview_cache().lock() {
        *guard = None;
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterIpv6State {
    pub interface_index: u32,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6Baseline {
    pub captured_at_ms: i64,
    pub adapters: Vec<AdapterIpv6State>,
    pub disabled_components: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocationBaseline {
    pub captured_at_ms: i64,
    pub hklm_value: Option<String>,
    pub hkcu_value: Option<String>,
    pub non_packaged_value: Option<String>,
    pub lfsvc_start: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebRtcRegBaseline {
    pub hive: String,
    pub subkey: String,
    pub label: String,
    pub original_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebRtcBaseline {
    pub captured_at_ms: i64,
    pub entries: Vec<WebRtcRegBaseline>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SysEnvBaseline {
    pub captured_at_ms: i64,
    #[serde(default)]
    pub hkcu_env: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub hklm_env: BTreeMap<String, Option<String>>,
    pub wininet_proxy_enable: Option<u32>,
    pub wininet_proxy_server: Option<String>,
    #[serde(default)]
    pub wininet_auto_config_url: Option<String>,
    #[serde(default)]
    pub wininet_proxy_override: Option<String>,
    pub claude_settings_base_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashRulesBaseline {
    pub captured_at_ms: i64,
    pub script_existed: bool,
    pub original_script: Option<String>,
    pub profiles_had_script_uid: bool,
    pub original_mode: Option<String>,
    pub original_verge_tun: Option<bool>,
    pub original_verge_sysproxy: Option<bool>,
    #[serde(default)]
    pub original_config_ipv6: Option<bool>,
    /// First-Write-Wins：是否已采集过 `clash-verge.yaml` 原始 `dns.fallback` 状态（用于精准区分“原本无 fallback”与“旧基线未采集”）
    #[serde(default)]
    pub original_dns_fallback_captured: bool,
    #[serde(default)]
    pub original_dns_fallback: Option<Vec<String>>,
    #[serde(default)]
    pub original_dns_ipv6_captured: bool,
    #[serde(default)]
    pub original_dns_ipv6: Option<bool>,
    #[serde(default)]
    pub original_dns_enhanced_mode_captured: bool,
    #[serde(default)]
    pub original_dns_enhanced_mode: Option<String>,
    #[serde(default)]
    pub original_find_process_mode_captured: bool,
    #[serde(default)]
    pub original_find_process_mode: Option<String>,
    /// First-Write-Wins：当开启 TUN 自动关闭 WinINET 系统代理时记录的原始 `ProxyEnable` 值
    #[serde(default)]
    pub original_wininet_proxy_enable: Option<u32>,
    /// First-Write-Wins（v5 撤回对称）：原订阅是否自带 `Google-Fixed` 策略组及其原始 YAML 与规则
    #[serde(default)]
    pub original_had_google_fixed_group: bool,
    #[serde(default)]
    pub original_google_fixed_group_yaml: Option<String>,
    #[serde(default)]
    pub original_google_fixed_rules: Vec<String>,
    /// First-Write-Wins（v5 撤回对称）：原订阅是否已包含本机回环直连规则
    #[serde(default)]
    pub original_had_loopback_direct_rules: bool,
    #[serde(default)]
    pub original_dns_fake_ip_filter_mode_captured: bool,
    #[serde(default)]
    pub original_dns_fake_ip_filter_mode: Option<String>,
    #[serde(default)]
    pub original_dns_fallback_filter_domain_captured: bool,
    #[serde(default)]
    pub original_dns_fallback_filter_domain: Option<Vec<String>>,
    #[serde(default)]
    pub original_sniffer_enable_captured: bool,
    #[serde(default)]
    pub original_sniffer_enable: Option<bool>,
    /// First-Write-Wins：记录用户原有配置中的受管 AGY QUIC 禁流规则，撤回时保留原生项、100% 剥离本工具注入项
    #[serde(default)]
    pub original_agy_quic_rules_captured: bool,
    #[serde(default)]
    pub original_agy_quic_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallBaseline {
    pub captured_at_ms: i64,
    pub helper_task_installed: bool,
    pub killswitch_applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeSettingsEnvBaseline {
    pub captured_at_ms: i64,
    pub settings_path: String,
    pub existed_before: bool,
    /// First-Write-Wins：记录每个被本工具修改过的 `env` 键的原始值（原不存在记为 None）
    #[serde(default)]
    pub original_env: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeStatusLineBaseline {
    pub captured_at_ms: i64,
    pub settings_path: String,
    pub existed_before: bool,
    /// First-Write-Wins：记录修改前 `statusLine` 的原始 JSON 值（原不存在记为 None）
    #[serde(default)]
    pub original_statusline: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemBaseline {
    pub version: u32,
    pub updated_at_ms: i64,
    pub clash_rules: Option<ClashRulesBaseline>,
    pub sys_ipv6: Option<Ipv6Baseline>,
    pub sys_location: Option<LocationBaseline>,
    pub sys_webrtc: Option<WebRtcBaseline>,
    pub sys_env: Option<SysEnvBaseline>,
    pub firewall: Option<FirewallBaseline>,
    #[serde(default)]
    pub original_claude_settings_env: Option<ClaudeSettingsEnvBaseline>,
    #[serde(default)]
    pub original_claude_statusline: Option<ClaudeStatusLineBaseline>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackItemStatus {
    pub id: String,
    pub title: String,
    pub category: String,
    pub touched_by_guard: bool,
    pub can_rollback: bool,
    pub original_summary: String,
    pub current_summary: String,
    pub risk_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackOverview {
    pub baseline_exists: bool,
    pub baseline_path: String,
    pub is_elevated: bool,
    pub loopback_dns_adapters: Vec<String>,
    pub active_firewall_rules: bool,
    /// 是否检测到 Clash `clash-verge.yaml` 或 `Script.js` 存在海外 DoH `fallback` 导致的 DNS 死锁隐患
    #[serde(default)]
    pub clash_dns_deadlock_detected: bool,
    /// 是否检测到 Clash 处于 `global` 模式但 `GLOBAL` 策略组意外跌落为 `DIRECT`（看似开代理实则全直连）
    #[serde(default)]
    pub clash_global_direct_trap: bool,
    pub touched_count: usize,
    pub items: Vec<RollbackItemStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackActionReport {
    pub item_id: String,
    pub ok: bool,
    pub message: String,
    pub overview: RollbackOverview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackBatchReport {
    pub all_ok: bool,
    pub reverted_ids: Vec<String>,
    pub skipped_ids: Vec<String>,
    pub failed: Vec<String>,
    pub summary: String,
    pub overview: RollbackOverview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RescueStepResult {
    pub step: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRescueReport {
    pub ok: bool,
    pub is_elevated: bool,
    pub direct_connectivity_ok: bool,
    pub steps: Vec<RescueStepResult>,
    pub summary: String,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 返回基线快照文件的默认持久化路径：`~/.fd-claude-guard/system-baseline.json`
pub fn baseline_file_path() -> PathBuf {
    let base = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".fd-claude-guard");
    base.join("system-baseline.json")
}

/// 有界安全读取文本并保留 `NotFound` IO 错误语义（供 `obs::tap_io` / `obs::read_opt` 复用）
fn read_text_bounded_io(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    if let Err(e) = fs::symlink_metadata(path) {
        if e.kind() == std::io::ErrorKind::NotFound { return Err(e); }
    }
    crate::config::read_text_bounded_safe(path, max_bytes).map_err(std::io::Error::other)
}

/// 从指定路径加载基线快照（文件不存在返回默认基线；若存在但 JSON 损坏则自动备份为 `.corrupt-{ts}` 保留取证）
pub fn load_baseline_from(path: &Path) -> SystemBaseline {
    match obs::tap_io("baseline_read_failed", &obs::file_label(path), read_text_bounded_io(path, 8 * 1024 * 1024)) {
        Ok(raw) => match serde_json::from_str::<SystemBaseline>(raw.trim_start_matches('\u{feff}')) {
            Ok(bl) => bl,
            Err(err) => {
                let backup = path.with_extension(format!("json.corrupt-{}", now_ms()));
                obs::swallow("baseline_corrupt_backup_failed", &obs::file_label(path), crate::config::backup_file_safe(path, &backup, 16 * 1024 * 1024));
                crate::logger::log_warn(
                    "rollback",
                    format!(
                        "系统基线 JSON 损坏，已保留损坏副本至 {} ({err})",
                        backup.display()
                    ),
                );
                SystemBaseline {
                    version: BASELINE_VERSION,
                    ..Default::default()
                }
            }
        },
        Err(_) => SystemBaseline {
            version: BASELINE_VERSION,
            ..Default::default()
        },
    }
}

/// 原子写入基线快照（进程内串行 + 唯一临时文件名 + 覆盖重命名，彻底消除并发写盘 `.tmp` 竞态）
pub fn save_baseline_to(path: &Path, baseline: &SystemBaseline) -> Result<(), String> {
    let mut to_save = baseline.clone();
    to_save.version = BASELINE_VERSION;
    to_save.updated_at_ms = now_ms();
    let body = serde_json::to_string_pretty(&to_save)
        .map_err(|e| format!("序列化系统基线失败: {e}"))?;
    crate::config::atomic_write_text_safe(path, &body, "原子落盘系统基线失败")
}

pub fn load_baseline() -> SystemBaseline {
    let _guard = baseline_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    load_baseline_from(&baseline_file_path())
}

fn update_baseline<F>(updater: F)
where
    F: FnOnce(&mut SystemBaseline) -> bool,
{
    let _guard = baseline_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let path = baseline_file_path();
    let mut bl = load_baseline_from(&path);
    if updater(&mut bl) {
        obs::swallow("baseline_save_failed", &obs::file_label(&path), save_baseline_to(&path, &bl));
        invalidate_rollback_overview_cache();
    }
}

/// 从 Windows `ProxyServer` 字符串中解析全部指向本机回环地址的端口号。
/// 兼容：`127.0.0.1:7897`、`localhost:7890`、`http://127.0.0.1:7897`、
/// `http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898`、`[::1]:7897`。
pub fn extract_local_proxy_ports(server: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for seg in server.split(';') {
        let mut s = seg.trim();
        if s.is_empty() {
            continue;
        }
        // 剥离 `http=` / `https=` / `socks=` 协议段前缀
        if let Some((_, rhs)) = s.split_once('=') {
            s = rhs.trim();
        }
        // 剥离 `http://` / `https://` / `socks5://`
        if let Some((_, rhs)) = s.split_once("://") {
            s = rhs.trim();
        }
        // 剥离路径后缀与账密前缀
        if let Some((before_slash, _)) = s.split_once('/') {
            s = before_slash;
        }
        if let Some((_, after_at)) = s.rsplit_once('@') {
            s = after_at;
        }
        let Some((host_raw, port_raw)) = s.rsplit_once(':') else {
            continue;
        };
        let host = host_raw.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        let is_local = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "0.0.0.0");
        if !is_local {
            continue;
        }
        if let Ok(port) = port_raw.trim().parse::<u16>() {
            if port > 0 && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports
}

/// 向 Windows 广播环境变量变更（`WM_SETTINGCHANGE`）并通知 WinINET 即时重读系统代理配置
pub fn notify_windows_env_and_inet_refresh() {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
        };

        let env_wide: Vec<u16> = "Environment\0".encode_utf16().collect();
        unsafe {
            let mut result: usize = 0;
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env_wide.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                1500,
                &mut result,
            );
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0); // WinINET 广播刷新为尽力而为，返回 BOOL 无错误码可记
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0); // 同上，尽力而为
        }
    }
}

/// 查询当前进程 Windows 访问令牌的 `TokenElevation` 标志（原生 Win32 API，零子进程、不受 `LanmanServer` 服务状态影响）
/// 返回 `Some(true)` 表示已提权管理员，`Some(false)` 表示非提权普通令牌，`None` 表示令牌查询失败。
#[cfg(windows)]
fn query_current_process_token_elevation() -> Option<bool> {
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
            return None;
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
        if ok == 0 {
            None
        } else {
            Some(elevation.token_is_elevated != 0)
        }
    }
}

/// 检测当前进程是否拥有 Windows 管理员权限（用于决定是否直调管理员命令，查询失败保守返回 false）
pub fn is_current_process_elevated() -> bool {
    #[cfg(windows)]
    {
        static ELEVATED: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
        ELEVATED
            .get_or_init(query_current_process_token_elevation)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// 安全阻断专用（Fail-Closed）：仅当明确确认当前令牌为非提权普通用户时返回 false；
/// 若处于管理员态或令牌状态不可知一律返回 true，彻底杜绝链式执行低权限用户命令的 LPE 跳板。
pub fn is_current_process_elevated_fail_closed() -> bool {
    #[cfg(windows)]
    {
        static ELEVATED: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
        ELEVATED
            .get_or_init(query_current_process_token_elevation)
            .unwrap_or(true)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// 将 PowerShell 脚本编码为 UTF-16LE Base64，供 `-EncodedCommand` 无损传递（彻底免疫单双引号、换行与中文路径转义）
#[cfg(windows)]
fn encode_ps_utf16le_base64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// 清洗 PowerShell `-EncodedCommand` 失败时输出到 stderr 的 `#< CLIXML` 包装，
/// 提取核心人类可读错误信息，避免把满屏 XML 源码透传给前端弹窗。
pub(crate) fn sanitize_powershell_error_output(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if !trimmed.contains("#< CLIXML") && !trimmed.contains("<Objs ") {
        return trimmed.to_string();
    }

    // 提取所有 <S S="Error">...</S> 片段（PowerShell CLIXML 错误流格式）
    let mut extracted = String::new();
    let mut rest = trimmed;
    while let Some(start_idx) = rest.find("<S S=\"Error\">") {
        let after_open = &rest[start_idx + "<S S=\"Error\">".len()..];
        if let Some(end_idx) = after_open.find("</S>") {
            extracted.push_str(&after_open[..end_idx]);
            rest = &after_open[end_idx + "</S>".len()..];
        } else {
            break;
        }
    }

    if !extracted.is_empty() {
        let decoded = extracted
            .replace("_x000D__x000A_", "\n")
            .replace("_x000D_", "\n")
            .replace("_x000A_", "\n")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&");

        let mut meaningful: Vec<String> = Vec::new();
        for line in decoded.lines() {
            let l = line.trim();
            if l.is_empty()
                || l.starts_with("所在位置 ")
                || l.starts_with("At line:")
                || l.starts_with("+ ")
                || l.starts_with("CategoryInfo")
                || l.starts_with("FullyQualifiedErrorId")
            {
                continue;
            }
            meaningful.push(l.to_string());
        }

        if !meaningful.is_empty() {
            return meaningful.join(" | ");
        }

        let fallback_decoded = decoded
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if !fallback_decoded.is_empty() {
            return fallback_decoded;
        }
    }

    // stderr 中可能仅有 progress/information/空白 Error CLIXML 块叠加 [Console]::Error.WriteLine 纯文本：
    // 剥离所有 <Objs ...>...</Objs> 块与 #< CLIXML 头，保留外部可读错误信息。
    let mut stripped = trimmed.replace("#< CLIXML", "");
    while let Some(open_idx) = stripped.find("<Objs ") {
        if let Some(close_rel) = stripped[open_idx..].find("</Objs>") {
            let close_end = open_idx + close_rel + "</Objs>".len();
            stripped.replace_range(open_idx..close_end, "\n");
        } else {
            break;
        }
    }
    stripped
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// 执行需要管理员权限的 PowerShell 命令：
/// - 管理员态直接经 `-EncodedCommand` 执行（零 UAC 弹窗、免疫单双引号与中文转义）；
/// - 非管理员态交互提权并严格校验取消 UAC 与真实退出码，绝不静默假成功。
#[cfg(windows)]
pub fn run_ps_elevated_checked(script: &str, action_label: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;

    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; {script}"
    );
    let encoded = encode_ps_utf16le_base64(&wrapped);
    if is_current_process_elevated() {
        let out = crate::config::system_command("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .output()
            .map_err(|e| format!("执行 {action_label} 失败: {e}"))?;
        let stdout = crate::startup_audit::decode_windows_cmd_output(&out.stdout)
            .trim()
            .to_string();
        let stderr = sanitize_powershell_error_output(
            &crate::startup_audit::decode_windows_cmd_output(&out.stderr),
        );
        if out.status.success() {
            return Ok(stdout);
        }
        return Err(format!(
            "{action_label}执行失败: {}",
            if stderr.is_empty() { stdout } else { stderr }
        ));
    }

    // 非管理员态：通过 -EncodedCommand 传递内层脚本，强制 UTF-8 输出并在外层捕获 UAC 取消强制返回非 0 退出码
    let runner = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; try {{ $p = Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','{encoded}'); if (-not $p) {{ exit 1 }}; exit $p.ExitCode }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    );
    let out = crate::config::system_command("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", &runner])
        .output()
        .map_err(|e| format!("请求管理员权限执行 {action_label} 失败: {e}"))?;
    if out.status.success() {
        Ok(crate::startup_audit::decode_windows_cmd_output(&out.stdout)
            .trim()
            .to_string())
    } else {
        let stderr = sanitize_powershell_error_output(
            &crate::startup_audit::decode_windows_cmd_output(&out.stderr),
        );
        Err(format!(
            "当前未获得管理员权限或用户取消了授权，无法完成{action_label}（请以管理员身份运行本工具后重试{}）。",
            if stderr.is_empty() {
                String::new()
            } else {
                format!(": {stderr}")
            }
        ))
    }
}

#[cfg(not(windows))]
pub fn run_ps_elevated_checked(_script: &str, _action_label: &str) -> Result<String, String> {
    Ok(String::new())
}

/// 扫描所有存在残留 `127.0.0.1` IPv4 DNS 的物理网卡（排除虚拟网卡，UTF-8 输出免疫中文乱码）
pub fn detect_loopback_dns_physical_adapters() -> Vec<(u32, String)> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = crate::config::system_command("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -contains '127.0.0.1' } | ForEach-Object { \"$($_.InterfaceIndex)|$($_.InterfaceAlias)\" }",
            ])
            .output();
        let Ok(o) = out else {
            return Vec::new();
        };
        let mut res = Vec::new();
        let stdout = crate::startup_audit::decode_windows_cmd_output(&o.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            let Some((idx_raw, alias_raw)) = trimmed.split_once('|') else {
                continue;
            };
            let Ok(if_idx) = idx_raw.trim().parse::<u32>() else {
                continue;
            };
            let alias = alias_raw.trim();
            if alias.is_empty() || crate::preflight::is_clash_tun_virtual_adapter(alias, "") {
                continue;
            }
            let lower = alias.to_ascii_lowercase();
            if lower.contains("loopback")
                || lower.contains("wintun")
                || lower.contains("tap")
                || lower.contains("vethernet")
                || lower.contains("hyper-v")
                || lower.contains("wsl")
            {
                continue;
            }
            res.push((if_idx, alias.to_string()));
        }
        res
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

// ==================== First-Write-Wins 基线捕获钩子 ====================

/// 首次修改物理网卡 IPv6 前捕获原始状态（含每张物理网卡 `ms_tcpip6` 开关 + `DisabledComponents` 原值）
pub fn capture_ipv6_baseline_if_needed() {
    #[cfg(windows)]
    {
        update_baseline(|bl| {
            if bl.sys_ipv6.is_some() {
                return false;
            }
            use std::os::windows::process::CommandExt;
            use winreg::enums::HKEY_LOCAL_MACHINE;
            use winreg::RegKey;

            let out = crate::config::system_command("powershell")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { $a = $_; $b = ($a | Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Select-Object -First 1); if ($b) { \"$($a.ifIndex)|$($a.Name)|$($b.Enabled)\" } }",
                ])
                .output();
            let out = obs::tap("baseline_capture_failed", "sys_ipv6_adapters", out);
            let mut adapters = Vec::new();
            if let Ok(o) = out {
                let stdout = crate::startup_audit::decode_windows_cmd_output(&o.stdout);
                for line in stdout.lines() {
                    let parts: Vec<&str> = line.trim().split('|').collect();
                    if parts.len() == 3 {
                        if let Ok(idx) = parts[0].trim().parse::<u32>() {
                            let name = parts[1].trim().to_string();
                            let enabled = parts[2].trim().eq_ignore_ascii_case("true");
                            if !crate::preflight::is_clash_tun_virtual_adapter(&name, "") {
                                adapters.push(AdapterIpv6State {
                                    interface_index: idx,
                                    name,
                                    enabled,
                                });
                            }
                        }
                    }
                }
            }
            let disabled_components: Option<u32> = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters")
                .ok() // 键不存在即原本无此配置，按 None 记入基线（并非失败）
                .and_then(|k| k.get_value::<u32, _>("DisabledComponents").ok()); // 值不存在同理

            bl.sys_ipv6 = Some(Ipv6Baseline {
                captured_at_ms: now_ms(),
                adapters,
                disabled_components,
            });
            true
        });
    }
}

/// 首次关闭 Windows 系统定位前捕获 3 处注册表原值与 `lfsvc` 原始启动类型
pub fn capture_location_baseline_if_needed() {
    #[cfg(windows)]
    {
        update_baseline(|bl| {
            if bl.sys_location.is_some() {
                return false;
            }
            use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
            use winreg::RegKey;

            const CONSENT: &str =
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
            const NON_PACKAGED: &str =
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged";

            let hklm_value = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey(CONSENT)
                .ok()
                .and_then(|k| k.get_value::<String, _>("Value").ok());
            let hkcu_value = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey(CONSENT)
                .ok()
                .and_then(|k| k.get_value::<String, _>("Value").ok());
            let non_packaged_value = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey(NON_PACKAGED)
                .ok()
                .and_then(|k| k.get_value::<String, _>("Value").ok());
            let lfsvc_start = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey(r"SYSTEM\CurrentControlSet\Services\lfsvc")
                .ok()
                .and_then(|k| k.get_value::<u32, _>("Start").ok());

            bl.sys_location = Some(LocationBaseline {
                captured_at_ms: now_ms(),
                hklm_value,
                hkcu_value,
                non_packaged_value,
                lfsvc_start,
            });
            true
        });
    }
}

/// 首次写入浏览器 WebRTC 组策略前捕获各浏览器原值
pub fn capture_webrtc_baseline_if_needed(browsers: &[(&str, &str)]) {
    #[cfg(windows)]
    {
        update_baseline(|bl| {
            if bl.sys_webrtc.is_some() {
                return false;
            }
            use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
            use winreg::RegKey;

            let mut entries = Vec::new();
            for (label, subkey) in browsers {
                let hkcu_val = RegKey::predef(HKEY_CURRENT_USER)
                    .open_subkey(subkey)
                    .ok()
                    .and_then(|k| k.get_value::<String, _>("WebRtcIPHandling").ok());
                let hklm_val = RegKey::predef(HKEY_LOCAL_MACHINE)
                    .open_subkey(subkey)
                    .ok()
                    .and_then(|k| k.get_value::<String, _>("WebRtcIPHandling").ok());
                entries.push(WebRtcRegBaseline {
                    hive: "HKCU".into(),
                    subkey: (*subkey).to_string(),
                    label: (*label).to_string(),
                    original_value: hkcu_val,
                });
                entries.push(WebRtcRegBaseline {
                    hive: "HKLM".into(),
                    subkey: (*subkey).to_string(),
                    label: (*label).to_string(),
                    original_value: hklm_val,
                });
            }
            bl.sys_webrtc = Some(WebRtcBaseline {
                captured_at_ms: now_ms(),
                entries,
            });
            true
        });
    }
}

/// 首次修改系统代理与环境变量前捕获原始值（First-Write-Wins，合并记录被触碰的键）
pub fn capture_sys_env_baseline_if_needed(
    hkcu_pairs: &[(String, String)],
    hklm_pairs: &[(String, String)],
    wininet_enable: Option<u32>,
    wininet_server: Option<String>,
    settings_base_url: Option<String>,
) {
    capture_sys_env_baseline_with_wininet_extras(
        hkcu_pairs,
        hklm_pairs,
        wininet_enable,
        wininet_server,
        None,
        None,
        settings_base_url,
    );
}

/// 首次修改系统代理与环境变量前捕获完整原始值（含 WinINET `AutoConfigURL` PAC 与 `ProxyOverride` 绕过列表）
pub fn capture_sys_env_baseline_with_wininet_extras(
    hkcu_pairs: &[(String, String)],
    hklm_pairs: &[(String, String)],
    wininet_enable: Option<u32>,
    wininet_server: Option<String>,
    wininet_auto_config_url: Option<String>,
    wininet_proxy_override: Option<String>,
    settings_base_url: Option<String>,
) {
    if hkcu_pairs.is_empty()
        && hklm_pairs.is_empty()
        && wininet_enable.is_none()
        && wininet_server.is_none()
        && wininet_auto_config_url.is_none()
        && wininet_proxy_override.is_none()
        && settings_base_url.is_none()
    {
        return;
    }
    update_baseline(|bl| {
        let entry = bl.sys_env.get_or_insert_with(|| SysEnvBaseline {
            captured_at_ms: now_ms(),
            hkcu_env: BTreeMap::new(),
            hklm_env: BTreeMap::new(),
            wininet_proxy_enable: None,
            wininet_proxy_server: None,
            wininet_auto_config_url: None,
            wininet_proxy_override: None,
            claude_settings_base_url: None,
        });
        let mut changed = false;
        for (k, v) in hkcu_pairs {
            if !entry.hkcu_env.contains_key(k) {
                entry.hkcu_env.insert(k.clone(), Some(v.clone()));
                changed = true;
            }
        }
        for (k, v) in hklm_pairs {
            if !entry.hklm_env.contains_key(k) {
                entry.hklm_env.insert(k.clone(), Some(v.clone()));
                changed = true;
            }
        }
        if entry.wininet_proxy_enable.is_none() && wininet_enable.is_some() {
            entry.wininet_proxy_enable = wininet_enable;
            changed = true;
        }
        if entry.wininet_proxy_server.is_none() && wininet_server.is_some() {
            entry.wininet_proxy_server = wininet_server;
            changed = true;
        }
        if entry.wininet_auto_config_url.is_none() && wininet_auto_config_url.is_some() {
            entry.wininet_auto_config_url = wininet_auto_config_url;
            changed = true;
        }
        if entry.wininet_proxy_override.is_none() && wininet_proxy_override.is_some() {
            entry.wininet_proxy_override = wininet_proxy_override;
            changed = true;
        }
        if entry.claude_settings_base_url.is_none() && settings_base_url.is_some() {
            entry.claude_settings_base_url = settings_base_url;
            changed = true;
        }
        changed
    });
}

/// 读取顶层 YAML 布尔字段（严格仅匹配无前导空格的顶层键，自动剥离 UTF-8 BOM，绝不误读缩进的 `dns.ipv6` 等子键）
pub fn read_top_level_yaml_bool(raw: &str, key: &str) -> Option<bool> {
    let clean = raw.trim_start_matches('\u{feff}');
    let prefix = format!("{key}:");
    for line in clean.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            let val = rest.split('#').next().unwrap_or("").trim();
            if val.eq_ignore_ascii_case("true") {
                return Some(true);
            }
            if val.eq_ignore_ascii_case("false") {
                return Some(false);
            }
        }
    }
    None
}

/// 纯函数：精准更新 YAML 顶层布尔字段（如 `ipv6: false`），自动剥离 UTF-8 BOM 且严格不触碰缩进子键（如 `dns:\n  ipv6: true`）
pub fn patch_top_level_yaml_bool(raw: &str, key: &str, value: bool) -> String {
    let clean = raw.trim_start_matches('\u{feff}');
    let prefix = format!("{key}:");
    let mut replaced = false;
    let mut out: Vec<String> = clean
        .lines()
        .map(|line| {
            if !replaced && line.starts_with(&prefix) {
                replaced = true;
                format!("{key}: {value}")
            } else {
                line.to_string()
            }
        })
        .collect();
    if !replaced {
        out.push(format!("{key}: {value}"));
    }
    out.join("\n") + "\n"
}

/// 幽灵基线防护：查询与清理尚未真正写入系统而因取消 UAC 产生的空基线
pub fn has_ipv6_baseline() -> bool {
    load_baseline().sys_ipv6.is_some()
}

pub fn clear_ipv6_baseline() {
    update_baseline(|bl| {
        if bl.sys_ipv6.is_some() {
            bl.sys_ipv6 = None;
            true
        } else {
            false
        }
    });
}

pub fn has_location_baseline() -> bool {
    load_baseline().sys_location.is_some()
}

pub fn clear_location_baseline() {
    update_baseline(|bl| {
        if bl.sys_location.is_some() {
            bl.sys_location = None;
            true
        } else {
            false
        }
    });
}

pub fn has_webrtc_baseline() -> bool {
    load_baseline().sys_webrtc.is_some()
}

pub fn clear_webrtc_baseline() {
    update_baseline(|bl| {
        if bl.sys_webrtc.is_some() {
            bl.sys_webrtc = None;
            true
        } else {
            false
        }
    });
}

/// First-Write-Wins：当开启 Clash TUN 同步关闭 WinINET 系统代理开关时，记录原 `ProxyEnable` 值供撤回精确还原
pub fn capture_clash_wininet_proxy_enable_if_needed(orig_enable: u32) {
    update_baseline(|bl| {
        if let Some(ref mut existing) = bl.clash_rules {
            if existing.original_wininet_proxy_enable.is_none() {
                existing.original_wininet_proxy_enable = Some(orig_enable);
                return true;
            }
        }
        false
    });
}

/// 旧版基线补采 `original_agy_quic_rules`：
/// 仅当 `Script.js` 正常读取或明确 `NotFound` 时才置位 `original_agy_quic_rules_captured = true`；
/// 若发生权限/文件占用等非 `NotFound` IO 错误，则留痕并保留 `false` 等待下次重试，严禁永久锁定基线采集。
fn try_backfill_agy_quic_rules_baseline(
    existing: &mut ClashRulesBaseline,
    dir: &Path,
    runtime_doc: Option<&serde_yaml::Value>,
) -> bool {
    if existing.original_agy_quic_rules_captured || runtime_doc.is_none() {
        return false;
    }
    let script_raw = match obs::tap_io("baseline_capture_failed", "Script.js", read_text_bounded_io(&dir.join("profiles").join("Script.js"), 16 * 1024 * 1024)) {
        Ok(raw) => Some(raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return false,
    };
    existing.original_agy_quic_rules =
        crate::preflight::agy_quic_rules::safe_backfill_original_agy_quic_rules(
            runtime_doc,
            script_raw.as_deref(),
        );
    existing.original_agy_quic_rules_captured = true;
    true
}

/// 首次写入 Clash Verge 策略组/覆写脚本/`verge.yaml`/`config.yaml` 前捕获原始状态
pub fn capture_clash_rules_baseline_if_needed(dir: &Path) {
    update_baseline(|bl| {
        let current_config_ipv6 = obs::read_opt("baseline_capture_failed", "config.yaml", read_text_bounded_io(&dir.join("config.yaml"), 16 * 1024 * 1024))
            .and_then(|raw| read_top_level_yaml_bool(&raw, "ipv6"));
        let runtime_doc = obs::read_opt("baseline_capture_failed", "clash-verge.yaml", read_text_bounded_io(&dir.join("clash-verge.yaml"), 16 * 1024 * 1024))
            .and_then(|raw| {
                obs::tap("baseline_capture_failed", "clash-verge.yaml(parse)", serde_yaml::from_str::<serde_yaml::Value>(raw.trim_start_matches('\u{feff}'))).ok()
            });
        let dns_val = |k: &str| runtime_doc.as_ref().and_then(|d| d.get("dns")).and_then(|dns| dns.get(k));
        let str_seq = |v: &serde_yaml::Value| v.as_sequence().map(|seq| seq.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>());
        let current_dns_fallback = dns_val("fallback").and_then(str_seq).filter(|v| !v.is_empty());
        let current_dns_ipv6 = dns_val("ipv6").and_then(|v| v.as_bool());
        let current_dns_enhanced_mode = dns_val("enhanced-mode").and_then(|v| v.as_str()).map(String::from);
        let current_find_process_mode = runtime_doc.as_ref().and_then(|d| d.get("find-process-mode")).and_then(|v| v.as_str()).map(String::from);
        let current_google_fixed_group_yaml = runtime_doc.as_ref()
            .and_then(|doc| doc.get("proxy-groups")).and_then(|v| v.as_sequence())
            .and_then(|seq| seq.iter().find(|g| g.get("name").and_then(|n| n.as_str()).is_some_and(|n| n.eq_ignore_ascii_case("google-fixed"))))
            .and_then(|g| obs::tap("baseline_capture_failed", "google-fixed-group(serialize)", serde_yaml::to_string(g)).ok());
        let rules_seq = runtime_doc.as_ref().and_then(|d| d.get("rules")).and_then(|v| v.as_sequence());
        let current_google_fixed_rules: Vec<String> = rules_seq
            .map(|seq| seq.iter().filter_map(|r| r.as_str()).filter(|s| crate::mihomo::rule_references_group(s, "Google-Fixed")).map(String::from).collect())
            .unwrap_or_default();
        let current_has_loopback_direct = rules_seq.is_some_and(|seq| seq.iter().any(|r| r.as_str().is_some_and(|s| {
            let t = s.trim();
            t.eq_ignore_ascii_case("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve") || t.eq_ignore_ascii_case("IP-CIDR6,::1/128,DIRECT,no-resolve")
        })));
        let current_dns_fake_ip_filter_mode = dns_val("fake-ip-filter-mode").and_then(|v| v.as_str()).map(String::from);
        let current_dns_fallback_filter_domain = dns_val("fallback-filter").and_then(|ff| ff.get("domain")).and_then(str_seq);
        let current_sniffer_enable = runtime_doc.as_ref().and_then(|d| d.get("sniffer")).and_then(|s| s.get("enable")).and_then(|v| v.as_bool());

        if let Some(ref mut existing) = bl.clash_rules {
            let mut changed = false;
            // 向下兼容旧版基线：若此前未记录过 config.yaml 顶层 ipv6 / dns 原值，仅在首次补采一次（First-Write-Wins）
            if existing.original_config_ipv6.is_none() && current_config_ipv6.is_some() {
                existing.original_config_ipv6 = current_config_ipv6;
                changed = true;
            }
            if !existing.original_dns_fallback_captured && runtime_doc.is_some() {
                // 若当前 fallback 已命中旧版工具硬塞指纹，不能将其误当成用户原值
                let is_legacy_injected = current_dns_fallback
                    .as_ref()
                    .map(|v| {
                        v.len() == 2
                            && v.iter().any(|s| s == "https://1.1.1.1/dns-query")
                            && v.iter().any(|s| s == "https://8.8.8.8/dns-query")
                    })
                    .unwrap_or(false);
                existing.original_dns_fallback = if is_legacy_injected {
                    None
                } else {
                    current_dns_fallback
                };
                existing.original_dns_fallback_captured = true;
                changed = true;
            }
            if !existing.original_dns_ipv6_captured && runtime_doc.is_some() {
                existing.original_dns_ipv6 = current_dns_ipv6;
                existing.original_dns_ipv6_captured = true;
                changed = true;
            }
            if !existing.original_dns_enhanced_mode_captured && runtime_doc.is_some() {
                existing.original_dns_enhanced_mode = current_dns_enhanced_mode;
                existing.original_dns_enhanced_mode_captured = true;
                changed = true;
            }
            if !existing.original_find_process_mode_captured && runtime_doc.is_some() {
                existing.original_find_process_mode = current_find_process_mode;
                existing.original_find_process_mode_captured = true;
                changed = true;
            }
            if !existing.original_had_google_fixed_group && current_google_fixed_group_yaml.is_some()
            {
                existing.original_had_google_fixed_group = true;
                existing.original_google_fixed_group_yaml = current_google_fixed_group_yaml;
                existing.original_google_fixed_rules = current_google_fixed_rules;
                changed = true;
            }
            if !existing.original_dns_fake_ip_filter_mode_captured && runtime_doc.is_some() {
                existing.original_dns_fake_ip_filter_mode = current_dns_fake_ip_filter_mode;
                existing.original_dns_fake_ip_filter_mode_captured = true;
                changed = true;
            }
            if !existing.original_dns_fallback_filter_domain_captured && runtime_doc.is_some() {
                existing.original_dns_fallback_filter_domain = current_dns_fallback_filter_domain;
                existing.original_dns_fallback_filter_domain_captured = true;
                changed = true;
            }
            if !existing.original_sniffer_enable_captured && runtime_doc.is_some() {
                existing.original_sniffer_enable = current_sniffer_enable;
                existing.original_sniffer_enable_captured = true;
                changed = true;
            }
            if try_backfill_agy_quic_rules_baseline(existing, dir, runtime_doc.as_ref()) {
                changed = true;
            }
            return changed;
        }
        let script_path = dir.join("profiles").join("Script.js");
        let script_existed = script_path.exists();
        let original_script = if script_existed {
            obs::read_opt("baseline_capture_failed", "Script.js", read_text_bounded_io(&script_path, 16 * 1024 * 1024))
        } else {
            None
        };
        let profiles_had_script_uid = obs::read_opt("baseline_capture_failed", "profiles.yaml", read_text_bounded_io(&dir.join("profiles.yaml"), 16 * 1024 * 1024))
            .and_then(|raw| obs::tap("baseline_capture_failed", "profiles.yaml(parse)", serde_yaml::from_str::<serde_yaml::Value>(&raw)).ok())
            .and_then(|doc| {
                doc.get("items").and_then(|v| v.as_sequence()).map(|seq| {
                    seq.iter().any(|it| {
                        it.get("uid").and_then(|v| v.as_str()) == Some("Script")
                            && it.get("file").and_then(|v| v.as_str()) == Some("Script.js")
                    })
                })
            })
            .unwrap_or(false);

        // 严格从已解析顶层 YAML 读取 mode，杜绝缩进子键（如节点 mode: gun）或行尾 # 注释污染基线
        let original_mode = runtime_doc
            .as_ref()
            .and_then(|d| d.get("mode"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| matches!(s.to_ascii_lowercase().as_str(), "rule" | "global" | "direct" | "script"));

        let (original_verge_tun, original_verge_sysproxy) = obs::read_opt("baseline_capture_failed", "verge.yaml", read_text_bounded_io(&dir.join("verge.yaml"), 16 * 1024 * 1024))
            .map(|raw| {
                let mut tun = None;
                let mut sysp = None;
                for line in raw.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("enable_tun_mode:") {
                        tun = rest.trim().parse::<bool>().ok();
                    } else if let Some(rest) = t.strip_prefix("enable_system_proxy:") {
                        sysp = rest.trim().parse::<bool>().ok();
                    }
                }
                (tun, sysp)
            })
            .unwrap_or((None, None));

        bl.clash_rules = Some(ClashRulesBaseline {
            captured_at_ms: now_ms(),
            script_existed,
            original_script,
            profiles_had_script_uid,
            original_mode,
            original_verge_tun,
            original_verge_sysproxy,
            original_config_ipv6: current_config_ipv6,
            original_dns_fallback_captured: runtime_doc.is_some(),
            original_dns_fallback: current_dns_fallback,
            original_dns_ipv6_captured: runtime_doc.is_some(),
            original_dns_ipv6: current_dns_ipv6,
            original_dns_enhanced_mode_captured: runtime_doc.is_some(),
            original_dns_enhanced_mode: current_dns_enhanced_mode,
            original_find_process_mode_captured: runtime_doc.is_some(),
            original_find_process_mode: current_find_process_mode,
            original_wininet_proxy_enable: None,
            original_had_google_fixed_group: current_google_fixed_group_yaml.is_some(),
            original_google_fixed_group_yaml: current_google_fixed_group_yaml,
            original_google_fixed_rules: current_google_fixed_rules,
            original_had_loopback_direct_rules: current_has_loopback_direct,
            original_dns_fake_ip_filter_mode_captured: runtime_doc.is_some(),
            original_dns_fake_ip_filter_mode: current_dns_fake_ip_filter_mode,
            original_dns_fallback_filter_domain_captured: runtime_doc.is_some(),
            original_dns_fallback_filter_domain: current_dns_fallback_filter_domain,
            original_sniffer_enable_captured: runtime_doc.is_some(),
            original_sniffer_enable: current_sniffer_enable,
            original_agy_quic_rules_captured: runtime_doc.is_some(),
            original_agy_quic_rules: crate::preflight::agy_quic_rules::extract_agy_quic_rules_from_yaml(runtime_doc.as_ref()),
        });
        true
    });
}

/// 首次修改 `~/.claude/settings.json` 中的 `env` 键（4 项降噪 / 非官方端点）前捕获 First-Write-Wins 基线
pub fn capture_claude_settings_env_baseline_if_needed(
    settings_path: &Path,
    existed_before: bool,
    original_env_keys: &std::collections::HashMap<String, Option<String>>,
) {
    if original_env_keys.is_empty() {
        return;
    }
    update_baseline(|bl| {
        let entry = bl
            .original_claude_settings_env
            .get_or_insert_with(|| ClaudeSettingsEnvBaseline {
                captured_at_ms: now_ms(),
                settings_path: settings_path.to_string_lossy().to_string(),
                existed_before,
                original_env: BTreeMap::new(),
            });
        let mut changed = false;
        for (k, v) in original_env_keys {
            if !entry.original_env.contains_key(k) {
                entry.original_env.insert(k.clone(), v.clone());
                changed = true;
            }
        }
        changed
    });
}

/// 首次修改 `~/.claude/settings.json` 中的 `statusLine` 桥接前捕获 First-Write-Wins 基线
pub fn capture_claude_statusline_baseline_if_needed(
    settings_path: &Path,
    existed_before: bool,
    original_statusline: Option<&Value>,
) {
    update_baseline(|bl| {
        if bl.original_claude_statusline.is_some() {
            return false;
        }
        bl.original_claude_statusline = Some(ClaudeStatusLineBaseline {
            captured_at_ms: now_ms(),
            settings_path: settings_path.to_string_lossy().to_string(),
            existed_before,
            original_statusline: original_statusline.cloned(),
        });
        true
    });
}

/// 关闭 `statusLine` 实时额度桥接后清理基线标记
pub fn clear_claude_statusline_baseline() {
    update_baseline(|bl| {
        if bl.original_claude_statusline.is_some() {
            bl.original_claude_statusline = None;
            true
        } else {
            false
        }
    });
}

/// 标记本工具写入过防火墙规则或计划任务
pub fn mark_firewall_touched(helper_task_installed: bool, killswitch_applied: bool) {
    update_baseline(|bl| {
        let entry = bl.firewall.get_or_insert_with(|| FirewallBaseline {
            captured_at_ms: now_ms(),
            helper_task_installed: false,
            killswitch_applied: false,
        });
        let mut changed = false;
        if helper_task_installed && !entry.helper_task_installed {
            entry.helper_task_installed = true;
            changed = true;
        }
        if killswitch_applied && !entry.killswitch_applied {
            entry.killswitch_applied = true;
            changed = true;
        }
        changed
    });
}

// ==================== 精准去痕纯函数（可 100% 单元测试） ====================

/// 精准清理 `profiles.yaml` 中本工具留下的痕迹，100% 保留用户后续新导入的所有订阅：
/// - 若 `remove_script_uid == true`，仅删除 `uid: Script` + `file: Script.js` 项；
/// - 从全部订阅项的 `selected` 列表中删除 `name: Claude-Fixed`。
pub fn strip_claude_from_profiles_yaml(
    raw: &str,
    remove_script_uid: bool,
) -> Result<(String, bool), String> {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(raw).map_err(|e| format!("解析 profiles.yaml 失败: {e}"))?;
    let mut changed = false;

    if let Some(items) = doc.get_mut("items").and_then(|v| v.as_sequence_mut()) {
        if remove_script_uid {
            let before = items.len();
            items.retain(|it| {
                !(it.get("uid").and_then(|v| v.as_str()) == Some("Script")
                    && it.get("file").and_then(|v| v.as_str()) == Some("Script.js"))
            });
            if items.len() != before {
                changed = true;
            }
        }
        for item in items.iter_mut() {
            if let Some(selected) = item.get_mut("selected").and_then(|v| v.as_sequence_mut()) {
                let before = selected.len();
                selected.retain(|s| s.get("name").and_then(|v| v.as_str()) != Some("Claude-Fixed"));
                if selected.len() != before {
                    changed = true;
                }
            }
        }
    }

    if !changed {
        return Ok((raw.to_string(), false));
    }
    let out = serde_yaml::to_string(&doc).map_err(|e| format!("序列化 profiles.yaml 失败: {e}"))?;
    Ok((out, true))
}

/// 精准从 `clash-verge.yaml` 剥离 `Claude-Fixed` 策略组、指向 `Claude-Fixed` 与第三方遥测的规则，
/// 并排雷清理旧版工具强注的海外 DoH `dns.fallback` 死锁（按基线精准还原 `dns` 与 `find-process-mode` 原值），
/// 完整保留当前订阅的所有真实节点与用户原有策略组。
pub fn strip_claude_from_clash_yaml(raw: &str) -> Result<(String, bool), String> {
    strip_claude_from_clash_yaml_with_baseline(raw, None)
}

/// 带基线版精准剥离函数：在移除策略组与规则的基础上，同步清理 DNS 死锁并还原被本工具改动的 DNS / `find-process-mode` 字段
pub fn strip_claude_from_clash_yaml_with_baseline(
    raw: &str,
    baseline: Option<&ClashRulesBaseline>,
) -> Result<(String, bool), String> {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(raw.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("解析 clash-verge.yaml 失败: {e}"))?;
    let mut changed = false;

    // 预先收集订阅全部存活节点名及合规海外节点名（用于防空 select 组及过滤 Google-Fixed 基线中的已下架幽灵节点）
    let all_live_proxy_names: std::collections::HashSet<String> = doc
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let all_live_provider_names: std::collections::HashSet<String> = doc
        .get("proxy-providers")
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let fallback_nodes: Vec<String> = doc
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .filter(|n| !crate::mihomo::is_blocked_node_name(n))
                .collect()
        })
        .unwrap_or_default();
    if let Some(groups) = doc.get_mut("proxy-groups").and_then(|v| v.as_sequence_mut()) {
        let before = groups.len();
        groups.retain(|g| {
            g.get("name")
                .and_then(|v| v.as_str())
                .map(|n| n != "Claude-Fixed")
                .unwrap_or(true)
        });
        if groups.len() != before {
            changed = true;
        }
        for g in groups.iter_mut() {
            let has_use = g
                .get("use")
                .and_then(|v| v.as_sequence())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if let Some(proxies) = g.get_mut("proxies").and_then(|v| v.as_sequence_mut()) {
                let b = proxies.len();
                proxies.retain(|p| p.as_str() != Some("Claude-Fixed"));
                if proxies.len() != b {
                    changed = true;
                    // P0-2：若剥离 Claude-Fixed 后该策略组变为空且无 use，自动回填可用节点或 DIRECT，绝不产出破坏 Mihomo 的空 select 组！
                    if proxies.is_empty() && !has_use {
                        if !fallback_nodes.is_empty() {
                            for n in &fallback_nodes {
                                proxies.push(serde_yaml::Value::String(n.clone()));
                            }
                        } else {
                            proxies.push(serde_yaml::Value::String("DIRECT".into()));
                        }
                    }
                }
            }
        }
        // v5 撤回对称 + RB-02：若首次基线存在用户原 Google-Fixed 策略组（合组时被合并/移除），恢复前先剔除订阅更新后已下架的幽灵节点名，防止 Mihomo 热重载报 HTTP 400 死锁
        if let Some(bl) = baseline {
            if bl.original_had_google_fixed_group {
                if let Some(ref orig_g_yaml) = bl.original_google_fixed_group_yaml {
                    if let Ok(mut orig_g_val) = serde_yaml::from_str::<serde_yaml::Value>(orig_g_yaml) {
                        let other_group_names: std::collections::HashSet<String> = groups
                            .iter()
                            .filter_map(|g| g.get("name").and_then(|v| v.as_str()))
                            .filter(|n| {
                                !n.eq_ignore_ascii_case("google-fixed")
                                    && !n.eq_ignore_ascii_case("claude-fixed")
                            })
                            .map(ToString::to_string)
                            .collect();
                        let mut has_live_use = false;
                        if let Some(use_seq) = orig_g_val
                            .get_mut("use")
                            .and_then(|v| v.as_sequence_mut())
                        {
                            use_seq.retain(|u| {
                                u.as_str()
                                    .is_some_and(|name| all_live_provider_names.contains(name))
                            });
                            has_live_use = !use_seq.is_empty();
                        }
                        let mut proxies_empty = true;
                        if let Some(p_seq) = orig_g_val
                            .get_mut("proxies")
                            .and_then(|v| v.as_sequence_mut())
                        {
                            p_seq.retain(|p| {
                                let Some(name) = p.as_str() else {
                                    return false;
                                };
                                matches!(
                                    name,
                                    "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
                                ) || all_live_proxy_names.contains(name)
                                    || other_group_names.contains(name)
                            });
                            proxies_empty = p_seq.is_empty();
                        }
                        if proxies_empty && !has_live_use {
                            let fill: Vec<serde_yaml::Value> = if !fallback_nodes.is_empty() {
                                fallback_nodes
                                    .iter()
                                    .map(|n| serde_yaml::Value::String(n.clone()))
                                    .collect()
                            } else {
                                // 严禁从 all_live_proxy_names 盲捞已被 fallback_nodes 排除的禁区节点！
                                vec![serde_yaml::Value::String("DIRECT".into())]
                            };
                            if let Some(map) = orig_g_val.as_mapping_mut() {
                                map.insert(
                                    serde_yaml::Value::String("proxies".into()),
                                    serde_yaml::Value::Sequence(fill),
                                );
                            }
                        }
                        if let Some(pos) = groups.iter().position(|g| {
                            g.get("name")
                                .and_then(|v| v.as_str())
                                .is_some_and(|n| n.eq_ignore_ascii_case("google-fixed"))
                        }) {
                            groups[pos] = orig_g_val;
                        } else {
                            groups.push(orig_g_val);
                        }
                        changed = true;
                    }
                }
            }
        }
    }

    if let Some(rules) = doc.get_mut("rules").and_then(|v| v.as_sequence_mut()) {
        let saved_cfg = crate::config::load_config(&crate::config::default_config_path());
        let custom_rejects = saved_cfg.custom_reject_domains;
        let custom_claudes = saved_cfg.custom_claude_domains;
        let strip_guard_loopback = baseline
            .map(|b| !b.original_had_loopback_direct_rules)
            .unwrap_or(true);
        let orig_agy_quic = baseline.map(|b| b.original_agy_quic_rules.as_slice()).unwrap_or(&[]);
        let before = rules.len();
        rules.retain(|r| {
            let Some(line) = r.as_str() else { return true; };
            let trimmed = line.trim();
            // ND-01 + P1-A7 + v5：同步精准剥离本工具注入的 QUIC（保留基线原生 AGY QUIC 项）与 AGY 遥测拦截规则
            if crate::preflight::agy_quic_rules::should_strip_guard_quic_on_rollback(trimmed, orig_agy_quic)
                || crate::mihomo::is_guard_agy_telemetry_reject_rule(trimmed)
                || custom_claudes.iter().any(|d| trimmed.eq_ignore_ascii_case(&format!("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d})),REJECT")))
            {
                return false;
            }
            if strip_guard_loopback
                && (trimmed.eq_ignore_ascii_case("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
                    || trimmed.eq_ignore_ascii_case("IP-CIDR6,::1/128,DIRECT,no-resolve"))
            {
                return false;
            }
            if crate::mihomo::rule_references_group(trimmed, "Claude-Fixed") {
                return false;
            }
            let parts: Vec<&str> = trimmed.split(',').map(|s| s.trim()).collect();
            if parts.contains(&"Claude-Fixed") {
                return false;
            }
            // 修复 E1 + ND-05 + P2-1：统一复用 mihomo 唯一原语剥离第 3 层第三方遥测规则（新旧格式、免疫空白差异）与自定义 REJECT 规则
            if crate::mihomo::is_guard_claude_telemetry_reject_rule(trimmed) {
                return false;
            }
            if parts.len() >= 3
                && parts[0].eq_ignore_ascii_case("DOMAIN-SUFFIX")
                && parts[2].eq_ignore_ascii_case("REJECT")
                && custom_rejects
                    .iter()
                    .any(|d| parts[1].eq_ignore_ascii_case(d))
            {
                return false;
            }
            true
        });
        // v5 撤回对称：若首次基线中存在原 Google-Fixed 规则（合组时被并入 Claude-Fixed），撤回时无损补回原规则
        if let Some(bl) = baseline {
            if !bl.original_google_fixed_rules.is_empty() {
                let mut existing_set: std::collections::HashSet<String> = rules
                    .iter()
                    .filter_map(|r| r.as_str().map(|s| s.trim().to_string()))
                    .collect();
                let mut restored: Vec<serde_yaml::Value> = Vec::new();
                for orig_r in &bl.original_google_fixed_rules {
                    let t = orig_r.trim().to_string();
                    if !t.is_empty() && existing_set.insert(t.clone()) {
                        restored.push(serde_yaml::Value::String(t));
                    }
                }
                if !restored.is_empty() {
                    restored.append(rules);
                    *rules = restored;
                    changed = true;
                }
            }
        }
        if rules.len() != before {
            changed = true;
        }
    }

    // 清理/还原 DNS 死锁与被本工具改动的 DNS / sniffer 字段（根治“撤回后仍因残留 1.1.1.1/8.8.8.8 DoH fallback 断网”与 v5 DNS 字段失对称）
    if let Some(bl) = baseline {
        if let Some(dns_map) = doc.get_mut("dns").and_then(|v| v.as_mapping_mut()) {
            if bl.original_dns_fallback_captured {
                let fb_key = serde_yaml::Value::String("fallback".into());
                match &bl.original_dns_fallback {
                    None => {
                        if dns_map.remove(&fb_key).is_some() {
                            changed = true;
                        }
                    }
                    Some(orig_fb) => {
                        let desired = serde_yaml::Value::Sequence(
                            orig_fb
                                .iter()
                                .map(|s| serde_yaml::Value::String(s.clone()))
                                .collect(),
                        );
                        if dns_map.get(&fb_key) != Some(&desired) {
                            dns_map.insert(fb_key, desired);
                            changed = true;
                        }
                    }
                }
            }
            if let Some(orig_dns_v6) = bl.original_dns_ipv6 {
                let k = serde_yaml::Value::String("ipv6".into());
                if dns_map.get(&k).and_then(|v| v.as_bool()) != Some(orig_dns_v6) {
                    dns_map.insert(k, serde_yaml::Value::Bool(orig_dns_v6));
                    changed = true;
                }
            } else if bl.original_dns_ipv6_captured {
                let k = serde_yaml::Value::String("ipv6".into());
                if dns_map.remove(&k).is_some() {
                    changed = true;
                }
            }
            if let Some(ref orig_enh) = bl.original_dns_enhanced_mode {
                let k = serde_yaml::Value::String("enhanced-mode".into());
                if dns_map.get(&k).and_then(|v| v.as_str()) != Some(orig_enh.as_str()) {
                    dns_map.insert(k, serde_yaml::Value::String(orig_enh.clone()));
                    changed = true;
                }
            } else if bl.original_dns_enhanced_mode_captured {
                let k = serde_yaml::Value::String("enhanced-mode".into());
                if dns_map.remove(&k).is_some() {
                    changed = true;
                }
            }
            if let Some(ref orig_fip_mode) = bl.original_dns_fake_ip_filter_mode {
                let k = serde_yaml::Value::String("fake-ip-filter-mode".into());
                if dns_map.get(&k).and_then(|v| v.as_str()) != Some(orig_fip_mode.as_str()) {
                    dns_map.insert(k, serde_yaml::Value::String(orig_fip_mode.clone()));
                    changed = true;
                }
            } else if bl.original_dns_fake_ip_filter_mode_captured {
                let k = serde_yaml::Value::String("fake-ip-filter-mode".into());
                if dns_map.remove(&k).is_some() {
                    changed = true;
                }
            }
            if bl.original_dns_fallback_filter_domain_captured {
                let ff_key = serde_yaml::Value::String("fallback-filter".into());
                if let Some(ff_map) = dns_map.get_mut(&ff_key).and_then(|v| v.as_mapping_mut()) {
                    let dom_key = serde_yaml::Value::String("domain".into());
                    match &bl.original_dns_fallback_filter_domain {
                        Some(orig_doms) => {
                            let desired = serde_yaml::Value::Sequence(
                                orig_doms
                                    .iter()
                                    .map(|s| serde_yaml::Value::String(s.clone()))
                                    .collect(),
                            );
                            if ff_map.get(&dom_key) != Some(&desired) {
                                ff_map.insert(dom_key, desired);
                                changed = true;
                            }
                        }
                        None => {
                            if ff_map.remove(&dom_key).is_some() {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        if let Some(orig_sniffer) = bl.original_sniffer_enable {
            if let Some(sniffer_map) = doc.get_mut("sniffer").and_then(|v| v.as_mapping_mut()) {
                let k = serde_yaml::Value::String("enable".into());
                if sniffer_map.get(&k).and_then(|v| v.as_bool()) != Some(orig_sniffer) {
                    sniffer_map.insert(k, serde_yaml::Value::Bool(orig_sniffer));
                    changed = true;
                }
            }
        } else if bl.original_sniffer_enable_captured {
            if let Some(sniffer_map) = doc.get_mut("sniffer").and_then(|v| v.as_mapping_mut()) {
                let k = serde_yaml::Value::String("enable".into());
                if sniffer_map.remove(&k).is_some() {
                    changed = true;
                }
            }
        }
        if let Some(ref orig_fpm) = bl.original_find_process_mode {
            if let Some(root) = doc.as_mapping_mut() {
                let k = serde_yaml::Value::String("find-process-mode".into());
                if root.get(&k).and_then(|v| v.as_str()) != Some(orig_fpm.as_str()) {
                    root.insert(k, serde_yaml::Value::String(orig_fpm.clone()));
                    changed = true;
                }
            }
        } else if bl.original_find_process_mode_captured {
            if let Some(root) = doc.as_mapping_mut() {
                let k = serde_yaml::Value::String("find-process-mode".into());
                if root.remove(&k).is_some() {
                    changed = true;
                }
            }
        }
    }
    // 无论有无基线，均执行兜底 DNS 死锁排雷（清除旧版 FDtools 硬塞的 1.1.1.1/8.8.8.8 DoH fallback）
    if crate::preflight::sanitize_clash_dns_deadlock_in_yaml_value(&mut doc, true) {
        changed = true;
    }

    if !changed {
        return Ok((raw.to_string(), false));
    }
    let out =
        serde_yaml::to_string(&doc).map_err(|e| format!("序列化 clash-verge.yaml 失败: {e}"))?;
    Ok((out, true))
}

// ==================== 状态总览查询 ====================

/// 扫描系统基线与当前真实状态（带 15s 轻量内存 TTL 缓存），供前端「撤回中心」与「一键网络急救」秒开展示
pub async fn inspect_rollback_status_cached(force: bool) -> RollbackOverview {
    if !force {
        if let Ok(guard) = rollback_overview_cache().lock() {
            if let Some((cached_at, cached)) = guard.as_ref() {
                if cached_at.elapsed() < ROLLBACK_INSPECT_CACHE_TTL {
                    return cached.clone();
                }
            }
        }
    }
    let fresh = inspect_rollback_status().await;
    if let Ok(mut guard) = rollback_overview_cache().lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

/// 强制实时扫描系统基线与当前真实状态，供撤回后复核与单测直接调用
pub async fn inspect_rollback_status() -> RollbackOverview {
    let path = baseline_file_path();
    let baseline_exists = path.exists();
    let bl = load_baseline_from(&path);

    let (
        is_elevated,
        loopback_adapters,
        active_fw,
        clash_has_claude_group,
        helper_exists,
        clash_dns_deadlock_detected,
    ) = tokio::task::spawn_blocking(|| {
        let elev = is_current_process_elevated();
        let dns_bad: Vec<String> = detect_loopback_dns_physical_adapters()
            .into_iter()
            .map(|(idx, name)| format!("{name} (#{idx})"))
            .collect();
        let fw = has_active_guard_firewall_rules();
        let (helper_ready, _, _) = crate::killswitch::check_firewall_helper_ready();
        let (has_script_or_group, dns_deadlock) = clash_verge_config_dir()
            .map(|d| {
                let runtime_raw = obs::read_opt("inspect_read_failed", "clash-verge.yaml", read_text_bounded_io(&d.join("clash-verge.yaml"), 16 * 1024 * 1024));
                let script_raw = obs::read_opt("inspect_read_failed", "Script.js", read_text_bounded_io(&d.join("profiles").join("Script.js"), 16 * 1024 * 1024));
                let has_group = runtime_raw
                    .as_deref()
                    .map(|s| s.contains("Claude-Fixed"))
                    .unwrap_or(false);
                let has_script = script_raw
                    .as_deref()
                    .map(|s| {
                        s.contains("Claude-Fixed")
                            && !s.contains("// [FD-CLAUDE-GUARD-NEUTRALIZED]")
                    })
                    .unwrap_or(false);
                let yaml_deadlock = runtime_raw
                    .as_deref()
                    .map(crate::preflight::detect_clash_yaml_dns_deadlock)
                    .unwrap_or(false);
                let script_deadlock = script_raw
                    .as_deref()
                    .map(crate::preflight::detect_script_js_dns_deadlock)
                    .unwrap_or(false);
                (has_group || has_script, yaml_deadlock || script_deadlock)
            })
            .unwrap_or((false, false));
        (elev, dns_bad, fw, has_script_or_group, helper_ready, dns_deadlock)
    })
    .await
    .unwrap_or((false, Vec::new(), false, false, false, false));

    // 在线轻量检测 Clash 是否陷入 `mode=global` 且 `GLOBAL -> DIRECT`（看似开代理实则全直连）
    let clash_global_direct_trap = if let Some(ep) = discover_endpoint().await {
        is_mihomo_global_direct_trap(&ep).await
    } else {
        false
    };

    let clash_touched = bl.clash_rules.is_some() || clash_has_claude_group;
    let ipv6_touched = bl.sys_ipv6.is_some();
    let loc_touched = bl.sys_location.is_some();
    let webrtc_touched = bl.sys_webrtc.is_some();
    let env_touched = bl.sys_env.is_some();
    let claude_settings_touched =
        bl.original_claude_settings_env.is_some() || bl.original_claude_statusline.is_some();
    let fw_touched = bl.firewall.is_some() || active_fw || helper_exists;

    let items = vec![
        RollbackItemStatus {
            id: "clash_rules".into(),
            title: "Clash 策略组与覆写脚本（Claude-Fixed）".into(),
            category: "Clash 配置".into(),
            touched_by_guard: clash_touched,
            can_rollback: clash_touched,
            original_summary: match &bl.clash_rules {
                Some(c) if c.script_existed => "原存在自定义 Script.js（已备份）".into(),
                Some(_) => "原无 Claude-Fixed 策略组与全局 Script.js".into(),
                None => "未记录过基线（按安全精准剥离处理）".into(),
            },
            current_summary: if clash_has_claude_group {
                "当前 Clash 配置中存在 Claude-Fixed 规则/脚本".into()
            } else {
                "当前配置中未检测到 Claude-Fixed 残留".into()
            },
            risk_note: "精准移除 Claude-Fixed 策略组与规则并热重载，100% 保留你后续新导入的所有订阅。".into(),
        },
        RollbackItemStatus {
            id: "sys_ipv6".into(),
            title: "物理网卡 IPv6 绑定与系统优先策略".into(),
            category: "Windows 网络".into(),
            touched_by_guard: ipv6_touched,
            can_rollback: ipv6_touched,
            original_summary: match &bl.sys_ipv6 {
                Some(v) => format!(
                    "已记录 {} 张物理网卡原态；DisabledComponents 原值={}",
                    v.adapters.len(),
                    v.disabled_components
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "未设置".into())
                ),
                None => "本工具未修改过 IPv6".into(),
            },
            current_summary: if ipv6_touched {
                "已由本工具禁用物理网卡 IPv6".into()
            } else {
                "保持系统原状".into()
            },
            risk_note: "若校园网、内网或 NAS 依赖 IPv6，可随时一键恢复修改前的精确原值。".into(),
        },
        RollbackItemStatus {
            id: "sys_location".into(),
            title: "Windows 系统定位权限与 lfsvc 服务".into(),
            category: "Windows 隐私".into(),
            touched_by_guard: loc_touched,
            can_rollback: loc_touched,
            original_summary: match &bl.sys_location {
                Some(l) => format!(
                    "HKLM={} / HKCU={} / lfsvc Start={}",
                    l.hklm_value.as_deref().unwrap_or("未设置"),
                    l.hkcu_value.as_deref().unwrap_or("未设置"),
                    l.lfsvc_start
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "3(手动)".into())
                ),
                None => "本工具未修改过系统定位".into(),
            },
            current_summary: if loc_touched {
                "已由本工具关闭定位并停用 lfsvc".into()
            } else {
                "保持系统原状".into()
            },
            risk_note: "撤回后将恢复天气、地图、自动时区等依赖 Windows 定位的系统功能。".into(),
        },
        RollbackItemStatus {
            id: "sys_webrtc".into(),
            title: "Chrome / Edge WebRTC 浏览器组策略".into(),
            category: "浏览器策略".into(),
            touched_by_guard: webrtc_touched,
            can_rollback: webrtc_touched,
            original_summary: match &bl.sys_webrtc {
                Some(w) => format!("已记录 {} 条浏览器策略原值", w.entries.len()),
                None => "本工具未写入过浏览器组策略".into(),
            },
            current_summary: if webrtc_touched {
                "已写入 WebRtcIPHandling 策略".into()
            } else {
                "保持系统原状".into()
            },
            risk_note: "撤回后可消除浏览器「由你的组织管理」提示，并恢复网页视频会议直连 UDP。".into(),
        },
        RollbackItemStatus {
            id: "sys_env".into(),
            title: "系统代理（WinINET）与环境变量".into(),
            category: "Windows 网络".into(),
            touched_by_guard: env_touched,
            can_rollback: env_touched,
            original_summary: match &bl.sys_env {
                Some(e) => format!(
                    "已记录 HKCU({}) / HKLM({}) / WinINET({}) 原始配置",
                    e.hkcu_env.len(),
                    e.hklm_env.len(),
                    e.wininet_proxy_server.as_deref().unwrap_or("无变更")
                ),
                None => "本工具未修改过系统代理或环境变量".into(),
            },
            current_summary: if env_touched {
                "已按当前 Clash 端口校准代理与环境变量".into()
            } else {
                "保持系统原状".into()
            },
            risk_note: "撤回后恢复修改前的环境变量、WinINET 代理与 Claude settings.json 原值。".into(),
        },
        RollbackItemStatus {
            id: "claude_settings".into(),
            title: "Claude CLI 隐私降噪与官方端点配置（settings.json）".into(),
            category: "Claude 配置".into(),
            touched_by_guard: claude_settings_touched,
            can_rollback: claude_settings_touched,
            original_summary: match (&bl.original_claude_settings_env, &bl.original_claude_statusline) {
                (Some(s), Some(_)) => format!(
                    "已记录 {} 个 env 键与原始 statusLine 配置（首次基线）",
                    s.original_env.len()
                ),
                (Some(s), None) => format!(
                    "已记录 {} 个 settings.json env 键修改前原值（首次基线）",
                    s.original_env.len()
                ),
                (None, Some(sl)) => {
                    if sl.original_statusline.is_some() {
                        "原存在自定义 statusLine（已记录首次基线与链式透传）".into()
                    } else {
                        "原无 statusLine 配置（已记录首次基线）".into()
                    }
                }
                (None, None) => "本工具未修改过 ~/.claude/settings.json".into(),
            },
            current_summary: if claude_settings_touched {
                if bl.original_claude_statusline.is_some() {
                    "已由本工具写入降噪/端点配置或实时额度 statusLine 桥接".into()
                } else {
                    "已由本工具补齐降噪开关或还原官方端点".into()
                }
            } else {
                "保持配置原状".into()
            },
            risk_note: "仅精准还原被本工具改动的 env 键与 statusLine，100% 保留你的自定义 hooks 与 permissions。".into(),
        },
        RollbackItemStatus {
            id: "firewall".into(),
            title: "Defender 防火墙熔断规则与守护计划任务".into(),
            category: "Windows 安全".into(),
            touched_by_guard: fw_touched,
            can_rollback: fw_touched,
            original_summary: "使用前无 FDClaudeGuard 防火墙规则与计划任务".into(),
            current_summary: format!(
                "防火墙规则：{}｜计划任务：{}",
                if active_fw { "存在拦截规则" } else { "已放行(0)" },
                if helper_exists { "已安装" } else { "未安装" }
            ),
            risk_note: "卸载前或排障时一键彻底清除所有本工具防火墙拦截规则与守护任务，防止永久封死 Claude。".into(),
        },
    ];

    let touched_count = items.iter().filter(|i| i.touched_by_guard).count();

    RollbackOverview {
        baseline_exists,
        baseline_path: path.to_string_lossy().to_string(),
        is_elevated,
        loopback_dns_adapters: loopback_adapters,
        active_firewall_rules: active_fw,
        clash_dns_deadlock_detected,
        clash_global_direct_trap,
        touched_count,
        items,
    }
}

// ==================== 6 项精准单项撤回实现 ====================

const NEUTRALIZED_SCRIPT_TAG: &str = "// [FD-CLAUDE-GUARD-NEUTRALIZED]";

/// RB-01：无损停用用户自定义 `Script.js` 中的 `CLAUDE_RULES`、`TUN-HARDEN` 与 `Claude-Fixed` 建组注入（保持 JS 语法 100% 合法，保护用户手写扩展代码不丢失且消除未撤回假残留）
fn neutralize_fd_guard_markers_in_custom_script(raw: &str) -> Option<String> {
    const RULES_BEGIN: &str = "// === FD-CLAUDE-GUARD:CLAUDE-RULES:BEGIN ===";
    const RULES_END: &str = "// === FD-CLAUDE-GUARD:CLAUDE-RULES:END ===";
    const TUN_BEGIN: &str = "// === FD-CLAUDE-GUARD:TUN-HARDEN:BEGIN ===";
    const TUN_END: &str = "// === FD-CLAUDE-GUARD:TUN-HARDEN:END ===";
    let clean_raw = raw
        .strip_prefix(NEUTRALIZED_SCRIPT_TAG)
        .map(|s| s.trim_start_matches(['\r', '\n']))
        .unwrap_or(raw);
    let (s_idx, e_rel) = (clean_raw.find(RULES_BEGIN)?, clean_raw.find(RULES_END)?);
    if s_idx >= e_rel {
        return None;
    }
    let end_idx = e_rel + RULES_END.len();
    let mut out = String::with_capacity(clean_raw.len() + 256);
    out.push_str(NEUTRALIZED_SCRIPT_TAG);
    out.push('\n');
    out.push_str(&clean_raw[..s_idx]);
    out.push_str(RULES_BEGIN);
    out.push_str("\n// [FD Claude Guard] 已撤回 Claude-Fixed 规则块（保留起止标记壳以便后续一键无损恢复，完整保留用户自定义扩展脚本）\nconst CLAUDE_RULES = [];\n");
    out.push_str(RULES_END);
    out.push_str(&clean_raw[end_idx..]);
    if let (Some(ts), Some(te)) = (out.find(TUN_BEGIN), out.find(TUN_END)) {
        if ts < te {
            let te_end = te + TUN_END.len();
            let mut stripped_tun = String::with_capacity(out.len());
            stripped_tun.push_str(&out[..ts]);
            stripped_tun.push_str("  ");
            stripped_tun.push_str(TUN_BEGIN.trim());
            stripped_tun.push_str("\n  // [FD Claude Guard] 已撤回 TUN 路由硬化块\n  ");
            stripped_tun.push_str(TUN_END.trim());
            stripped_tun.push_str(&out[te_end..]);
            out = stripped_tun;
        }
    }
    // 停用模板内置的 Claude-Fixed 自动建组，防止撤回后仍继续在订阅更新时生成空 Claude-Fixed 策略组
    out = out
        .replace(
            "if (existingIdx >= 0) {\n    config[\"proxy-groups\"][existingIdx] = claudeGroup;\n  } else {\n    config[\"proxy-groups\"].unshift(claudeGroup);\n  }",
            "/* [FD-CLAUDE-GUARD-NEUTRALIZED: skip Claude-Fixed group injection] */",
        );
    Some(out)
}

/// RB-01：安全撤回或剥离 `profiles/Script.js`（修改/删除前强制落盘 `.pre-rollback-{ts}.bak` 快照，备份失败立即报错中止，绝不盲覆或硬删用户后增的自定义扩展代码）
pub(crate) fn safe_rollback_script_js_file(
    script_path: &Path,
    cfg: Option<&ClashRulesBaseline>,
) -> Result<Option<String>, String> {
    let current_raw_opt = obs::read_opt("script_js_read_failed", "Script.js", read_text_bounded_io(script_path, 16 * 1024 * 1024));
    let save_pre_rollback_bak = |raw_content: &str| -> Result<(), String> {
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let bak_path = script_path.with_file_name(format!("Script.js.pre-rollback-{ts}.bak"));
        crate::config::atomic_write_text_safe(
            &bak_path,
            raw_content,
            "创建 Script.js 撤回前安全备份失败，已中止删改以保护用户脚本",
        )
    };

    if let Some(c) = cfg {
        if c.script_existed {
            if let Some(ref orig) = c.original_script {
                if let Some(ref cur) = current_raw_opt {
                    if cur != orig {
                        save_pre_rollback_bak(cur)?;
                        let user_added_custom_later =
                            crate::preflight::is_custom_user_override_script(cur)
                                && !crate::preflight::is_custom_user_override_script(orig);
                        if user_added_custom_later {
                            if let Some(neutralized) =
                                neutralize_fd_guard_markers_in_custom_script(cur)
                            {
                                crate::config::atomic_write_text_safe(
                                    script_path,
                                    &neutralized,
                                    "无损剥离自定义 Script.js 中的规则块失败",
                                )?;
                                return Ok(Some(
                                    "已无损清空 Script.js 中的本工具规则块并完整保留你新增的自定义代码（已备份 .pre-rollback.bak）".into(),
                                ));
                            }
                        }
                    }
                }
                crate::config::atomic_write_text_safe(script_path, orig, "还原原 Script.js 失败")?;
                return Ok(Some("已恢复用户原有 Script.js（原运行态已留存 .pre-rollback.bak）".into()));
            }
        } else if let Some(ref cur) = current_raw_opt {
            save_pre_rollback_bak(cur)?;
            if crate::preflight::is_custom_user_override_script(cur) {
                if let Some(neutralized) = neutralize_fd_guard_markers_in_custom_script(cur) {
                    crate::config::atomic_write_text_safe(
                        script_path,
                        &neutralized,
                        "无损剥离自定义 Script.js 中的规则块失败",
                    )?;
                    return Ok(Some(
                        "检测到你在 Script.js 中新增了自定义代码，已仅剥离本工具规则块并完整保留自定义脚本（已备份 .pre-rollback.bak）".into(),
                    ));
                }
            }
            crate::config::remove_file_safe(script_path).map_err(|e| {
                format!("移除本工具写入的 Script.js 失败（请确认未被占用后重试）: {e}")
            })?;
            return Ok(Some("已移除本工具写入的 Script.js（已备份 .pre-rollback.bak）".into()));
        }
    } else if let Some(ref cur) = current_raw_opt {
        if cur.contains("Claude-Fixed") && !cur.contains(NEUTRALIZED_SCRIPT_TAG) {
            save_pre_rollback_bak(cur)?;
            if crate::preflight::is_custom_user_override_script(cur) {
                if let Some(neutralized) = neutralize_fd_guard_markers_in_custom_script(cur) {
                    crate::config::atomic_write_text_safe(
                        script_path,
                        &neutralized,
                        "无损剥离自定义 Script.js 中的规则块失败",
                    )?;
                    return Ok(Some(
                        "已无损剥离全局 Script.js 中的 Claude-Fixed 规则块并保留用户自定义代码".into(),
                    ));
                }
            }
            crate::config::remove_file_safe(script_path)
                .map_err(|e| format!("移除含 Claude-Fixed 的全局 Script.js 失败: {e}"))?;
            return Ok(Some("已移除含 Claude-Fixed 的全局 Script.js（已备份 .pre-rollback.bak）".into()));
        }
    }
    Ok(None)
}

async fn rollback_clash_rules_inner(bl: &SystemBaseline) -> Result<String, String> {
    let dir = clash_verge_config_dir()
        .ok_or_else(|| "未检测到 Clash Verge Rev 配置目录，无法撤回 Clash 规则。".to_string())?;

    let mut actions: Vec<String> = Vec::new();
    let cfg = bl.clash_rules.as_ref();

    // 1. RB-01：安全恢复、标记块无损剥离或删除 profiles/Script.js（带 .pre-rollback.bak 安全快照）
    let script_path = dir.join("profiles").join("Script.js");
    if let Some(msg) = safe_rollback_script_js_file(&script_path, cfg)? {
        actions.push(msg);
    }

    // 2. 精准清理 profiles.yaml（绝不整文件覆盖，100% 保留用户后续新增订阅）
    let profiles_path = dir.join("profiles.yaml");
    if let Ok(raw) = crate::config::read_text_bounded_safe(&profiles_path, 16 * 1024 * 1024) {
        let remove_uid = cfg.map(|c| !c.profiles_had_script_uid).unwrap_or(true);
        let (updated, changed) = strip_claude_from_profiles_yaml(&raw, remove_uid)?;
        if changed {
            crate::config::atomic_write_text_safe(
                &profiles_path,
                &updated,
                "回写 profiles.yaml 失败",
            )?;
            actions.push("已清理 profiles.yaml 中的 Claude-Fixed 绑定（完整保留现有订阅）".into());
        }
    }

    // 3. 精准剥离 clash-verge.yaml 中的 Claude-Fixed 策略组与规则、排雷 DNS 死锁并还原被改动字段，热重载 Mihomo
    let runtime_yaml = dir.join("clash-verge.yaml");
    let mut reloaded = false;
    if let Ok(raw) = crate::config::read_text_bounded_safe(&runtime_yaml, 16 * 1024 * 1024) {
        let (mut updated, mut changed) = strip_claude_from_clash_yaml_with_baseline(&raw, cfg)?;
        if let Some(orig_v6) = cfg.and_then(|c| c.original_config_ipv6) {
            if read_top_level_yaml_bool(&updated, "ipv6") != Some(orig_v6) {
                updated = patch_top_level_yaml_bool(&updated, "ipv6", orig_v6);
                changed = true;
            }
        }
        if changed {
            crate::config::atomic_write_text_safe(
                &runtime_yaml,
                &updated,
                "回写 clash-verge.yaml 失败",
            )?;
            if let Some(ep) = discover_endpoint().await {
                match reload_config_via_payload(&ep, &updated).await {
                    Ok(_) => {
                        reloaded = true;
                        actions.push("已热重载 Mihomo，Claude-Fixed 策略组与残留 DNS 注入已即时移除".into());
                    }
                    Err(reload_err) => {
                        // P0-2：热重载被 Mihomo 拒绝时立即回滚原磁盘文件并显式报错，绝不静默吞错清空基线！
                        obs::swallow("clash_rollback_restore_failed", "clash-verge.yaml", crate::config::atomic_write_text_safe(&runtime_yaml, &raw, "回滚 clash-verge.yaml 原文件失败"));
                        obs::fail("clash_reload_rejected", "clash-verge.yaml", &reload_err.to_string());
                        return Err(format!(
                            "撤回后 Mihomo 热重载拒绝了配置文件（已自动还原磁盘原配置并保留基线）：{reload_err}"
                        ));
                    }
                }
            }
            if !reloaded {
                actions.push("已清理 clash-verge.yaml 中的 Claude-Fixed 与残留 DNS 注入（Clash 重载订阅后生效）".into());
            }
        }
    }

    // 4. 若基线记录了 config.yaml 原始顶层 ipv6 值，精准还原并确保内核一致
    if let Some(orig_v6) = cfg.and_then(|c| c.original_config_ipv6) {
        let cfg_yaml = dir.join("config.yaml");
        if let Ok(raw) = crate::config::read_text_bounded_safe(&cfg_yaml, 16 * 1024 * 1024) {
            if read_top_level_yaml_bool(&raw, "ipv6") != Some(orig_v6) {
                let restored = patch_top_level_yaml_bool(&raw, "ipv6", orig_v6);
                crate::config::atomic_write_text_safe(
                    &cfg_yaml,
                    &restored,
                    "还原 config.yaml ipv6 失败",
                )?;
                actions.push(format!("已还原 Clash config.yaml 原始 ipv6: {orig_v6}"));
            }
        }
        if !reloaded {
            if let Some(ep) = discover_endpoint().await {
                obs::swallow("clash_ipv6_patch_failed", "mihomo_ipv6", crate::mihomo::patch_ipv6_enabled(&ep, orig_v6).await);
            }
        }
    }

    // 5. 若基线记录了 verge.yaml 的原始 TUN / 系统代理开关或 WinINET ProxyEnable，精准还原并同步内核
    let orig_tun_opt = cfg.and_then(|c| c.original_verge_tun);
    let orig_sp_opt = cfg.and_then(|c| c.original_verge_sysproxy);
    if orig_tun_opt.is_some() || orig_sp_opt.is_some() {
        let verge_yaml = dir.join("verge.yaml");
        if let Ok(raw) = crate::config::read_text_bounded_safe(&verge_yaml, 16 * 1024 * 1024) {
            let mut next = raw.clone();
            if let Some(orig_tun) = orig_tun_opt {
                if read_top_level_yaml_bool(&next, "enable_tun_mode") != Some(orig_tun) {
                    next = patch_top_level_yaml_bool(&next, "enable_tun_mode", orig_tun);
                }
            }
            if let Some(orig_sp) = orig_sp_opt {
                if read_top_level_yaml_bool(&next, "enable_system_proxy") != Some(orig_sp) {
                    next = patch_top_level_yaml_bool(&next, "enable_system_proxy", orig_sp);
                }
            }
            if next != raw {
                crate::config::atomic_write_text_safe(
                    &verge_yaml,
                    &next,
                    "还原 verge.yaml 原始 TUN/系统代理开关失败",
                )?;
                actions.push("已还原 verge.yaml 原始 TUN/系统代理开关".into());
            }
        }
        if let Some(orig_tun) = orig_tun_opt {
            if let Some(ep) = discover_endpoint().await {
                if let Ok(m_cfg) = fetch_configs(&ep).await {
                    if m_cfg.tun_enable != orig_tun {
                        obs::swallow("clash_tun_patch_failed", "mihomo_tun", patch_tun_enabled(&ep, orig_tun).await);
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    if orig_sp_opt == Some(true)
        && cfg.and_then(|c| c.original_wininet_proxy_enable) == Some(1)
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
        use winreg::RegKey;
        if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_SET_VALUE,
        ) {
            if obs::tap("registry_write_failed", "ProxyEnable", inet.set_value("ProxyEnable", &1u32)).is_ok() {
                notify_windows_env_and_inet_refresh();
                actions.push("已还原 Windows 系统代理开关 (ProxyEnable=1)".into());
            }
        }
    }

    // 6. 还原模式并防止撤回移除 Claude-Fixed 后 GLOBAL 策略组跌落为 DIRECT（导致看似开代理实则全直连）
    let mut mode_disk_sync_ok = true;
    if let Some(ep) = discover_endpoint().await {
        if let Some(orig_mode) = cfg.and_then(|c| c.original_mode.as_deref()) {
            let body = serde_json::json!({ "mode": orig_mode });
            obs::swallow("clash_mode_patch_failed", "mihomo_mode", crate::mihomo::patch_configs_json(&ep, &body).await);
            mode_disk_sync_ok &= sync_mode_to_disk_or_note(orig_mode, format!("已还原 Clash 代理模式为 {orig_mode}"), &format!("已热还原 Clash 代理模式为 {orig_mode}"), &mut actions);
        }
        // 复核当前运行态：若处于 global 模式且 GLOBAL 跌落到 DIRECT，自动切回用户原主 Selector 组或安全切到 rule
        if let Ok(m_cfg) = fetch_configs(&ep).await {
            if m_cfg.mode.eq_ignore_ascii_case("global") {
                if let Ok(proxies) = fetch_proxies_raw(&ep).await {
                    let global_is_direct = extract_proxy_group(&proxies, "GLOBAL")
                        .map(|g| g.now.eq_ignore_ascii_case("DIRECT") || g.now.is_empty())
                        .unwrap_or(false);
                    if global_is_direct {
                        let fallback_group = crate::mihomo::pick_primary_user_selector_group(&proxies);
                        if let Some(grp) = fallback_group {
                            if select_proxy_in_group(&ep, "GLOBAL", &grp).await.is_ok() {
                                actions.push(format!(
                                    "检测到移除 Claude-Fixed 后 GLOBAL 跌落为 DIRECT，已自动恢复指向主策略组「{grp}」"
                                ));
                            }
                        } else if patch_clash_mode_rule(&ep).await.is_ok() {
                            mode_disk_sync_ok &= sync_mode_to_disk_or_note("rule", "检测到 GLOBAL 跌落为 DIRECT 且无主策略组，已安全切回 rule 模式防全直连".into(), "检测到 GLOBAL 跌落为 DIRECT，已热切回 rule 模式", &mut actions);
                        }
                    }
                }
            }
        }
    }

    // 仅在磁盘模式同步全部成功时清理基线；同步失败则保留 clash_rules 基线以防失步且丢基线
    if mode_disk_sync_ok {
        update_baseline(|b| if b.clash_rules.is_some() { b.clash_rules = None; true } else { false });
    } else {
        actions.push("因磁盘 mode 同步失败，已保留 clash_rules 撤回基线以便重试".into());
    }

    if actions.is_empty() {
        Ok("Clash 配置中未发现需要撤回的本工具痕迹。".into())
    } else {
        Ok(actions.join("；") + "。")
    }
}

/// 同步磁盘 Clash `mode:` 并向动作列表追加成功或明确失败提示（不再静默吞错）
fn sync_mode_to_disk_or_note(mode: &str, ok_note: String, fail_prefix: &str, notes: &mut Vec<String>) -> bool {
    match crate::preflight::sync_clash_mode_to_disk_without_baseline(mode) {
        Ok(()) => { notes.push(ok_note); true }
        Err(e) => {
            obs::fail("clash_mode_disk_sync_failed", "config.yaml(mode)", &e);
            notes.push(format!("{fail_prefix}（磁盘同步失败：{e}）"));
            false
        }
    }
}

fn rollback_ipv6_inner(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref v6) = bl.sys_ipv6 else {
        return Ok("本工具未修改过 IPv6，无需撤回。".into());
    };

    #[cfg(windows)]
    {
        let mut cmds: Vec<String> = Vec::new();
        for a in &v6.adapters {
            if a.enabled {
                cmds.push(format!(
                    "Get-NetAdapter -InterfaceIndex {} -ErrorAction SilentlyContinue | Enable-NetAdapterBinding -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction SilentlyContinue",
                    a.interface_index
                ));
            }
        }
        match v6.disabled_components {
            Some(orig) => {
                cmds.push(format!(
                    "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -Value {orig} -Type DWord -Force"
                ));
            }
            None => {
                cmds.push(
                    "Remove-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' -Name 'DisabledComponents' -ErrorAction SilentlyContinue".into()
                );
            }
        }
        cmds.push("& { $ErrorActionPreference = 'Continue'; netsh interface teredo set state default 2>&1 | Out-Null; netsh interface 6to4 set state default 2>&1 | Out-Null; netsh interface isatap set state default 2>&1 | Out-Null; $global:LASTEXITCODE = 0 }".into());
        if !cmds.is_empty() {
            run_ps_elevated_checked(&cmds.join("; "), "恢复物理网卡 IPv6 与 Teredo/6to4/ISATAP 原状")?;
        }
    }

    update_baseline(|b| {
        if b.sys_ipv6.is_some() {
            b.sys_ipv6 = None;
            true
        } else {
            false
        }
    });

    Ok(format!(
        "已按基线恢复 {} 张物理网卡的 IPv6 绑定，并将 DisabledComponents 精确还原为 {}。",
        v6.adapters.len(),
        v6.disabled_components
            .map(|n| n.to_string())
            .unwrap_or_else(|| "未设置(已清除)".into())
    ))
}

fn rollback_location_inner(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref loc) = bl.sys_location else {
        return Ok("本工具未修改过系统定位，无需撤回。".into());
    };

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
        use winreg::RegKey;

        const CONSENT: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        const NON_PACKAGED: &str =
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged";

        // 1. 恢复 HKCU 两处
        for (subkey, orig) in [(CONSENT, &loc.hkcu_value), (NON_PACKAGED, &loc.non_packaged_value)] {
            if let Ok(key) = obs::tap_io("registry_open_failed", "location_consent", RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(subkey, KEY_SET_VALUE)) {
                match orig {
                    Some(v) => {
                        obs::swallow("registry_write_failed", "location_consent.Value", key.set_value("Value", v));
                    }
                    None => {
                        obs::swallow("registry_write_failed", "location_consent.Value(delete)", key.delete_value("Value"));
                    }
                }
            }
        }

        // 2. 恢复 HKLM 定位与 lfsvc 启动类型（默认 3=Manual；严格白名单校验 Allow/Deny 彻底阻断 PS 5.1 弯引号注入）
        let startup_str = match loc.lfsvc_start.unwrap_or(3) {
            2 => "Automatic",
            4 => "Disabled",
            _ => "Manual",
        };
        let validated_hklm_val: Option<&'static str> = match loc.hklm_value.as_deref() {
            Some(v) if v.trim().eq_ignore_ascii_case("Allow") => Some("Allow"),
            Some(v) if v.trim().eq_ignore_ascii_case("Deny") => Some("Deny"),
            Some(other) => {
                return Err(format!(
                    "安全拦截：system-baseline.json 包含非法的系统定位策略值 ({other})，仅允许 Allow / Deny"
                ));
            }
            None => None,
        };
        let hklm_cmd = match validated_hklm_val {
            Some(v) => format!(
                "$p='HKLM:\\{CONSENT}'; if (!(Test-Path $p)) {{ New-Item -Path $p -Force | Out-Null }}; Set-ItemProperty -Path $p -Name Value -Value '{v}' -Force"
            ),
            None => format!(
                "Remove-ItemProperty -Path 'HKLM:\\{CONSENT}' -Name Value -ErrorAction SilentlyContinue"
            ),
        };
        let script = format!(
            "{hklm_cmd}; Set-Service -Name lfsvc -StartupType {startup_str} -ErrorAction SilentlyContinue"
        );
        run_ps_elevated_checked(&script, "恢复 Windows 系统定位与 lfsvc 服务")?;
    }

    update_baseline(|b| {
        if b.sys_location.is_some() {
            b.sys_location = None;
            true
        } else {
            false
        }
    });

    Ok("已按基线还原 Windows 设备/用户/桌面定位权限与 lfsvc 服务原启动类型。".into())
}

/// R2-P0-5：严格白名单校验浏览器 WebRTC 回滚项，彻底阻断恶意篡改 system-baseline.json 注入提权 PowerShell
pub fn validate_webrtc_rollback_entry(
    subkey: &str,
    original_value: Option<&str>,
) -> Result<&'static str, String> {
    const ALLOWED_SUBKEYS: &[&str] = &[
        r"Software\Policies\Google\Chrome",
        r"Software\Policies\Microsoft\Edge",
        r"Software\Policies\BraveSoftware\Brave",
        r"Software\Policies\Vivaldi",
        r"Software\Policies\Thorium",
        r"Software\Policies\Chromium",
    ];
    let normalized = subkey.trim();
    let Some(&canonical) = ALLOWED_SUBKEYS
        .iter()
        .find(|&&allowed| allowed.eq_ignore_ascii_case(normalized))
    else {
        return Err(format!("安全拦截：拒绝回滚非法 WebRTC 注册表路径 ({normalized})"));
    };
    if let Some(val) = original_value {
        let allowed_val = matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "default"
                | "default_public_and_private_interfaces"
                | "default_public_interface_only"
                | "disable_non_proxied_udp"
        );
        if !allowed_val {
            return Err(format!(
                "安全拦截：拒绝回滚非法的 WebRtcIPHandling 策略值 ({val})"
            ));
        }
    }
    Ok(canonical)
}

/// R2-P0-5：严格白名单校验环境变量回滚键名（与全仓 `ALL_ANTHROPIC_ENDPOINT_ENV_KEYS` 100% 同源，严禁写 Path/COMSPEC 等系统关键变量）
pub fn is_allowed_rollback_env_var_name(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    matches!(upper.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY")
        || crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS
            .iter()
            .any(|k| *k == upper)
}

fn is_safe_env_var_value(val: &str) -> bool {
    val.len() <= 2048
        && !val.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\r' | '\n' | '\0' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}'
                )
        })
}

/// 将任意 UTF-8 字符串安全编码为纯 ASCII Base64 的 PowerShell 运行期解码表达式，
/// 彻底免疫 PowerShell 5.1 单引号 / Unicode 弯引号词法闭合注入。
pub(crate) fn encode_ps_utf8_base64_expr(raw: &str) -> String {
    let b64 = base64_encode_std(raw.as_bytes());
    format!("[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}'))")
}

fn base64_encode_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn rollback_webrtc_inner(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref w) = bl.sys_webrtc else {
        return Ok("本工具未写入过浏览器 WebRTC 策略，无需撤回。".into());
    };

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
        use winreg::RegKey;

        let mut hklm_cmds = Vec::new();
        for e in &w.entries {
            let canonical_subkey =
                validate_webrtc_rollback_entry(&e.subkey, e.original_value.as_deref())?;
            if e.hive == "HKCU" {
                if let Ok(key) = obs::tap_io("registry_open_failed", "WebRtcIPHandling", RegKey::predef(HKEY_CURRENT_USER)
                    .open_subkey_with_flags(canonical_subkey, KEY_SET_VALUE))
                {
                    match &e.original_value {
                        Some(v) => {
                            obs::swallow("registry_write_failed", "WebRtcIPHandling", key.set_value("WebRtcIPHandling", &v.trim()));
                        }
                        None => {
                            obs::swallow("registry_write_failed", "WebRtcIPHandling(delete)", key.delete_value("WebRtcIPHandling"));
                        }
                    }
                }
            } else if e.hive == "HKLM" {
                let reg_path = format!(r"HKLM:\{canonical_subkey}");
                match &e.original_value {
                    Some(v) => hklm_cmds.push(format!(
                        "if (Test-Path '{reg_path}') {{ Set-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -Value '{}' -Type String }}",
                        v.trim()
                    )),
                    None => hklm_cmds.push(format!(
                        "Remove-ItemProperty -Path '{reg_path}' -Name 'WebRtcIPHandling' -ErrorAction SilentlyContinue"
                    )),
                }
            }
        }
        if !hklm_cmds.is_empty() {
            run_ps_elevated_checked(&hklm_cmds.join("; "), "清理浏览器 WebRTC 组策略")?;
        }
    }

    update_baseline(|b| {
        if b.sys_webrtc.is_some() {
            b.sys_webrtc = None;
            true
        } else {
            false
        }
    });

    Ok("已清理/还原浏览器 WebRtcIPHandling 策略（重启浏览器后“由你的组织管理”提示将消失）。".into())
}

/// RB-03：纯函数判定某个环境变量基线值是否允许在撤回时写回注册表：
/// 1. 严禁写回第三方非官方 API 反代中转地址（防用户撤回代理环境时误将危险中转 URL 重新注入注册表导致账号封禁）；
/// 2. 若本工具清理后用户已自行重新配置了新的非空值（`current_live != None && current_live != Some(baseline_val)`），保留用户新配置不覆盖。
pub(crate) fn should_restore_env_var_value(
    key_name: &str,
    baseline_val: &str,
    current_live_val: Option<&str>,
) -> bool {
    let is_api_endpoint_key = crate::account_audit::local_scan::API_ENDPOINT_ENV_KEYS
        .iter()
        .any(|ek| ek.eq_ignore_ascii_case(key_name.trim()));
    if is_api_endpoint_key
        && crate::account_audit::local_scan::is_non_official_anthropic_url(baseline_val)
    {
        return false;
    }
    if let Some(cur) = current_live_val.map(str::trim).filter(|s| !s.is_empty()) {
        if cur != baseline_val.trim() {
            return false;
        }
    }
    true
}

fn rollback_sys_env_inner(bl: &SystemBaseline) -> Result<String, String> {
    let Some(ref env_bl) = bl.sys_env else {
        return Ok("本工具未修改过系统代理或环境变量，无需撤回。".into());
    };

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        use winreg::RegKey;

        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
        {
            for (k, v) in &env_bl.hkcu_env {
                if !is_allowed_rollback_env_var_name(k) {
                    continue;
                }
                if let Some(val) = v {
                    let cur_live: Option<String> = key.get_value(k).ok(); // 变量当前不存在即无「用户新配置」，按 None 参与判定
                    if is_safe_env_var_value(val)
                        && should_restore_env_var_value(k, val, cur_live.as_deref())
                    {
                        obs::swallow("registry_write_failed", k, key.set_value(k, val));
                    }
                }
            }
        }
        if !env_bl.hklm_env.is_empty() {
            use winreg::enums::HKEY_LOCAL_MACHINE;
            let hklm_ro = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                    KEY_READ,
                )
                .map_err(|e| obs::fail("registry_open_failed", "HKLM_Environment(read)", &e.to_string()))
                .ok();
            let mut hklm_pairs: Vec<(String, String)> = Vec::new();
            for (k, v) in &env_bl.hklm_env {
                if !is_allowed_rollback_env_var_name(k) {
                    return Err(format!(
                        "安全拦截：system-baseline.json 包含非代理环境变量键名 ({k})，已拒绝提权写入 HKLM"
                    ));
                }
                if let Some(val) = v {
                    if !is_safe_env_var_value(val) {
                        return Err(format!(
                            "安全拦截：环境变量 {k} 原值包含非法控制字符或危险引号，已拒绝提权写入 HKLM"
                        ));
                    }
                    let cur_live: Option<String> =
                        hklm_ro.as_ref().and_then(|ro| ro.get_value(k).ok());
                    if should_restore_env_var_value(k, val, cur_live.as_deref()) {
                        hklm_pairs.push((k.trim().to_string(), val.clone()));
                    }
                }
            }
            if !hklm_pairs.is_empty() {
                // 管理员态优先用原生 winreg 直接写入 HKLM（零脚本解析面）；非管理员态提权 PS 用 Base64 解码表达式彻底杜绝引号注入
                let wrote_directly = is_current_process_elevated()
                    && RegKey::predef(HKEY_LOCAL_MACHINE)
                        .open_subkey_with_flags(
                            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                            KEY_WRITE,
                        )
                        .map(|hklm_key| {
                            hklm_pairs
                                .iter()
                                .all(|(k, v)| hklm_key.set_value(k, v).is_ok())
                        })
                        .unwrap_or(false);
                if !wrote_directly {
                    let hklm_cmds: Vec<String> = hklm_pairs
                        .iter()
                        .map(|(k, v)| {
                            let val_expr = encode_ps_utf8_base64_expr(v);
                            format!(
                                "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment' -Name '{k}' -Value ({val_expr})"
                            )
                        })
                        .collect();
                    run_ps_elevated_checked(&hklm_cmds.join("; "), "恢复系统级环境变量")?;
                }
            }
        }
        if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        ) {
            if let Some(en) = env_bl.wininet_proxy_enable {
                obs::swallow("registry_write_failed", "ProxyEnable", inet.set_value("ProxyEnable", &en));
            }
            if let Some(ref srv) = env_bl.wininet_proxy_server {
                obs::swallow("registry_write_failed", "ProxyServer", inet.set_value("ProxyServer", srv));
            }
            if let Some(ref auto_cfg) = env_bl.wininet_auto_config_url {
                obs::swallow("registry_write_failed", "AutoConfigURL", inet.set_value("AutoConfigURL", auto_cfg));
            }
            if let Some(ref proxy_ovr) = env_bl.wininet_proxy_override {
                obs::swallow("registry_write_failed", "ProxyOverride", inet.set_value("ProxyOverride", proxy_ovr));
            }
        }
        notify_windows_env_and_inet_refresh();
    }

    if let Some(ref base_url) = env_bl.claude_settings_base_url {
        let settings_path_opt = crate::config::resolve_claude_cli_dir().map(|d| d.join("settings.json"));
        if let Some(settings_path) = settings_path_opt {
            if settings_path.exists() {
                crate::config::ensure_no_reparse_point_in_path(
                    &settings_path,
                    "还原 settings.json 失败",
                )?;
                let raw = crate::account_audit::read_text_shared_strict(&settings_path)
                    .map_err(|e| format!("读取 ~/.claude/settings.json 失败，已保留基线未清空: {e}"))?;
                let mut val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                    .map_err(|e| format!("解析 ~/.claude/settings.json 失败，已保留基线未清空: {e}"))?;
                if let Some(obj) = val.as_object_mut() {
                    let env_map = obj
                        .entry("env")
                        .or_insert_with(|| Value::Object(serde_json::Map::new()));
                    if let Some(m) = env_map.as_object_mut() {
                        let cur_val = m.get("ANTHROPIC_BASE_URL").and_then(Value::as_str);
                        if should_restore_env_var_value("ANTHROPIC_BASE_URL", base_url, cur_val) {
                            m.insert("ANTHROPIC_BASE_URL".into(), Value::String(base_url.clone()));
                        }
                    }
                }
                let pretty = serde_json::to_string_pretty(&val)
                    .map_err(|e| format!("序列化 ~/.claude/settings.json 失败: {e}"))?;
                crate::config::atomic_write_text_safe(
                    &settings_path,
                    &pretty,
                    "写回 ~/.claude/settings.json 失败，已保留基线未清空",
                )?;
            }
        }
    }

    update_baseline(|b| {
        if b.sys_env.is_some() {
            b.sys_env = None;
            true
        } else {
            false
        }
    });

    Ok("已按基线还原修改前的系统代理、环境变量与 Claude settings.json 原值。".into())
}

fn rollback_claude_settings_inner(bl: &SystemBaseline) -> Result<String, String> {
    if bl.original_claude_settings_env.is_none() && bl.original_claude_statusline.is_none() {
        return Ok("本工具未修改过 ~/.claude/settings.json，无需撤回。".into());
    }
    let existed_before = bl
        .original_claude_settings_env
        .as_ref()
        .map(|s| s.existed_before)
        .unwrap_or(true)
        && bl
            .original_claude_statusline
            .as_ref()
            .map(|s| s.existed_before)
            .unwrap_or(true);
    // R2-P0-5：绝不盲信 baseline JSON 中的任意路径；强制使用全仓统一解析原语 resolve_claude_cli_dir()（兼容 CLAUDE_CONFIG_DIR）
    let settings_path = crate::config::resolve_claude_cli_dir()
        .map(|d| d.join("settings.json"))
        .ok_or_else(|| "无法定位当前用户 .claude/settings.json 路径".to_string())?;
    crate::config::ensure_no_reparse_point_in_path(&settings_path, "回滚 ~/.claude/settings.json")?;

    if settings_path.exists() {
        let mut current = crate::account_audit::read_text_shared_strict(&settings_path)
            .map_err(|e| format!("读取 settings.json 失败: {e}"))?;
        if let Some(ref cs) = bl.original_claude_settings_env {
            current = crate::account_audit::rollback_settings_json_env_keys(
                &current,
                &cs.original_env,
            )?;
        }
        if let Some(ref sl) = bl.original_claude_statusline {
            current = crate::account_audit::statusline_bridge::unpatch_settings_json_statusline_bridge(
                &current,
                sl.original_statusline.as_ref(),
            )?;
        }
        if !existed_before {
            let is_empty_env_only = serde_json::from_str::<Value>(&current)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .map(|obj| {
                    obj.len() <= 1
                        && obj
                            .get("env")
                            .and_then(|e| e.as_object())
                            .map(|m| m.is_empty())
                            .unwrap_or(obj.is_empty())
                })
                .unwrap_or(false);
            if is_empty_env_only {
                obs::swallow("file_remove_failed", "settings.json", crate::config::remove_file_safe(&settings_path));
            } else {
                crate::config::atomic_write_text_safe(
                    &settings_path,
                    &current,
                    "写回 settings.json 失败",
                )?;
            }
        } else {
            crate::config::atomic_write_text_safe(
                &settings_path,
                &current,
                "写回 settings.json 失败",
            )?;
        }
    }

    if bl.original_claude_statusline.is_some() {
        obs::swallow("file_remove_failed", "statusline_chain", crate::config::remove_file_safe(
            &crate::account_audit::statusline_bridge::default_statusline_chain_path(),
        ));
        obs::swallow("file_remove_failed", "statusline_quota", crate::config::remove_file_safe(
            &crate::account_audit::statusline_bridge::default_statusline_quota_path(),
        ));
    }

    let env_cnt = bl
        .original_claude_settings_env
        .as_ref()
        .map(|s| s.original_env.len())
        .unwrap_or(0);
    let had_sl = bl.original_claude_statusline.is_some();

    update_baseline(|b| {
        let mut changed = false;
        if b.original_claude_settings_env.is_some() {
            b.original_claude_settings_env = None;
            changed = true;
        }
        if b.original_claude_statusline.is_some() {
            b.original_claude_statusline = None;
            changed = true;
        }
        changed
    });

    if had_sl && env_cnt > 0 {
        Ok(format!(
            "已精准撤回 ~/.claude/settings.json 的 {env_cnt} 个 env 键与 statusLine 桥接，完整保留自定义 hooks/permissions。"
        ))
    } else if had_sl {
        Ok("已精准撤回 ~/.claude/settings.json 的 statusLine 实时额度桥接并还原原配置。".into())
    } else {
        Ok(format!(
            "已精准撤回 ~/.claude/settings.json 的 {env_cnt} 个 env 键并完整保留自定义 hooks/permissions。"
        ))
    }
}

fn rollback_firewall_inner() -> Result<String, String> {
    let fw_msg = crate::killswitch::cleanup_all_guard_firewall_rules_elevated()?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let query = crate::config::system_command("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Query", "/TN", FIREWALL_HELPER_TASK_NAME])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if query {
            let del_direct = crate::config::system_command("schtasks")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["/Delete", "/F", "/TN", FIREWALL_HELPER_TASK_NAME])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !del_direct {
                run_ps_elevated_checked(
                    &format!("schtasks /Delete /F /TN '{FIREWALL_HELPER_TASK_NAME}'"),
                    "卸载免 UAC 防火墙计划任务",
                )?;
            }
        }
        // 立刻失效 60s 计划任务就绪缓存，避免撤回后仍假显示「已安装」
        crate::killswitch::invalidate_firewall_helper_cache();
    }

    update_baseline(|b| {
        if b.firewall.is_some() {
            b.firewall = None;
            true
        } else {
            false
        }
    });

    Ok(format!("{fw_msg} 并已清理守护计划任务（{FIREWALL_HELPER_TASK_NAME}）。"))
}

/// 单项精准撤回入口
pub async fn rollback_single_item(item_id: &str) -> RollbackActionReport {
    let t0 = obs::begin("rollback_item", item_id);
    let bl = load_baseline();
    let res = match item_id {
        "clash_rules" => rollback_clash_rules_inner(&bl).await,
        "sys_ipv6" => tokio::task::spawn_blocking(move || rollback_ipv6_inner(&bl))
            .await
            .unwrap_or_else(|e| Err(format!("IPv6 撤回任务异常: {e}"))),
        "sys_location" => tokio::task::spawn_blocking(move || rollback_location_inner(&bl))
            .await
            .unwrap_or_else(|e| Err(format!("系统定位撤回任务异常: {e}"))),
        "sys_webrtc" => tokio::task::spawn_blocking(move || rollback_webrtc_inner(&bl))
            .await
            .unwrap_or_else(|e| Err(format!("WebRTC 策略撤回任务异常: {e}"))),
        "sys_env" => tokio::task::spawn_blocking(move || rollback_sys_env_inner(&bl))
            .await
            .unwrap_or_else(|e| Err(format!("代理与环境变量撤回任务异常: {e}"))),
        "claude_settings" => {
            tokio::task::spawn_blocking(move || rollback_claude_settings_inner(&bl))
                .await
                .unwrap_or_else(|e| Err(format!("Claude settings.json 撤回任务异常: {e}")))
        }
        "firewall" => tokio::task::spawn_blocking(rollback_firewall_inner)
            .await
            .unwrap_or_else(|e| Err(format!("防火墙撤回任务异常: {e}"))),
        other => Err(format!("不支持的撤回项: {other}")),
    };

    let (ok, message) = match res {
        Ok(m) => (true, m),
        Err(e) => (false, e),
    };

    crate::logger::log_event(
        if ok { "INFO" } else { "WARN" },
        "rollback",
        "rollback_single",
        None,
        format!("单项撤回 item={item_id} ok={ok} msg={message}"),
        Some(serde_json::json!({ "itemId": item_id, "ok": ok, "reason": if ok { "ok" } else { obs::classify_reason(&message) } })),
    );
    obs::end("rollback_item", t0, usize::from(ok), usize::from(!ok), item_id);

    invalidate_rollback_overview_cache();
    let overview = inspect_rollback_status_cached(true).await;
    RollbackActionReport {
        item_id: item_id.to_string(),
        ok,
        message,
        overview,
    }
}

/// 按安全逆序一键撤回本工具全部系统与 Clash 改动（每项独立容错，不因某一项失败中断后续恢复）
pub async fn rollback_all_changes() -> RollbackBatchReport {
    let t0 = obs::begin("rollback_all", "batch");
    let before = inspect_rollback_status().await;
    let order = [
        "firewall",
        "clash_rules",
        "claude_settings",
        "sys_env",
        "sys_ipv6",
        "sys_location",
        "sys_webrtc",
    ];
    let mut reverted_ids = Vec::new();
    let mut skipped_ids = Vec::new();
    let mut failed = Vec::new();

    for id in order {
        let touched = before
            .items
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.touched_by_guard)
            .unwrap_or(false);
        if !touched {
            skipped_ids.push(id.to_string());
            continue;
        }
        let r = rollback_single_item(id).await;
        if r.ok {
            reverted_ids.push(id.to_string());
        } else {
            failed.push(format!("{id}: {}", r.message));
        }
    }

    invalidate_rollback_overview_cache();
    let overview = inspect_rollback_status_cached(true).await;
    let all_ok = failed.is_empty();
    obs::end("rollback_all", t0, reverted_ids.len(), failed.len(), "batch");
    let summary = if reverted_ids.is_empty() && failed.is_empty() {
        "当前未检测到需要撤回的系统或 Clash 改动，你的电脑已处于干净状态。".into()
    } else if all_ok {
        format!("已成功撤回全部 {} 项系统/Clash 改动，电脑已还原至使用前状态。", reverted_ids.len())
    } else {
        format!(
            "已撤回 {} 项，另有 {} 项需要管理员权限或手动确认：{}",
            reverted_ids.len(),
            failed.len(),
            failed.join("；")
        )
    };

    RollbackBatchReport {
        all_ok,
        reverted_ids,
        skipped_ids,
        failed,
        summary,
        overview,
    }
}

// ==================== 无门槛「一键网络急救」（不设付费墙） ====================

/// 唯一原语：判定在线 Mihomo 是否处于 `mode=global` 且 `GLOBAL` 策略组意外跌落为 `DIRECT`/空的假代理陷阱
async fn is_mihomo_global_direct_trap(ep: &crate::mihomo::MihomoEndpoint) -> bool {
    let is_global = fetch_configs(ep)
        .await
        .map(|c| c.mode.eq_ignore_ascii_case("global"))
        .unwrap_or(false);
    if !is_global {
        return false;
    }
    fetch_proxies_raw(ep)
        .await
        .ok()
        .and_then(|pm| extract_proxy_group(&pm, "GLOBAL"))
        .map(|g| {
            (g.now.eq_ignore_ascii_case("DIRECT") || g.now.is_empty())
                && g.all.iter().any(|n| {
                    !n.eq_ignore_ascii_case("DIRECT")
                        && !n.eq_ignore_ascii_case("REJECT")
                        && !n.eq_ignore_ascii_case("COMPATIBLE")
                })
        })
        .unwrap_or(false)
}

/// 5 步网络急救：专治“关 TUN / 卸载 Clash 后国内外全部断网、订阅无法导入”
pub async fn run_network_emergency_rescue() -> NetworkRescueReport {
    let t0 = obs::begin("network_rescue", "all_steps");
    invalidate_rollback_overview_cache();
    let is_elevated = tokio::task::spawn_blocking(is_current_process_elevated)
        .await
        .unwrap_or(false);
    let mut steps: Vec<RescueStepResult> = Vec::new();

    // 步骤 1：检测并恢复物理网卡残留的 127.0.0.1 死 DNS 为 DHCP 自动获取
    let step1 = tokio::task::spawn_blocking(|| {
        let bad = detect_loopback_dns_physical_adapters();
        if bad.is_empty() {
            return RescueStepResult {
                step: "恢复物理网卡 DNS".into(),
                ok: true,
                detail: "未检测到物理网卡残留 127.0.0.1 DNS，无需重置。".into(),
            };
        }
        let names: Vec<String> = bad.iter().map(|(i, n)| format!("{n}(#{i})")).collect();
        let cmds: Vec<String> = bad
            .iter()
            .map(|(i, _)| format!("Set-DnsClientServerAddress -InterfaceIndex {i} -ResetServerAddresses -ErrorAction Stop"))
            .collect();
        match run_ps_elevated_checked(&cmds.join("; "), "重置物理网卡 DNS 为 DHCP") {
            Ok(_) => {
                // 回读确认是否真的消除了 127.0.0.1
                let still_bad = detect_loopback_dns_physical_adapters();
                if still_bad.is_empty() {
                    RescueStepResult {
                        step: "恢复物理网卡 DNS".into(),
                        ok: true,
                        detail: format!("已将 {} 的死 DNS (127.0.0.1) 恢复为自动获取 (DHCP) 并复测通过。", names.join("、")),
                    }
                } else {
                    RescueStepResult {
                        step: "恢复物理网卡 DNS".into(),
                        ok: false,
                        detail: format!("已尝试重置 {}，但复测仍残留 127.0.0.1，请右键以管理员身份运行本工具重试。", names.join("、")),
                    }
                }
            }
            Err(e) => RescueStepResult {
                step: "恢复物理网卡 DNS".into(),
                ok: false,
                detail: format!("检测到 {} 残留 127.0.0.1 死 DNS，但重置失败：{e}", names.join("、")),
            },
        }
    })
    .await
    .unwrap_or_else(|e| RescueStepResult {
        step: "恢复物理网卡 DNS".into(),
        ok: false,
        detail: format!("DNS 修复任务异常: {e}"),
    });
    obs::rescue_step(&mut steps, step1);

    // 步骤 2：检测并关闭指向不可达本地端口的失效 WinINET 系统代理
    let step2 = tokio::task::spawn_blocking(|| {
        #[cfg(windows)]
        {
            use std::net::{SocketAddr, TcpStream};
            use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
            use winreg::RegKey;

            let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                KEY_READ | KEY_WRITE,
            ) else {
                return RescueStepResult {
                    step: "清理失效系统代理".into(),
                    ok: true,
                    detail: "系统代理注册表无需调整。".into(),
                };
            };
            let enabled: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
            let server: String = inet.get_value("ProxyServer").unwrap_or_default();
            if enabled == 1 {
                // 兼容解析 127.0.0.1:7897 / localhost:7897 / http://127.0.0.1:7897 / http=127.0.0.1:7897;https=127.0.0.1:7897
                let local_ports = extract_local_proxy_ports(&server);
                let dead_local = !local_ports.is_empty()
                    && local_ports.iter().all(|&port| {
                        TcpStream::connect_timeout(
                            &SocketAddr::from(([127, 0, 0, 1], port)),
                            Duration::from_millis(250),
                        )
                        .is_err()
                    });
                if dead_local {
                    obs::swallow("registry_write_failed", "ProxyEnable(rescue)", inet.set_value("ProxyEnable", &0u32));
                    notify_windows_env_and_inet_refresh();
                    return RescueStepResult {
                        step: "清理失效系统代理".into(),
                        ok: true,
                        detail: format!("已关闭指向死端口 ({server}) 的 Windows 系统代理开关并刷新 WinINET。"),
                    };
                }
            }
            RescueStepResult {
                step: "清理失效系统代理".into(),
                ok: true,
                detail: "未检测到悬空失效的 Windows 系统代理。".into(),
            }
        }
        #[cfg(not(windows))]
        {
            RescueStepResult {
                step: "清理失效系统代理".into(),
                ok: true,
                detail: "非 Windows 环境无需处理。".into(),
            }
        }
    })
    .await
    .unwrap_or_else(|e| RescueStepResult {
        step: "清理失效系统代理".into(),
        ok: false,
        detail: format!("系统代理清理任务异常: {e}"),
    });
    obs::rescue_step(&mut steps, step2);

    // 步骤 3（R2-P0-1 / P1-B3）：无条件清空全部本工具防火墙出站阻断规则，非管理员态自动走提权通道彻底打破自锁死循环
    let step3 = tokio::task::spawn_blocking(
        || match crate::killswitch::cleanup_all_guard_firewall_rules_elevated() {
        Ok(msg) => RescueStepResult {
            step: "清除防火墙阻断规则".into(),
            ok: true,
            detail: msg,
        },
        Err(e) => RescueStepResult {
            step: "清除防火墙阻断规则".into(),
            ok: false,
            detail: e,
        },
    })
    .await
    .unwrap_or_else(|e| RescueStepResult {
        step: "清除防火墙阻断规则".into(),
        ok: false,
        detail: format!("防火墙清理异常: {e}"),
    });
    obs::rescue_step(&mut steps, step3);

    // 步骤 4：排查并自愈 Clash DNS 死锁（旧版强注海外 DoH fallback）与 GLOBAL 跌落 DIRECT 陷阱（绝不删改用户订阅）
    let step4 = {
        let mut fixed_notes: Vec<String> = Vec::new();
        let mut step_ok = true;

        // 4-pre：在 4b 热重载 clash-verge.yaml 之前先快照运行态是否处于 GLOBAL→DIRECT 跌落陷阱，
        // 避免 4b 热重载将 Mihomo 顺带覆回 rule 后，4c 误判未发生陷阱而漏掉磁盘 config.yaml 的 mode: rule 同步与自愈报告
        let pre_reload_global_direct_trap = if let Some(ep) = discover_endpoint().await {
            is_mihomo_global_direct_trap(&ep).await
        } else {
            false
        };

        if let Some(dir) = clash_verge_config_dir() {
            // 4a. 若磁盘 Script.js 仍含旧版强注海外 DoH fallback 代码，原地无损升级至最新版
            let script_path = dir.join("profiles").join("Script.js");
            if let Ok(raw_js) = crate::config::read_text_bounded_safe(&script_path, 16 * 1024 * 1024) {
                if crate::preflight::detect_script_js_dns_deadlock(&raw_js) {
                    let cfg = crate::config::load_config(&crate::config::default_config_path());
                    match crate::preflight::write_clash_override_script_with_custom(
                        cfg.lock_cf_and_stripe_to_claude,
                        &cfg.custom_claude_domains,
                        &cfg.custom_reject_domains,
                    ) {
                        Ok(_) => fixed_notes.push("已升级旧版 Script.js 并移除海外 DoH fallback 注入".into()),
                        Err(e) => {
                            step_ok = false;
                            fixed_notes.push(format!("升级旧版 Script.js 失败: {e}"));
                        }
                    }
                }
            }

            // 4b. 若 clash-verge.yaml 残留旧版毒瘤 dns.fallback 且无 proxy-server-nameserver，精准剥离并热重载 Mihomo
            let runtime_yaml = dir.join("clash-verge.yaml");
            if let Ok(raw_yaml) = crate::config::read_text_bounded_safe(&runtime_yaml, 16 * 1024 * 1024) {
                if crate::preflight::detect_clash_yaml_dns_deadlock(&raw_yaml) {
                    match serde_yaml::from_str::<serde_yaml::Value>(
                        raw_yaml.trim_start_matches('\u{feff}'),
                    ) {
                        Ok(mut doc) => {
                            if crate::preflight::sanitize_clash_dns_deadlock_in_yaml_value(
                                &mut doc,
                                true,
                            ) {
                                match serde_yaml::to_string(&doc) {
                                    Ok(cleaned) => {
                                        if let Err(e) = crate::config::atomic_write_text_safe(
                                            &runtime_yaml,
                                            &cleaned,
                                            "回写 clash-verge.yaml 失败",
                                        ) {
                                            step_ok = false;
                                            fixed_notes.push(format!("回写 clash-verge.yaml 失败: {e}"));
                                        } else if let Some(ep) = discover_endpoint().await {
                                            match reload_config_via_payload(&ep, &cleaned).await {
                                                Ok(_) => fixed_notes.push(
                                                    "已清理 clash-verge.yaml 残留海外 DoH fallback 死锁并热重载 Mihomo".into(),
                                                ),
                                                Err(e) => {
                                                    obs::swallow("clash_rollback_restore_failed", "clash-verge.yaml", crate::config::atomic_write_text_safe(
                                                        &runtime_yaml,
                                                        &raw_yaml,
                                                        "回滚 clash-verge.yaml 原文件失败",
                                                    ));
                                                    step_ok = false;
                                                    fixed_notes.push(format!(
                                                        "清理 clash-verge.yaml 死锁 DNS 后热重载失败（已自动回滚原文件）: {e}"
                                                    ));
                                                }
                                            }
                                        } else {
                                            fixed_notes.push(
                                                "已清理 clash-verge.yaml 残留海外 DoH fallback 死锁（Clash 启动后生效）".into(),
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        step_ok = false;
                                        fixed_notes.push(format!("序列化 clash-verge.yaml 失败: {e}"));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            step_ok = false;
                            fixed_notes.push(format!("解析 clash-verge.yaml 失败: {e}"));
                        }
                    }
                }
            }
        }

        // 4c. 若 Clash 在线且（热重载前或重载后）处于 GLOBAL→DIRECT 跌落陷阱，确保运行态与磁盘 config.yaml 同步切回 rule 模式解困
        if let Some(ep) = discover_endpoint().await {
            let still_global_direct = is_mihomo_global_direct_trap(&ep).await;
            if still_global_direct {
                if patch_clash_mode_rule(&ep).await.is_ok() {
                    if !sync_mode_to_disk_or_note("rule", "检测到 Clash 处于 GLOBAL→DIRECT 跌落陷阱，已自动切回规则模式 (rule) 恢复代理".into(), "检测到 GLOBAL→DIRECT 跌落并已热切回 rule", &mut fixed_notes) {
                        step_ok = false;
                    }
                } else {
                    step_ok = false;
                    fixed_notes.push("检测到 Clash 处于 GLOBAL→DIRECT 跌落陷阱，但切回 rule 模式失败".into());
                }
            } else if pre_reload_global_direct_trap {
                // 4b 热重载已将运行态覆回 rule，仍需同步磁盘 config.yaml 防 Clash 重启回弹 global
                if !sync_mode_to_disk_or_note("rule", "检测到 Clash 处于 GLOBAL→DIRECT 跌落陷阱，已随热重载切回并同步规则模式 (rule) 恢复代理".into(), "检测到 GLOBAL→DIRECT 跌落并已热切回 rule", &mut fixed_notes) {
                    step_ok = false;
                }
            }
        }

        RescueStepResult {
            step: "自愈 Clash DNS 死锁与模式异常".into(),
            ok: step_ok,
            detail: if fixed_notes.is_empty() {
                "未检测到 Clash DNS 死锁（海外 DoH fallback）或 GLOBAL→DIRECT 跌落异常。".into()
            } else {
                fixed_notes.join("；") + "。"
            },
        }
    };
    obs::rescue_step(&mut steps, step4);

    // 步骤 5：刷新 DNS 缓存 + 实测国内直连连通性（绕过代理）
    // JoinError 仅在 flushdns 任务 panic/取消时出现，急救主流程不依赖其结果（后续直连实测会如实反映）
    let _ = tokio::task::spawn_blocking(|| {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            obs::swallow("flushdns_failed", "ipconfig", crate::config::system_command("ipconfig")
                .creation_flags(CREATE_NO_WINDOW)
                .arg("/flushdns")
                .status());
        }
    })
    .await;

    let direct_connectivity_ok = probe_domestic_direct_connectivity().await;
    obs::rescue_step(&mut steps, RescueStepResult {
        step: "刷新 DNS 并实测国内直连".into(),
        ok: direct_connectivity_ok,
        detail: if direct_connectivity_ok {
            "已刷新系统 DNS 缓存，实测国内直连可达（无需开 TUN 也可正常上网与导入订阅）。".into()
        } else {
            "已刷新系统 DNS 缓存，但直连探测暂未通；请确认物理网线/Wi-Fi 已连接，或以管理员身份运行后重试。".into()
        },
    });

    let all_steps_ok = steps.iter().all(|s| s.ok);
    let summary = if all_steps_ok {
        "网络急救完成！物理网卡 DNS、系统代理与防火墙均已恢复正常，国内直连实测畅通。".into()
    } else if direct_connectivity_ok {
        "国内直连已通，但有部分系统项需要管理员权限完成彻底清理，请查看下方逐项回执。".into()
    } else {
        "网络急救部分步骤未通过，请确认以管理员身份运行本工具后重试，并检查下方明细。".into()
    };

    obs::rescue_end(t0, &steps, direct_connectivity_ok, is_elevated);

    NetworkRescueReport {
        ok: all_steps_ok,
        is_elevated,
        direct_connectivity_ok,
        steps,
        summary,
    }
}

/// 绕过所有系统代理，实测国内直连连通性（校验用户关闭代理/TUN 后确实能上网）
async fn probe_domestic_direct_connectivity() -> bool {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    for url in [
        "https://www.baidu.com",
        "http://connect.rom.miui.com/generate_204",
    ] {
        if let Ok(resp) = client.head(url).send().await {
            if resp.status().as_u16() < 500 {
                return true;
            }
        }
    }
    false
}

/// 暴露给测试和排障：查询当前是否仍开启 Clash TUN
#[allow(dead_code)]
pub async fn query_clash_tun_enabled() -> Option<bool> {
    let ep = discover_endpoint().await?;
    fetch_configs(&ep).await.ok().map(|c| c.tun_enable)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_first_write_wins_does_not_overwrite_original_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("system-baseline.json");

        let mut bl = load_baseline_from(&p);
        bl.sys_ipv6 = Some(Ipv6Baseline {
            captured_at_ms: 100,
            adapters: vec![AdapterIpv6State {
                interface_index: 6,
                name: "以太网".into(),
                enabled: true,
            }],
            disabled_components: Some(8),
        });
        save_baseline_to(&p, &bl).expect("save first");

        // 模拟二次捕获：必须保留原值 8 与 enabled=true，不被第二次覆盖
        let mut bl2 = load_baseline_from(&p);
        if bl2.sys_ipv6.is_none() {
            bl2.sys_ipv6 = Some(Ipv6Baseline {
                captured_at_ms: 200,
                adapters: vec![],
                disabled_components: Some(32),
            });
            save_baseline_to(&p, &bl2).expect("save second");
        }

        let reloaded = load_baseline_from(&p);
        let v6 = reloaded.sys_ipv6.expect("ipv6 baseline must exist");
        assert_eq!(v6.disabled_components, Some(8));
        assert_eq!(v6.adapters.len(), 1);
        assert_eq!(v6.adapters[0].name, "以太网");
        assert!(v6.adapters[0].enabled);
    }

    #[test]
    fn strip_profiles_yaml_removes_claude_trace_but_preserves_later_user_subscriptions() {
        let raw = r#"current: sub-new-2026
items:
  - uid: Script
    type: script
    name: 全局扩展脚本
    file: Script.js
  - uid: sub-old
    type: remote
    name: 旧机场
    selected:
      - name: Claude-Fixed
        now: 🇺🇸美国1
      - name: Proxy
        now: 🇭🇰香港1
  - uid: sub-new-2026
    type: remote
    name: 用户后来新导入的机场
    selected:
      - name: Claude-Fixed
        now: 🇺🇸美国2
      - name: DemoAirport
        now: 🇯🇵日本1
"#;
        let (cleaned, changed) =
            strip_claude_from_profiles_yaml(raw, true).expect("strip profiles.yaml");
        assert!(changed);
        assert!(!cleaned.contains("Script.js"), "应移除我们注册的 Script.js 项");
        assert!(!cleaned.contains("Claude-Fixed"), "应移除全部 Claude-Fixed 选中记录");
        assert!(cleaned.contains("sub-new-2026"), "必须 100% 保留用户后来新导入的订阅");
        assert!(cleaned.contains("用户后来新导入的机场"));
        assert!(cleaned.contains("DemoAirport"));
    }

    #[test]
    fn strip_profiles_yaml_keeps_user_custom_script_uid_when_originally_existed() {
        let raw = r#"current: sub-1
items:
  - uid: Script
    type: script
    file: Script.js
  - uid: sub-1
    selected:
      - name: Claude-Fixed
        now: US1
      - name: Main
        now: JP1
"#;
        let (cleaned, changed) =
            strip_claude_from_profiles_yaml(raw, false).expect("strip keeping Script");
        assert!(changed);
        assert!(cleaned.contains("Script.js"), "用户原本就有 Script.js 时应保留其注册项");
        assert!(!cleaned.contains("Claude-Fixed"));
        assert!(cleaned.contains("Main"));
    }

    #[test]
    fn strip_clash_yaml_removes_claude_group_and_rules_without_touching_proxies() {
        let raw = r#"mixed-port: 7897
mode: rule
proxies:
  - name: 🇺🇸美国1
    type: vless
  - name: 🇯🇵日本1
    type: anytls
proxy-groups:
  - name: Claude-Fixed
    type: select
    proxies:
      - 🇺🇸美国1
  - name: DemoAirport
    type: select
    proxies:
      - Claude-Fixed
      - 🇺🇸美国1
      - 🇯🇵日本1
rules:
  - DOMAIN-SUFFIX,claude.ai,Claude-Fixed
  - DOMAIN-SUFFIX,anthropic.com,Claude-Fixed
  - IP-CIDR,160.79.104.0/23,Claude-Fixed,no-resolve
  - DOMAIN-SUFFIX,google.com,DemoAirport
  - MATCH,DemoAirport
"#;
        let (cleaned, changed) = strip_claude_from_clash_yaml(raw).expect("strip clash yaml");
        assert!(changed);
        assert!(!cleaned.contains("Claude-Fixed"), "必须彻底剥离 Claude-Fixed 组与规则");
        assert!(cleaned.contains("🇺🇸美国1"), "必须完整保留节点列表");
        assert!(cleaned.contains("🇯🇵日本1"));
        assert!(cleaned.contains("DOMAIN-SUFFIX,google.com,DemoAirport"), "必须保留原有业务规则");
        assert!(cleaned.contains("MATCH,DemoAirport"));
    }

    #[tokio::test]
    #[ignore = "Gate 2/3 真机双向闭环实测：Clash 精准撤回(保留现有订阅且 Mihomo 实时移除) -> 正向重注入(服务模式热重载变绿 + 基线落盘) + 中文网卡 DNS 检出"]
    async fn live_v028_clash_rollback_and_reinject_bidirectional_audit() {
        let running_claude = crate::process::list_claude_processes();
        assert!(
            running_claude.is_empty(),
            "安全守卫拦截：检测到本机仍有 {} 个运行中的 Claude 进程，严禁在 Claude 运行时执行会临时修改 Clash 配置的真机测试，以免触发宿主热熔断。",
            running_claude.len()
        );
        let ep = discover_endpoint().await.expect("本机 Clash Verge 应在线");
        let dir = clash_verge_config_dir().expect("应命中真实 Clash Verge 用户目录");
        println!("[Gate2] config_dir={}", dir.display());

        // 0. 记录当前订阅数量，用于断言撤回后绝不丢失用户订阅
        let before_profiles = fs::read_to_string(dir.join("profiles.yaml")).expect("read profiles.yaml");
        let before_doc: serde_yaml::Value = serde_yaml::from_str(&before_profiles).expect("parse profiles.yaml");
        let before_remote_subs: Vec<String> = before_doc
            .get("items")
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter(|it| it.get("type").and_then(|v| v.as_str()) == Some("remote"))
                    .filter_map(|it| it.get("uid").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        println!("[Gate2] remote_subs_before={before_remote_subs:?}");

        // 1. 执行精准撤回 clash_rules
        let rb = rollback_single_item("clash_rules").await;
        println!("[Gate2] rollback clash_rules ok={} msg={}", rb.ok, rb.message);
        assert!(rb.ok, "撤回 clash_rules 必须成功: {}", rb.message);

        // 验证 Mihomo 实时 /proxies 中 Claude-Fixed 已消失
        let proxies_after_rb = crate::mihomo::fetch_proxies_raw(&ep).await.expect("fetch proxies after rollback");
        assert!(
            crate::mihomo::extract_proxy_group(&proxies_after_rb, "Claude-Fixed").is_none(),
            "撤回并热重载后 Mihomo 中不应残留 Claude-Fixed 策略组"
        );

        // 验证原有全部远程订阅 100% 完整保留
        let after_profiles = fs::read_to_string(dir.join("profiles.yaml")).expect("read profiles.yaml after rollback");
        for uid in &before_remote_subs {
            assert!(
                after_profiles.contains(uid),
                "撤回后绝不能丢失用户原有订阅 uid={uid}"
            );
        }

        // 2. 执行正向重注入，验证服务模式下一次热重载变绿 + First-Write-Wins 基线落盘
        let cfg = crate::config::AppConfig::default();
        let fix = crate::preflight::execute_fix_item("node_group", &cfg, 0)
            .await
            .expect("reinject node_group");
        println!("[Gate2] reinject node_group success={} msg={}", fix.success, fix.message);
        assert!(fix.success, "正向重注入 node_group 必须一次变绿: {}", fix.message);

        let proxies_after_fix = crate::mihomo::fetch_proxies_raw(&ep).await.expect("fetch proxies after fix");
        assert!(
            crate::mihomo::extract_proxy_group(&proxies_after_fix, "Claude-Fixed").is_some(),
            "正向重注入后 Mihomo 中必须实时存在 Claude-Fixed 策略组"
        );

        // 3. 验证 inspect_rollback_status 检出基线与中文物理网卡 DNS 无乱码
        let ov = inspect_rollback_status().await;
        println!(
            "[Gate2/3] baseline_exists={} is_elevated={} touched={} loopback_dns={:?}",
            ov.baseline_exists, ov.is_elevated, ov.touched_count, ov.loopback_dns_adapters
        );
        assert!(ov.baseline_exists, "正向注入后应已落盘 system-baseline.json");
        assert!(
            ov.items.iter().any(|i| i.id == "clash_rules" && i.touched_by_guard),
            "overview 应准确标记 clash_rules 已被本工具改动"
        );
        for name in &ov.loopback_dns_adapters {
            assert!(!name.contains('\u{FFFD}'), "中文网卡名绝不能出现 GBK 替换乱码: {name}");
        }
    }

    #[test]
    fn t053_patch_top_level_yaml_bool_preserves_nested_dns_ipv6_and_supports_roundtrip() {
        let sample = "# Clash Verge\nmode: rule\nipv6: true\ndns:\n  enable: true\n  ipv6: true\n";
        assert_eq!(read_top_level_yaml_bool(sample, "ipv6"), Some(true));

        let disabled = patch_top_level_yaml_bool(sample, "ipv6", false);
        assert_eq!(read_top_level_yaml_bool(&disabled, "ipv6"), Some(false));
        assert!(
            disabled.contains("\ndns:\n  enable: true\n  ipv6: true\n"),
            "绝不能误伤缩进的 dns.ipv6 字段: {disabled}"
        );

        let restored = patch_top_level_yaml_bool(&disabled, "ipv6", true);
        assert_eq!(read_top_level_yaml_bool(&restored, "ipv6"), Some(true));
        assert!(restored.contains("\nipv6: true\n"));
        assert!(restored.contains("\ndns:\n  enable: true\n  ipv6: true\n"));
    }

    #[test]
    fn extract_local_proxy_ports_handles_multi_proto_scheme_and_ipv6() {
        assert_eq!(extract_local_proxy_ports("127.0.0.1:7897"), vec![7897]);
        assert_eq!(extract_local_proxy_ports("localhost:7890"), vec![7890]);
        assert_eq!(
            extract_local_proxy_ports("http://127.0.0.1:7897"),
            vec![7897]
        );
        assert_eq!(
            extract_local_proxy_ports("http=127.0.0.1:7897;https=127.0.0.1:7897;socks=localhost:7898"),
            vec![7897, 7898]
        );
        assert_eq!(extract_local_proxy_ports("[::1]:10809"), vec![10809]);
        assert!(extract_local_proxy_ports("192.168.1.10:7897").is_empty());
        assert!(extract_local_proxy_ports("proxy.corp.local:8080").is_empty());
    }

    #[test]
    fn corrupted_baseline_is_backed_up_instead_of_silently_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("system-baseline.json");
        fs::write(&p, "{ broken json !!!").expect("write broken");
        let bl = load_baseline_from(&p);
        assert!(bl.sys_ipv6.is_none());
        let has_corrupt_backup = fs::read_dir(dir.path())
            .expect("readdir")
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(has_corrupt_backup, "坏基线文件应自动保留 .corrupt-* 备份");
    }

    #[test]
    fn v035_e1_strip_claude_from_clash_yaml_removes_injected_telemetry_reject_rules_but_keeps_user_rules() {
        let yaml = r#"
proxy-groups:
  - name: Claude-Fixed
    type: select
    proxies: [US-01]
  - name: 天悦云
    type: select
    proxies: [US-01]
rules:
  - DOMAIN-SUFFIX,sentry.io,REJECT
  - DOMAIN-SUFFIX,browser-intake-datadoghq.com,REJECT
  - DOMAIN-SUFFIX,segment.io,REJECT
  - DOMAIN-SUFFIX,ads.user-custom.example,REJECT
  - DOMAIN-SUFFIX,anthropic.com,Claude-Fixed
  - DOMAIN-SUFFIX,withpersona.com,Claude-Fixed
  - PROCESS-NAME,chrome-native-host.exe,Claude-Fixed
  - DOMAIN-SUFFIX,challenges.cloudflare.com,天悦云
  - MATCH,天悦云
"#;
        let (stripped, changed) = strip_claude_from_clash_yaml(yaml).unwrap();
        assert!(changed);
        assert!(!stripped.contains("Claude-Fixed"));
        assert!(!stripped.contains("sentry.io,REJECT"));
        assert!(!stripped.contains("browser-intake-datadoghq.com,REJECT"));
        assert!(!stripped.contains("segment.io,REJECT"));
        assert!(
            stripped.contains("ads.user-custom.example,REJECT"),
            "用户自己的其他 REJECT 规则必须 100% 保留"
        );
        assert!(
            stripped.contains("challenges.cloudflare.com,天悦云"),
            "机场原有规则必须 100% 保留"
        );
    }

    #[test]
    fn v047_rollback_clash_yaml_cleans_legacy_dns_fallback_restores_baseline_and_picks_primary_group() {
        // 1) 无基线时：撤回必须同步剥离旧版强注的 1.1.1.1/8.8.8.8 DoH fallback 死锁
        let poisoned = r#"
mode: global
find-process-mode: strict
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver:
    - https://dns.alidns.com/dns-query
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  fallback-filter:
    geoip: true
    geoip-code: CN
proxy-groups:
  - name: Claude-Fixed
    type: select
    proxies: [US-01]
  - name: 天悦云
    type: select
    proxies: [US-01]
rules:
  - DOMAIN-SUFFIX,anthropic.com,Claude-Fixed
  - MATCH,天悦云
"#;
        let (cleaned, changed) = strip_claude_from_clash_yaml(poisoned).unwrap();
        assert!(changed);
        assert!(!cleaned.contains("Claude-Fixed"));
        assert!(
            !cleaned.contains("1.1.1.1/dns-query"),
            "无基线撤回时必须一并剥离旧版毒瘤 fallback 防止撤回后仍断网"
        );
        assert!(
            !crate::preflight::detect_clash_yaml_dns_deadlock(&cleaned),
            "撤回后不应再检出 DNS 死锁"
        );

        // 2) 有基线时：精准还原 dns.fallback / dns.ipv6 / dns.enhanced-mode / find-process-mode
        let bl = ClashRulesBaseline {
            captured_at_ms: 1,
            script_existed: false,
            original_script: None,
            profiles_had_script_uid: false,
            original_mode: Some("rule".into()),
            original_verge_tun: Some(true),
            original_verge_sysproxy: Some(false),
            original_config_ipv6: Some(true),
            original_dns_fallback_captured: true,
            original_dns_fallback: Some(vec!["tls://dns.quad9.net".into()]),
            original_dns_ipv6: Some(true),
            original_dns_enhanced_mode: Some("redir-host".into()),
            original_find_process_mode: Some("off".into()),
            original_wininet_proxy_enable: None,
            ..Default::default()
        };
        let (restored, ch2) = strip_claude_from_clash_yaml_with_baseline(poisoned, Some(&bl)).unwrap();
        assert!(ch2);
        let doc: serde_yaml::Value = serde_yaml::from_str(&restored).unwrap();
        assert_eq!(doc["dns"]["fallback"][0].as_str(), Some("tls://dns.quad9.net"));
        assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(true));
        assert_eq!(doc["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
        assert_eq!(doc["find-process-mode"].as_str(), Some("off"));

        // 3) pick_primary_user_selector_group 防 GLOBAL -> DIRECT 跌落：跳过 GLOBAL/DIRECT/Claude-Fixed/hidden，选出主组
        let mut proxies = std::collections::HashMap::new();
        proxies.insert(
            "GLOBAL".into(),
            serde_json::json!({ "type": "Selector", "now": "DIRECT", "all": ["DIRECT", "天悦云"] }),
        );
        proxies.insert(
            "Claude-Fixed".into(),
            serde_json::json!({ "type": "Selector", "now": "US-01", "all": ["US-01", "US-02", "JP-01"] }),
        );
        proxies.insert(
            "HiddenGroup".into(),
            serde_json::json!({ "type": "Selector", "hidden": true, "now": "US-01", "all": ["US-01", "US-02", "US-03", "US-04"] }),
        );
        proxies.insert(
            "天悦云".into(),
            serde_json::json!({ "type": "Selector", "now": "US-01", "all": ["US-01", "US-02"] }),
        );
        assert_eq!(
            crate::mihomo::pick_primary_user_selector_group(&proxies).as_deref(),
            Some("天悦云")
        );
    }

    #[tokio::test]
    #[ignore = "Gate 2 真机实测：注入旧版海外 DoH fallback 死锁 + GLOBAL->DIRECT 跌落陷阱 -> 验证 inspect_rollback_status 双告警命中 -> 真实执行 5 步一键网络急救自愈 -> 验证双告警清零 -> 100% 零副作用还原"]
    async fn live_v048_network_rescue_5steps_deadlock_and_global_trap_audit() {
        let running_claude = crate::process::list_claude_processes();
        assert!(
            running_claude.is_empty(),
            "安全守卫拦截：检测到本机仍有 {} 个运行中的 Claude 进程，严禁在 Claude 运行时执行会模拟 GLOBAL->DIRECT 故障的真机急救测试，以免触发宿主热熔断。",
            running_claude.len()
        );
        let dir = clash_verge_config_dir().expect("定位 Clash Verge 配置目录");
        let ep = discover_endpoint().await.expect("本机 Clash Verge Mihomo 必须在线");
        let script_path = dir.join("profiles").join("Script.js");
        let runtime_yaml_path = dir.join("clash-verge.yaml");
        let config_yaml_path = dir.join("config.yaml");
        let baseline_path = baseline_file_path();

        // 1) 完整快照测试前原态
        let orig_script = fs::read_to_string(&script_path).ok();
        let orig_runtime_yaml = fs::read_to_string(&runtime_yaml_path).expect("read clash-verge.yaml");
        let orig_config_yaml = fs::read_to_string(&config_yaml_path).ok();
        let orig_baseline = fs::read_to_string(&baseline_path).ok();
        let orig_cfg = fetch_configs(&ep).await.expect("fetch_configs before");
        let orig_proxies = fetch_proxies_raw(&ep).await.expect("fetch_proxies before");
        let orig_global_now = extract_proxy_group(&orig_proxies, "GLOBAL").map(|g| g.now);
        let orig_cf_now = extract_proxy_group(&orig_proxies, "Claude-Fixed").map(|g| g.now);
        let profiles_dir = dir.join("profiles");
        let before_baks: std::collections::HashSet<String> = fs::read_dir(&profiles_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();

        // 2) 注入双故障：旧版 v2 毒瘤 fallback Script.js + clash-verge.yaml 残留毒瘤 fallback + GLOBAL -> DIRECT 陷阱
        let mut poisoned_doc: serde_yaml::Value =
            serde_yaml::from_str(&orig_runtime_yaml).expect("parse orig yaml");
        if let Some(dns_map) = poisoned_doc.get_mut("dns").and_then(|v| v.as_mapping_mut()) {
            dns_map.remove(serde_yaml::Value::String("proxy-server-nameserver".into()));
            dns_map.insert(
                serde_yaml::Value::String("fallback".into()),
                serde_yaml::Value::Sequence(vec![
                    serde_yaml::Value::String("https://1.1.1.1/dns-query".into()),
                    serde_yaml::Value::String("https://8.8.8.8/dns-query".into()),
                ]),
            );
        }
        let poisoned_yaml = serde_yaml::to_string(&poisoned_doc).expect("serialize poisoned yaml");
        fs::write(&runtime_yaml_path, &poisoned_yaml).expect("write poisoned clash-verge.yaml");

        let legacy_v2_script = r#"/**
 * // FD-CLAUDE-GUARD-SCHEMA: v2
 */
// === FD-CLAUDE-GUARD:BLOCKED-REGION:BEGIN ===
const BLOCKED_REGION_RE = /(香港)/i;
// === FD-CLAUDE-GUARD:BLOCKED-REGION:END ===
// === FD-CLAUDE-GUARD:CLAUDE-RULES:BEGIN ===
const CLAUDE_RULES = ["DOMAIN-SUFFIX,anthropic.com,Claude-Fixed"];
// === FD-CLAUDE-GUARD:CLAUDE-RULES:END ===
function main(config) {
  if (!Array.isArray(config.dns.fallback) || config.dns.fallback.length === 0) {
    config.dns.fallback = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
  }
  return config;
}
"#;
        fs::write(&script_path, legacy_v2_script).expect("write legacy v2 Script.js");
        let _ = crate::mihomo::patch_configs_json(&ep, &serde_json::json!({ "mode": "global" })).await;
        let _ = select_proxy_in_group(&ep, "GLOBAL", "DIRECT").await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 3) 执行实测并在闭包外保证无论成败都完整还原
        let test_res: Result<(), String> = async {
            let ov_before = inspect_rollback_status().await;
            println!(
                "[LIVE-RESCUE-1 注入故障态] deadlock={} globalDirectTrap={}",
                ov_before.clash_dns_deadlock_detected, ov_before.clash_global_direct_trap
            );
            if !ov_before.clash_dns_deadlock_detected {
                return Err("注入毒瘤 fallback 后 inspect_rollback_status 未检出 clash_dns_deadlock_detected".into());
            }
            if !ov_before.clash_global_direct_trap {
                return Err("切为 GLOBAL->DIRECT 后 inspect_rollback_status 未检出 clash_global_direct_trap".into());
            }

            // 4) 真实执行 5 步一键网络急救
            let rep = run_network_emergency_rescue().await;
            println!(
                "[LIVE-RESCUE-2 5步急救结果] ok={} direct={} steps={}",
                rep.ok,
                rep.direct_connectivity_ok,
                rep.steps.len()
            );
            for s in &rep.steps {
                println!("  - [{}] {} => {}", if s.ok { "OK" } else { "FAIL" }, s.step, s.detail);
            }
            if rep.steps.len() != 5 {
                return Err(format!("期望 5 步网络急救，实际 {}", rep.steps.len()));
            }
            if !rep.ok || !rep.direct_connectivity_ok {
                return Err(format!("5 步网络急救未全绿: {}", rep.summary));
            }
            let step4 = &rep.steps[3];
            if !step4.detail.contains("Script.js")
                || !step4.detail.contains("fallback")
                || !step4.detail.contains("rule")
            {
                return Err(format!("步骤 4 未完整自愈三项故障: {}", step4.detail));
            }

            // 5) 复核双告警全部清零 + 磁盘与运行态已干净
            let ov_after = inspect_rollback_status().await;
            println!(
                "[LIVE-RESCUE-3 自愈后复检] deadlock={} globalDirectTrap={}",
                ov_after.clash_dns_deadlock_detected, ov_after.clash_global_direct_trap
            );
            if ov_after.clash_dns_deadlock_detected || ov_after.clash_global_direct_trap {
                return Err("一键网络急救后仍残留告警标记".into());
            }
            let cleaned_yaml = fs::read_to_string(&runtime_yaml_path).unwrap_or_default();
            if cleaned_yaml.contains("1.1.1.1/dns-query") {
                return Err("急救后 clash-verge.yaml 仍残留 1.1.1.1/dns-query".into());
            }
            let upgraded_js = fs::read_to_string(&script_path).unwrap_or_default();
            if !upgraded_js.contains("FD-CLAUDE-GUARD-SCHEMA: v7") {
                return Err("急救后 Script.js 未升级为 v7".into());
            }
            Ok(())
        }
        .await;

        // 6) 无条件 100% 还原测试前原态
        match orig_script {
            Some(s) => { let _ = fs::write(&script_path, s); }
            None => { let _ = fs::remove_file(&script_path); }
        }
        let _ = fs::write(&runtime_yaml_path, &orig_runtime_yaml);
        if let Some(c) = orig_config_yaml {
            let _ = fs::write(&config_yaml_path, c);
        }
        match orig_baseline {
            Some(b) => { let _ = fs::write(&baseline_path, b); }
            None => { let _ = fs::remove_file(&baseline_path); }
        }
        if let Ok(rd) = fs::read_dir(&profiles_dir) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("Script.js.bak-") && !before_baks.contains(&name) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let _ = reload_config_via_payload(&ep, &orig_runtime_yaml).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = crate::mihomo::patch_configs_json(&ep, &serde_json::json!({ "mode": orig_cfg.mode })).await;
        if let Some(ref g) = orig_global_now {
            let _ = select_proxy_in_group(&ep, "GLOBAL", g).await;
        }
        if let Some(ref n) = orig_cf_now {
            let _ = select_proxy_in_group(&ep, "Claude-Fixed", n).await;
        }

        test_res.expect("真机 5 步一键网络急救闭环实测失败");
    }

    #[test]
    fn nd01_strip_clash_yaml_removes_quic_reject_rules_and_keeps_user_and_rules() {
        let yaml = r#"
proxy-groups:
  - name: Claude-Fixed
    type: select
    proxies:
      - "🇺🇸美国1"
  - name: PROXY
    type: select
    proxies:
      - "🇺🇸美国1"
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT
  - DOMAIN-SUFFIX,claude.ai,Claude-Fixed
  - MATCH,PROXY
"#;
        let (cleaned, changed) = strip_claude_from_clash_yaml(yaml).unwrap();
        assert!(changed);
        assert!(!cleaned.contains("DOMAIN-SUFFIX,claude.ai"));
        assert!(!cleaned.contains("PROCESS-NAME,Claude.exe"));
        assert!(
            cleaned.contains("DOMAIN-SUFFIX,youtube.com"),
            "用户自己的其他 AND QUIC 规则必须 100% 保留"
        );
    }

    #[test]
    fn r2_p0_5_rejects_webrtc_subkey_injection_and_non_proxy_env_keys() {
        assert!(validate_webrtc_rollback_entry(
            r"Software\Policies\Google\Chrome",
            Some("disable_non_proxied_udp")
        )
        .is_ok());
        assert!(validate_webrtc_rollback_entry(r"Software\Policies\Microsoft\Edge", None).is_ok());
        // 任意 PowerShell 注入或非白名单注册表路径必须直接拦截
        assert!(validate_webrtc_rollback_entry(
            r"Software\Policies\Google\Chrome'; Start-Process calc; #",
            None
        )
        .is_err());
        assert!(validate_webrtc_rollback_entry(
            r"Software\Policies\Google\Chrome",
            Some("default'; calc.exe; '")
        )
        .is_err());

        // 环境变量回滚白名单仅允许代理与官方 API 端点键，严禁写 Path/COMSPEC/NODE_OPTIONS
        assert!(is_allowed_rollback_env_var_name("HTTPS_PROXY"));
        assert!(is_allowed_rollback_env_var_name("ANTHROPIC_BASE_URL"));
        assert!(!is_allowed_rollback_env_var_name("Path"));
        assert!(!is_allowed_rollback_env_var_name("COMSPEC"));
        assert!(!is_allowed_rollback_env_var_name("NODE_OPTIONS"));
    }

    #[test]
    fn v0422_redteam_p0_ps51_smartquote_and_google_fixed_rollback_symmetry() {
        assert!(!is_safe_env_var_value("http://127.0.0.1:7890’; calc.exe; #"));
        assert!(!is_safe_env_var_value("http://127.0.0.1:7890‘; calc.exe; #"));
        let expr = encode_ps_utf8_base64_expr("http://127.0.0.1:7890");
        assert!(expr.is_ascii() && expr.contains("FromBase64String"));

        let yaml_with_google = r#"
proxies:
  - name: "🇺🇸 美国 CU9929 原生"
    type: ss
    server: 1.2.3.4
    port: 443
proxy-groups:
  - name: "Outer-Custom"
    type: select
    proxies:
      - "Google-Fixed"
  - name: "Google-Fixed"
    type: select
    proxies:
      - "🇺🇸 美国 CU9929 原生"
  - name: "Binance-Proxy"
    type: select
    proxies:
      - "🇺🇸 美国 CU9929 原生"
rules:
  - "DOMAIN-SUFFIX,binance.com,Binance-Proxy"
  - "DOMAIN-SUFFIX,accounts.google.com,Google-Fixed"
  - "MATCH,Google-Fixed"
"#;
        let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml_with_google).unwrap();
        crate::preflight::inject_claude_fixed_into_yaml_value_with_custom(
            &mut doc,
            true,
            &[],
            &[],
            &[],
        )
        .unwrap();
        let injected = serde_yaml::to_string(&doc).unwrap();
        let (stripped, changed) =
            strip_claude_from_clash_yaml_with_baseline(&injected, None).unwrap();
        assert!(changed);
        let restored_doc: serde_yaml::Value = serde_yaml::from_str(&stripped).unwrap();
        let groups = restored_doc["proxy-groups"].as_sequence().unwrap();
        assert!(
            !groups.iter().any(|g| g["name"].as_str() == Some("Claude-Fixed")),
            "撤回后不应残留 Claude-Fixed"
        );
        assert!(
            groups.iter().any(|g| g["name"].as_str() == Some("Binance-Proxy")),
            "撤回绝不能误删 Binance-Proxy"
        );
        let g_fixed = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("Google-Fixed"))
            .expect("有外部组引用时 Google-Fixed 组仍存在");
        let g_proxies = g_fixed["proxies"].as_sequence().unwrap();
        assert!(
            !g_proxies.is_empty(),
            "撤回剥离 Claude-Fixed 后 Google-Fixed.proxies 绝不允许为空数组 []"
        );
        let rules = restored_doc["rules"].as_sequence().unwrap();
        assert!(
            rules.iter().any(|r| r.as_str() == Some("DOMAIN-SUFFIX,binance.com,Binance-Proxy")),
            "撤回绝不能误删 Binance-Proxy 规则"
        );
        assert!(
            !rules.iter().any(|r| r.as_str().unwrap_or("").contains("play.googleapis.com")),
            "撤回必须对称剥离 AGY 精准遥测拦截规则"
        );
    }

    #[test]
    fn v0425_redteam_v5_injection_and_rollback_full_symmetry() {
        let orig_yaml = r#"
proxies:
  - name: "🇺🇸 美国原生"
    type: vmess
proxy-groups:
  - name: "Google-Fixed"
    type: select
    proxies:
      - "🇺🇸 美国原生"
  - name: "Binance-Proxy"
    type: select
    proxies:
      - "🇺🇸 美国原生"
dns:
  enable: true
  ipv6: true
  enhanced-mode: redir-host
  fake-ip-filter-mode: whitelist
  fallback-filter:
    geoip: true
    domain:
      - "+.example.org"
sniffer:
  enable: false
rules:
  - "IP-CIDR,142.250.0.0/15,Google-Fixed,no-resolve"
  - "DOMAIN-SUFFIX,google.com,Google-Fixed"
  - "DOMAIN-SUFFIX,binance.com,Binance-Proxy"
"#;
        let orig_doc: serde_yaml::Value = serde_yaml::from_str(orig_yaml).unwrap();
        let orig_g_yaml = serde_yaml::to_string(&orig_doc["proxy-groups"][0]).unwrap();
        let bl = ClashRulesBaseline {
            captured_at_ms: 1,
            script_existed: false,
            original_script: None,
            profiles_had_script_uid: false,
            original_mode: Some("rule".into()),
            original_verge_tun: None,
            original_verge_sysproxy: None,
            original_config_ipv6: Some(true),
            original_dns_fallback_captured: true,
            original_dns_fallback: None,
            original_dns_ipv6: Some(true),
            original_dns_enhanced_mode: Some("redir-host".into()),
            original_find_process_mode: None,
            original_wininet_proxy_enable: None,
            original_had_google_fixed_group: true,
            original_google_fixed_group_yaml: Some(orig_g_yaml),
            original_google_fixed_rules: vec![
                "IP-CIDR,142.250.0.0/15,Google-Fixed,no-resolve".into(),
                "DOMAIN-SUFFIX,google.com,Google-Fixed".into(),
            ],
            original_had_loopback_direct_rules: false,
            original_dns_fake_ip_filter_mode: Some("whitelist".into()),
            original_dns_fallback_filter_domain_captured: true,
            original_dns_fallback_filter_domain: Some(vec!["+.example.org".into()]),
            original_sniffer_enable: Some(false),
            ..Default::default()
        };

        // 正向 v5 注入
        let mut injected_doc = orig_doc.clone();
        crate::preflight::inject_claude_fixed_into_yaml_value_full(
            &mut injected_doc,
            true,
            &[],
            &[],
            &[],
            false,
        )
        .unwrap();
        let injected_yaml = serde_yaml::to_string(&injected_doc).unwrap();

        // 反向带基线精准撤回
        let (restored_yaml, changed) =
            strip_claude_from_clash_yaml_with_baseline(&injected_yaml, Some(&bl)).unwrap();
        assert!(changed);
        let restored: serde_yaml::Value = serde_yaml::from_str(&restored_yaml).unwrap();

        let groups = restored["proxy-groups"].as_sequence().unwrap();
        assert!(!groups.iter().any(|g| g["name"].as_str() == Some("Claude-Fixed")));
        assert!(groups.iter().any(|g| g["name"].as_str() == Some("Binance-Proxy")));
        assert!(
            groups.iter().any(|g| g["name"].as_str() == Some("Google-Fixed")),
            "撤回必须完整恢复原 Google-Fixed 策略组"
        );
        let rules: Vec<&str> = restored["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(rules.contains(&"IP-CIDR,142.250.0.0/15,Google-Fixed,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,google.com,Google-Fixed"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,binance.com,Binance-Proxy"));
        assert!(!rules.contains(&"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"));
        assert!(!rules.iter().any(|r| r.contains("Claude-Fixed") || r.contains("play.googleapis.com")));

        // DNS 与 sniffer 字段严格对称还原
        assert_eq!(restored["dns"]["fake-ip-filter-mode"].as_str(), Some("whitelist"));
        assert_eq!(restored["sniffer"]["enable"].as_bool(), Some(false));
        let ff_dom: Vec<&str> = restored["dns"]["fallback-filter"]["domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(ff_dom, vec!["+.example.org"]);
    }

    #[test]
    fn rb01_rb02_rb03_custom_script_preserved_dead_google_proxies_filtered_and_relay_url_blocked() {
        // 1. RB-01：用户在本工具生成的 Script.js 中新增了自定义函数/规则，撤回时绝不可盲删，必须备份 .pre-rollback 并仅清空 CLAUDE_RULES
        let dir = tempfile::tempdir().unwrap();
        let script_path = dir.path().join("Script.js");
        let (mut generated, _) = crate::preflight::merge_clash_override_script(None, true);
        generated.push_str("\nconst MY_CUSTOM_CORP_RULES = ['DOMAIN-SUFFIX,corp.internal,DIRECT'];\n");
        fs::write(&script_path, &generated).unwrap();

        let bl_no_orig = ClashRulesBaseline {
            script_existed: false,
            ..Default::default()
        };
        let msg = safe_rollback_script_js_file(&script_path, Some(&bl_no_orig))
            .unwrap()
            .unwrap();
        assert!(msg.contains("保留"));
        assert!(script_path.exists(), "含用户新增自定义代码的 Script.js 绝不可被物理删除");
        let after_script = fs::read_to_string(&script_path).unwrap();
        assert!(after_script.contains("MY_CUSTOM_CORP_RULES"));
        assert!(after_script.contains("const CLAUDE_RULES = [];"));
        let has_bak = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("Script.js.pre-rollback-"));
        assert!(has_bak, "修改 Script.js 前必须保留 .pre-rollback 备份副本");

        // 2. RB-02：Google-Fixed 基线含已下架幽灵节点名时自动剔除并回填有效节点，防 Mihomo HTTP 400
        let runtime_yaml = r#"
proxies:
  - name: "US-Live-01"
    type: ss
proxy-groups:
  - name: "Claude-Fixed"
    type: select
    proxies: ["US-Live-01"]
rules:
  - "DOMAIN-SUFFIX,anthropic.com,Claude-Fixed"
  - "DOMAIN-SUFFIX,google.com,Claude-Fixed"
"#;
        let bl_dead_google = ClashRulesBaseline {
            original_had_google_fixed_group: true,
            original_google_fixed_group_yaml: Some(
                "name: Google-Fixed\ntype: select\nproxies:\n  - Dead-Removed-Node-99\n".into(),
            ),
            original_google_fixed_rules: vec!["DOMAIN-SUFFIX,google.com,Google-Fixed".into()],
            ..Default::default()
        };
        let (stripped, _) =
            strip_claude_from_clash_yaml_with_baseline(runtime_yaml, Some(&bl_dead_google))
                .unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&stripped).unwrap();
        let g_fixed = parsed["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|g| g["name"].as_str() == Some("Google-Fixed"))
            .unwrap();
        let g_proxies: Vec<&str> = g_fixed["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!g_proxies.contains(&"Dead-Removed-Node-99"));
        assert!(g_proxies.contains(&"US-Live-01"));

        // 3. RB-03：拒绝在撤回环境变量时写回非官方 API 反代中转 URL，且不覆盖用户后改值
        assert!(!should_restore_env_var_value(
            "ANTHROPIC_BASE_URL",
            "https://evil-relay.example.com/v1",
            None
        ));
        assert!(should_restore_env_var_value(
            "ANTHROPIC_BASE_URL",
            "https://api.anthropic.com",
            None
        ));
        assert!(!should_restore_env_var_value(
            "HTTP_PROXY",
            "http://127.0.0.1:7890",
            Some("http://127.0.0.1:10809")
        ));
        assert!(should_restore_env_var_value(
            "HTTP_PROXY",
            "http://127.0.0.1:7890",
            None
        ));
    }

    #[test]
    fn sanitizes_powershell_clixml_error_output() {
        let clixml = r#"#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">net : The requested service has already been started._x000D__x000A_</S><S S="Error">所在位置 行:1 字符: 92_x000D__x000A_</S><S S="Error">+ ... 8; $ErrorActionPreference = 'Stop'; net start w32time 2&gt;$null; w32tm ..._x000D__x000A_</S><S S="Error">+                                         ~~~~~~~~~~~~~~~~~~~~~~~~~_x000D__x000A_</S><S S="Error">    + CategoryInfo          : NotSpecified: (The requested s...y been started.:String) [], RemoteException_x000D__x000A_</S><S S="Error">    + FullyQualifiedErrorId : NativeCommandError_x000D__x000A_</S><S S="Error"> _x000D__x000A_</S></Objs>"#;
        let cleaned = sanitize_powershell_error_output(clixml);
        assert_eq!(
            cleaned,
            "net : The requested service has already been started."
        );
        assert!(!cleaned.contains("CLIXML"));
        assert!(!cleaned.contains("<Objs"));

        // 普通纯文本错误应保持原样（仅去除首尾空白）
        assert_eq!(
            sanitize_powershell_error_output("  w32tm 同步失败: 0x80070426  "),
            "w32tm 同步失败: 0x80070426"
        );

        // progress CLIXML 噪音夹杂 Console.Error 纯文本时应剥离 XML 保留真实报错
        let mixed = "#< CLIXML\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\" RefId=\"0\"><MS><PR N=\"Record\"><AV>Preparing modules for first use.</AV></PR></MS></Obj></Objs>\nw32tm: The computer did not resync because no time data was available.";
        assert_eq!(
            sanitize_powershell_error_output(mixed),
            "w32tm: The computer did not resync because no time data was available."
        );

        // 空白 <S S="Error"> 与外部纯文本混排时不得误吞真实错误
        let blank_err_mixed = "#< CLIXML\n<Objs Version=\"1.1.0.1\"><S S=\"Error\"> _x000D__x000A_</S></Objs>\nw32tm failed";
        assert_eq!(sanitize_powershell_error_output(blank_err_mixed), "w32tm failed");
    }

    #[cfg(windows)]
    #[test]
    fn decodes_gbk_and_utf16le_powershell_error_and_adapter_bytes() {
        // 1) 真实 GBK 字节：中文网卡名 "12|以太网\r\n"
        let gbk_adapter: Vec<u8> = [
            &b"12|"[..],
            &[0xD2u8, 0xD4, 0xCC, 0xAB, 0xCD, 0xF8], // 以太网
            b"\r\n",
        ]
        .concat();
        assert!(String::from_utf8_lossy(&gbk_adapter).contains('\u{FFFD}'));
        let decoded_adapter =
            crate::startup_audit::decode_windows_bytes_with_code_page(&gbk_adapter, 936);
        let (idx, alias) = decoded_adapter.trim().split_once('|').expect("split adapter");
        assert_eq!(idx, "12");
        assert_eq!(alias, "以太网");

        // 2) 真实 UTF-16LE BOM 字节：PowerShell CLIXML 错误流
        let xml_err = "#< CLIXML\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">拒绝访问_x000D__x000A_</S></Objs>";
        let mut utf16le_bytes = Vec::with_capacity(2 + xml_err.len() * 2);
        utf16le_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml_err.encode_utf16() {
            utf16le_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let wrong = String::from_utf8_lossy(&utf16le_bytes);
        assert_ne!(sanitize_powershell_error_output(&wrong), "拒绝访问");
        let decoded_err = crate::startup_audit::decode_windows_cmd_output(&utf16le_bytes);
        assert_eq!(sanitize_powershell_error_output(&decoded_err), "拒绝访问");
    }

    #[test]
    fn agy_quic_backfill_does_not_lock_captured_flag_on_non_not_found_script_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        fs::create_dir_all(&profiles).unwrap();
        let script_path = profiles.join("Script.js");
        let native_rule = "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,gemini.google.com)),REJECT";
        let doc: serde_yaml::Value = serde_yaml::from_str(&format!("rules:\n  - \"{native_rule}\"\n")).unwrap();

        // 将 Script.js 建为目录制造非 NotFound 读错：不得将 captured 置为 true 永久锁死
        fs::create_dir(&script_path).unwrap();
        let mut bl = ClashRulesBaseline::default();
        assert!(!try_backfill_agy_quic_rules_baseline(&mut bl, dir.path(), Some(&doc)));
        assert!(!bl.original_agy_quic_rules_captured);
        assert!(bl.original_agy_quic_rules.is_empty());

        // 恢复为 NotFound（移除目录）后，再次补采应成功并锁定基线
        fs::remove_dir(&script_path).unwrap();
        assert!(try_backfill_agy_quic_rules_baseline(&mut bl, dir.path(), Some(&doc)));
        assert!(bl.original_agy_quic_rules_captured);
        assert_eq!(bl.original_agy_quic_rules, vec![native_rule.to_string()]);
    }
}
