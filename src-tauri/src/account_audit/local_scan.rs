//! 本地非侵入只读扫描模块（100% 遵守 6 条 `ProfileContext` 契约，零网络、零 DPAPI 解密、零硬编码路径）。
//!
//! 关键安全与性能保障：
//! 1. 所有路径通过 `ProfileContext` 注入，测试与未来多号可直接复用；
//! 2. `.credentials.json` 使用白名单结构体 `CredentialsMetaRaw` 反序列化，编译期杜绝 `accessToken` / `refreshToken` 进入内存；
//! 3. Windows 下以共享只读模式（`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`）打开正在被 Claude 写入的日志与 JSON；
//! 4. 单日志最多读取尾部 `2 MB`；`.jsonl` 带 `(path, mtime_ms, size)` 内存缓存，严禁阻塞主线程；
//! 5. `org_level_disabled` 严格不视为风控异常。

use super::{mask_email_readable, obs, obs::read_text_shared};
use chrono::{DateTime, Timelike, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 官方隐私降噪 4 项环境变量真源（账户审计与控制台 `claude_tel` 100% 同源共用）
pub const PRIVACY_ENV_KEYS: [&str; 4] = [
    "DISABLE_TELEMETRY",
    "DISABLE_ERROR_REPORTING",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "DISABLE_BUG_COMMAND",
];

/// 官方 API 端点防反代检测环境变量键集合（全仓与 preflight / rollback 100% 同源共用）
pub const API_ENDPOINT_ENV_KEYS: [&str; 5] = crate::config::ALL_ANTHROPIC_ENDPOINT_ENV_KEYS;

/// 单日志最大尾读上限（2 MiB）
const MAX_LOG_TAIL_BYTES: u64 = 2 * 1024 * 1024;
/// MCP 报错风暴静默兜底阈值（短时间 >= 50 条循环错误才吐 1 条提示，平时 0 噪音）
pub const MCP_STORM_THRESHOLD: usize = 50;
/// 定时任务脚本活跃窗口（72 小时内修改视为近期活跃，超过 72h 归类为历史留存不计风险）
pub const SCHEDULED_TASK_ACTIVE_WINDOW_MS: i64 = 72 * 3_600_000;
/// 活跃定时任务轻微提醒阈值（0~5 个正常，>= 6 个轻度黄灯提醒）
pub const ACTIVE_SCHEDULED_TASKS_WARN_THRESHOLD: usize = 6;

/// 桌面端目录来源（经典 Electron / 微软商店 MSIX）
#[derive(Debug, Clone)]
pub struct DesktopDataRoot {
    pub kind: String,
    pub dir: PathBuf,
}

/// 6 条防返工契约核心上下文：严禁在解析函数内硬编码 `~/.claude` 或 `%LOCALAPPDATA%\Claude`
#[derive(Debug, Clone)]
pub struct ProfileContext {
    pub profile_id: String,
    pub cli_config_dir: Option<PathBuf>,
    pub claude_json_path: Option<PathBuf>,
    pub desktop_data_dirs: Vec<DesktopDataRoot>,
    pub expected_geo: Option<String>,
    pub bound_proxy_port: Option<u16>,
    /// 是否扫描 Windows 注册表 HKCU/HKLM 环境变量（单测中可置 false 隔离宿主机状态）
    pub scan_system_env: bool,
}

impl ProfileContext {
    /// 构造默认单号档案上下文（profile_id 固定 `"default"`）
    pub fn default_local(
        profile_id: Option<String>,
        expected_geo: Option<String>,
        bound_proxy_port: Option<u16>,
    ) -> Self {
        let pid = profile_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string());
        let cli_config_dir = crate::config::resolve_claude_cli_dir();
        let claude_json_path = crate::config::resolve_claude_json_path();
        let desktop_data_dirs = discover_desktop_data_dirs(
            dirs::data_local_dir().as_deref(),
            dirs::config_dir().as_deref(),
        );
        Self {
            profile_id: pid,
            cli_config_dir,
            claude_json_path,
            desktop_data_dirs,
            expected_geo,
            bound_proxy_port,
            scan_system_env: true,
        }
    }
}

/// 发现桌面端目录（经典 Local/Roaming + MSIX LocalCache），参数化便于单测注入
pub fn discover_desktop_data_dirs(
    data_local_dir: Option<&Path>,
    config_dir: Option<&Path>,
) -> Vec<DesktopDataRoot> {
    let mut out = Vec::new();
    if let Some(local) = data_local_dir {
        let classic = local.join("Claude");
        if classic.exists() {
            out.push(DesktopDataRoot {
                kind: "LocalAppData".into(),
                dir: classic,
            });
        }
        let pkgs = local.join("Packages");
        if let Ok(entries) = obs::tap_io("local_read_dir_failed", &pkgs, fs::read_dir(&pkgs)) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if lower.starts_with("claude_") || lower.contains("anthropic") {
                    let roaming = ent.path().join("LocalCache").join("Roaming").join("Claude");
                    let local_msix = ent.path().join("LocalCache").join("Local").join("Claude");
                    let local_state = ent.path().join("LocalState");
                    let local_state_claude = local_state.join("Claude");
                    let roaming_state = ent.path().join("RoamingState");
                    let roaming_state_claude = roaming_state.join("Claude");
                    for (kind_tag, candidate) in [
                        ("MSIX-Roaming", roaming),
                        ("MSIX-Local", local_msix),
                        ("MSIX-LocalState-Claude", local_state_claude),
                        ("MSIX-LocalState", local_state),
                        ("MSIX-RoamingState-Claude", roaming_state_claude),
                        ("MSIX-RoamingState", roaming_state),
                    ] {
                        if candidate.exists() {
                            out.push(DesktopDataRoot {
                                kind: format!("{kind_tag}({name})"),
                                dir: candidate,
                            });
                        }
                    }
                }
            }
        }
        // FIX-06 S6：同时扫描 %LOCALAPPDATA%\Claude-Data 根目录本身及其下 <pkg> 子目录（覆盖根级 config.json / plan-usage-history.json）
        let cdata = local.join("Claude-Data");
        if cdata.is_dir() {
            out.push(DesktopDataRoot {
                kind: "Claude-Data-Root".into(),
                dir: cdata.clone(),
            });
        }
        if let Ok(entries) = obs::tap_io("local_read_dir_failed", &cdata, fs::read_dir(&cdata)) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if (lower.contains("claude") || lower.contains("anthropic")) && ent.path().is_dir() {
                    out.push(DesktopDataRoot {
                        kind: format!("Claude-Data({name})"),
                        dir: ent.path(),
                    });
                }
            }
        }
    }
    if let Some(roaming) = config_dir {
        let classic = roaming.join("Claude");
        if classic.exists() {
            out.push(DesktopDataRoot {
                kind: "RoamingAppData".into(),
                dir: classic,
            });
        }
    }
    out
}

/// 以 Windows 共享只读模式打开文件（防止抢占正在被 Claude 写入的文件锁）
pub fn open_shared_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2) | FILE_SHARE_DELETE (4)
        opts.share_mode(0x0000_0001 | 0x0000_0002 | 0x0000_0004);
    }
    opts.open(path)
}

/// 共享只读读取小文本文件（上限 16 MiB，使用 `.take()` 消除先查 metadata 再读的 TOCTOU OOM，同时拦截重解析点）
pub(super) fn read_text_shared_raw(path: &Path) -> std::io::Result<String> {
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    if crate::config::ensure_no_reparse_point_in_path(path, "读取文本安全校验").is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "拒绝跟随符号链接或 NTFS 重解析点",
        ));
    }
    let f = open_shared_readonly(path)?;
    let mut bytes = Vec::new();
    f.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "文件体积超出安全上限 (16MB)",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// 共享只读读取大日志文件尾部（上限 `max_bytes`，使用 `take().read_to_end` 防并发截断 UnexpectedEof）
pub fn read_tail_shared(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut f = open_shared_readonly(path)?;
    let len = f.metadata()?.len();
    let truncated = len > max_bytes;
    if truncated {
        f.seek(SeekFrom::Start(len - max_bytes))?;
    }
    let mut bytes = Vec::with_capacity(len.min(max_bytes) as usize);
    f.take(max_bytes).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    if truncated {
        if let Some((_, rest)) = text.split_once('\n') {
            return Ok(rest.to_string());
        }
    }
    Ok(text.into_owned())
}

// ==================== 白名单凭据结构（编译期绝不定义 accessToken / refreshToken） ====================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialsMetaRaw {
    claude_ai_oauth: Option<ClaudeAiOauthMetaRaw>,
    /// ACC-P1-5：仅提取第三方 MCP 名称键，绝不把明文 OAuth Token 反序列化到堆内存
    mcp_oauth: Option<HashMap<String, serde::de::IgnoredAny>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeAiOauthMetaRaw {
    subscription_type: Option<String>,
    rate_limit_tier: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    expires_at: Option<Value>,
}

/// 凭据元数据扫描摘要（零明文 Token）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialsMetaSummary {
    pub exists: bool,
    pub subscription_type: Option<String>,
    pub rate_limit_tier: Option<String>,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub is_expired: Option<bool>,
    pub mcp_oauth_providers: Vec<String>,
    /// `.credentials.json` 文件最后修改时间戳（毫秒，用于判断 CLI 升级付费证据是否晚于旧云端 Free 快照）
    #[serde(default)]
    pub modified_at_ms: Option<i64>,
}

/// 历史备份中识别出的脱敏账号记录
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupAccountRecord {
    pub org_prefix: String,
    pub email_masked: Option<String>,
    pub plan_label: Option<String>,
    pub merchant_channel: Option<String>,
    pub backup_count: usize,
}

/// 本地缓存用量快照（源自 `~/.claude.json`、Desktop `plan-usage-history.json` 或 `statusline-quota.json`）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedUsageSummary {
    pub fetched_at_ms: Option<i64>,
    #[serde(default)]
    pub org_prefix8: Option<String>,
    pub five_hour_pct: Option<f64>,
    pub five_hour_resets_at: Option<String>,
    pub five_hour_locked_reason: Option<String>,
    pub seven_day_pct: Option<f64>,
    pub seven_day_resets_at: Option<String>,
    pub seven_day_locked_reason: Option<String>,
    pub cached_extra_usage_disabled_reason: Option<String>,
}

/// `~/.claude.json` 账号与设备指纹扫描结果
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeJsonSummary {
    pub exists: bool,
    pub parse_error: Option<String>,
    pub email_masked: Option<String>,
    pub org_uuid_prefix8: Option<String>,
    /// `oauthAccount.accountUuid` 前 8 位（用于校验是否与 `cachedUsageUtilization.accountUuid` 发生同文件跨号污染）
    #[serde(default)]
    pub account_uuid_prefix8: Option<String>,
    /// `cachedUsageUtilization.accountUuid` 前 8 位
    #[serde(default)]
    pub cached_usage_account_uuid_prefix8: Option<String>,
    /// `~/.claude.json` 内部是否同时存在两个不同账号的 `accountUuid` 交叉残留
    #[serde(default)]
    pub internal_account_mismatch: bool,
    pub plan_label: Option<String>,
    pub billing_type: Option<String>,
    pub merchant_channel: Option<String>,
    pub account_created_at: Option<String>,
    pub account_age_days: Option<u64>,
    #[serde(default)]
    pub account_age_hours: Option<u64>,
    pub subscription_created_at: Option<String>,
    pub subscription_age_days: Option<u64>,
    #[serde(default)]
    pub subscription_age_hours: Option<u64>,
    pub first_start_time: Option<String>,
    pub local_device_age_days: Option<u64>,
    #[serde(default)]
    pub local_device_age_hours: Option<u64>,
    pub machine_id_prefix8: Option<String>,
    pub user_id_prefix8: Option<String>,
    pub cached_usage: Option<CachedUsageSummary>,
    /// `~/.claude.json` 文件最后修改时间戳（毫秒，用于判断 CLI 升级付费证据是否晚于旧云端 Free 快照）
    #[serde(default)]
    pub modified_at_ms: Option<i64>,
}

/// `settings.json` 与端点/隐私降噪/遥测/定时任务扫描结果（控制台与账户审计 100% 同源）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsHygieneSummary {
    /// 本机是否检测到 Claude Code CLI（未安装 CLI 且 telemetry 为 0 B 时可自动豁免隐私降噪项）
    #[serde(default)]
    pub cli_installed: bool,
    pub settings_exists: bool,
    pub settings_path: Option<String>,
    /// 4 项隐私降噪开关状态（true 表示已设置为 `"1"`）
    pub privacy_env_flags: BTreeMap<String, bool>,
    pub privacy_enabled_count: usize,
    pub privacy_missing_keys: Vec<String>,
    /// `settings.json` 中的非官方端点（仅展示脱敏 host）
    pub settings_non_official_endpoint: Option<String>,
    /// 系统环境变量中的非官方端点冲突列表（脱敏）
    pub system_env_endpoint_conflicts: Vec<String>,
    pub telemetry_file_count: usize,
    pub telemetry_total_bytes: u64,
    /// 近期活跃定时任务数（兼容旧字段名：桌面端启用的 scheduled-tasks.json + CLI 近 72h 内变动脚本）
    pub scheduled_tasks_count: usize,
    /// 近期活跃定时任务数（桌面端启用 + CLI 近 72h 内修改；>= 6 才触发轻度黄灯提醒）
    #[serde(default)]
    pub active_scheduled_tasks_count: usize,
    /// CLI `~/.claude/scheduled-tasks` 下超过 72h 未变动的历史留存脚本数（仅作参考展示，不扣分不标红）
    #[serde(default)]
    pub historical_scheduled_tasks_count: usize,
    /// `~/.claude/scheduled-tasks` 目录绝对路径（供前端只读「打开目录查看」）
    #[serde(default)]
    pub scheduled_tasks_dir: Option<String>,
    pub backup_file_count: usize,
    pub backup_accounts: Vec<BackupAccountRecord>,
    /// `~/.claude/settings.json` 是否已启用本工具的 Claude Code `statusLine` 实时额度桥接
    #[serde(default)]
    pub statusline_bridge_enabled: bool,
    /// 若已启用桥接但 `settings.json` 中的可执行路径与当前程序不一致（如重装/移动目录），提示一键修复
    #[serde(default)]
    pub statusline_bridge_path_stale: bool,
}

/// 单时间窗口离线 `.jsonl` 统计
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowBehaviorStats {
    pub assistant_turns: u64,
    pub sidechain_turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
}

/// 离线 `.jsonl` 行为强度与跨夜节律监测（零网络，不读聊天正文）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineBehaviorSummary {
    pub projects_dir_exists: bool,
    pub files_scanned_7d: usize,
    /// 其中来自桌面端 Claude-Data（claude-code-sessions / local-agent-mode-sessions）的 7 天内 .jsonl 文件数
    #[serde(default)]
    pub desktop_sessions_files_7d: usize,
    pub last_5h: WindowBehaviorStats,
    pub last_24h: WindowBehaviorStats,
    pub last_7d: WindowBehaviorStats,
    pub subagent_ratio_24h_pct: u32,
    pub active_hours_24h: usize,
    pub overnight_bot_rhythm_suspected: bool,
}

/// 桌面客户端日志与组织残留扫描摘要
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopLogsSummary {
    pub discovered_dirs: Vec<String>,
    pub scanned_log_files: usize,
    pub org_id_prefixes: Vec<String>,
    /// 桌面端日志与本地配置中观测到的账号标识（`accountId` / `accountUuid`）8 位小写前缀集合（供同账号多组织双端同源消歧）
    #[serde(default)]
    pub account_id_prefixes: Vec<String>,
    /// 按最新活跃时间/桌面端 lastActiveOrg 识别出的当前最近登录组织 8 位前缀（避免 BTreeSet 字母序把新号排在老号后面）
    #[serde(default)]
    pub latest_active_org_prefix: Option<String>,
    /// `Claude-Data` 下 `local-agent-mode-sessions` / `claude-code-sessions` 中残留的旧账号/组织目录前缀（不触碰内容，仅提示防连坐）
    #[serde(default)]
    pub session_dir_org_prefixes: Vec<String>,
    pub account_banned_hits: usize,
    /// FIX-03：行内明确带 `orgId` 的实锤封禁组织 -> 首次观测到的日志真实毫秒时间戳（无时间戳时为 0）
    #[serde(default)]
    pub banned_org_hits: BTreeMap<String, i64>,
    /// FIX-03：行内未携带任何 `orgId` 的实锤封禁日志命中数（严禁张冠李戴锁死后登录的新健康组织）
    #[serde(default)]
    pub unattributed_ban_hits: usize,
    /// FIX-03：明确命中 `organization_disabled`（组织级停用）的日志条数
    #[serde(default)]
    pub organization_disabled_hits: usize,
    pub portal_verify_hits: usize,
    /// 明确在 `portal.anthropic.com/verify?org=...` 等行中解析出的受限组织 8 位前缀（用于精准按 orgId 联动，绝不张冠李戴）
    #[serde(default)]
    pub portal_org_prefixes: Vec<String>,
    /// 本地日志最新一次命中 Portal/Persona 拦截的毫秒时间戳（用于与云端 `verified_at_ms` 严格比对先后顺序）
    #[serde(default)]
    pub portal_latest_at_ms: Option<i64>,
    /// 按组织 8 位前缀记录的最新 Portal 命中毫秒时间戳
    #[serde(default)]
    pub portal_org_latest_at_ms: HashMap<String, i64>,
    /// P0-8：标记是否存在时间戳解析失败的 Portal 命中行（若存在则保守拒绝判为「已过 Portal 恢复」）
    #[serde(default)]
    pub portal_has_unparsed_ts: bool,
    /// P0-8：按组织 8 位前缀记录存在未解析时间戳 Portal 命中的组织集合
    #[serde(default)]
    pub portal_org_unparsed_ts: Vec<String>,
    pub cross_org_404_hits: usize,
    pub oauth_403_hits: usize,
    pub cookie_403_hits: usize,
    pub cf_shield_403_hits: usize,
    pub rate_limit_429_hits: usize,
    pub plan_changed_hits: usize,
    pub five_hour_soft_lock_hits: usize,
    pub max_side_sessions_seen: u32,
    pub high_side_session_hits: usize,
    pub mcp_error_hits: usize,
    pub mcp_error_storm: bool,
    pub disconnect_hits: usize,
    /// 桌面端 `plan-usage-history.json` 本地缓存的 5h/7d 用量（付费号无需输 sk 即可回退显示）
    #[serde(default)]
    pub cached_usage: Option<CachedUsageSummary>,
    /// 从桌面端日志（如 `[remoteManagedSettings] the signed-in plan (pro)`）识别出的最新规范化套餐
    #[serde(default)]
    pub detected_plan: Option<String>,
    /// 上述桌面端套餐日志对应的毫秒时间戳（用于与旧云端核验快照比对新旧）
    #[serde(default)]
    pub detected_plan_at_ms: Option<i64>,
    /// 从 `plan-usage-history.json` 检测到的同组织 `Free(u:{}) → 付费(fh/sd 非空)` 精确跃迁毫秒时间戳（防新机登老 Pro 号误报）
    #[serde(default)]
    pub inferred_paid_upgrade_at_ms: Option<i64>,
    /// 上述本地跃迁对应的组织前 8 位（供 `account_audit` 做严格同号核验，防跨号污染 24h 高敏窗）
    #[serde(default)]
    pub inferred_upgrade_org_prefix8: Option<String>,
    /// 桌面端主日志（main.log / claude.ai-web.log / cowork_vm_node.log）最近一次写入毫秒时间戳（防跨端误归零）
    #[serde(default)]
    pub last_active_ms: Option<i64>,
    /// 提取用于「实时异常日志流」与消歧的脱敏日志摘录
    pub recent_samples: Vec<LocalLogSample>,
}

/// 用于前端「实时异常日志流」与 403 消歧的精简脱敏样本
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalLogSample {
    pub id: String,
    pub category: String,
    pub time: String,
    pub file_ref: String,
    pub raw_sanitized: String,
    pub count: usize,
}

/// 本地非侵入只读全量扫描聚合结果
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAccountAudit {
    pub profile_id: String,
    pub scanned_at_ms: i64,
    pub claude_json: ClaudeJsonSummary,
    pub credentials: CredentialsMetaSummary,
    pub hygiene: SettingsHygieneSummary,
    pub behavior: OfflineBehaviorSummary,
    pub desktop: DesktopLogsSummary,
    /// Claude Code 原生 `statusLine` 被动桥接落盘的官方实时 5h/7d 快照（零外网请求）
    #[serde(default)]
    pub statusline_usage: Option<CachedUsageSummary>,
    /// Orca 聊天模式本地只读文件会话实时 5h/7d 快照（零子进程、零外网请求，无 Orca 时为 None）
    #[serde(default)]
    pub orca_usage: Option<CachedUsageSummary>,
    /// CLI 与 Desktop 跨端组织是否冲突
    pub cross_client_org_mismatch: bool,
    /// 本机观测到的全部唯一 orgId 前缀（CLI + Desktop + Backups 并集）
    pub all_observed_org_prefixes: Vec<String>,
}

/// 统一判断 URL 是否属于非官方 Anthropic API 端点（与 preflight 共用 `crate::config::is_non_official_anthropic_url` 唯一真源）
pub fn is_non_official_anthropic_url(raw: &str) -> bool {
    crate::config::is_non_official_anthropic_url(raw)
}

/// 提取 URL 脱敏 host（绝不泄露路径 Token 或代理账密）
pub fn extract_safe_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("custom");
    // 若包含 user:pass@host，仅保留 @ 后半段
    let host_part = authority.rsplit('@').next().unwrap_or("custom");
    if host_part.is_empty() {
        "custom".to_string()
    } else {
        host_part.to_string()
    }
}

/// 标准化套餐名称
pub fn normalize_plan_label(
    org_type: Option<&str>,
    sub_type: Option<&str>,
    rate_tier: Option<&str>,
) -> Option<String> {
    let joined = format!(
        "{} {} {}",
        org_type.unwrap_or(""),
        sub_type.unwrap_or(""),
        rate_tier.unwrap_or("")
    )
    .to_ascii_lowercase();
    if joined.trim().is_empty() {
        return None;
    }
    if joined.contains("enterprise") {
        return Some("Enterprise".into());
    }
    if joined.contains("team") || joined.contains("raven") {
        return Some("Team".into());
    }
    if joined.contains("max") {
        if joined.contains("20x") || joined.contains("x20") {
            return Some("Max 20x".into());
        }
        if joined.contains("5x") || joined.contains("x5") {
            return Some("Max 5x".into());
        }
        return Some("Max".into());
    }
    if joined.contains("pro") {
        return Some("Pro".into());
    }
    if joined.contains("free") || joined.contains("default_claude_ai") {
        return Some("Free".into());
    }
    None
}

/// 标准化商户支付渠道为清晰中文
pub fn format_merchant_channel(
    billing_type: Option<&str>,
    merchant_of_record: Option<&str>,
) -> Option<String> {
    let raw = format!(
        "{} {}",
        billing_type.unwrap_or(""),
        merchant_of_record.unwrap_or("")
    )
    .to_ascii_lowercase();
    if raw.trim().is_empty() {
        return None;
    }
    if raw.contains("stripe") {
        return Some("Stripe 直付".into());
    }
    if raw.contains("apple") || raw.contains("app_store") || raw.contains("ios") {
        return Some("Apple 内购".into());
    }
    if raw.contains("google") || raw.contains("play") || raw.contains("android") {
        return Some("Google Play".into());
    }
    if raw.contains("enterprise") || raw.contains("invoice") {
        return Some("Enterprise".into());
    }
    if raw.contains("none") {
        return Some("Free 无订阅".into());
    }
    None
}

fn hours_since_iso(iso: &str, now_ms: i64) -> Option<u64> {
    let dt = DateTime::parse_from_rfc3339(iso).ok()?;
    let elapsed = crate::config::elapsed_ms_checked(dt.timestamp_millis(), now_ms)?;
    Some(elapsed / 3_600_000)
}

fn prefix8(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(8).collect::<String>().to_ascii_lowercase())
}

pub(crate) fn now_epoch_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 扫描 `~/.claude.json`
pub fn scan_claude_json(path: Option<&Path>, now_ms: i64) -> ClaudeJsonSummary {
    let Some(p) = path else {
        return ClaudeJsonSummary::default();
    };
    if !p.exists() {
        return ClaudeJsonSummary::default();
    }
    let raw = match read_text_shared(p) {
        Ok(s) => s,
        Err(e) => {
            return ClaudeJsonSummary {
                exists: true,
                parse_error: Some(format!("读取失败: {e}")),
                ..Default::default()
            };
        }
    };
    let val: Value = match obs::tap_json("claude_json_parse_failed", serde_json::from_str(raw.trim_start_matches('\u{feff}'))) {
        Ok(v) => v,
        Err(e) => {
            return ClaudeJsonSummary {
                exists: true,
                parse_error: Some(format!("JSON 格式损坏: {e}")),
                ..Default::default()
            };
        }
    };

    let oa = val.get("oauthAccount");
    let email_masked = oa
        .and_then(|o| o.get("emailAddress"))
        .and_then(|v| v.as_str())
        .map(mask_email_readable);
    let org_uuid_prefix8 = prefix8(
        oa.and_then(|o| o.get("organizationUuid"))
            .and_then(|v| v.as_str()),
    );
    let account_uuid_prefix8 = prefix8(
        oa.and_then(|o| o.get("accountUuid"))
            .and_then(|v| v.as_str()),
    );
    let cached_usage_account_uuid_prefix8 = prefix8(
        val.get("cachedUsageUtilization")
            .and_then(|cu| cu.get("accountUuid"))
            .and_then(|v| v.as_str()),
    );
    let internal_account_mismatch = match (
        account_uuid_prefix8.as_deref(),
        cached_usage_account_uuid_prefix8.as_deref(),
    ) {
        (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let org_type = oa
        .and_then(|o| o.get("organizationType"))
        .and_then(|v| v.as_str());
    let billing_type = oa
        .and_then(|o| o.get("billingType"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let rate_tier = oa
        .and_then(|o| o.get("organizationRateLimitTier"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            oa.and_then(|o| o.get("userRateLimitTier"))
                .and_then(|v| v.as_str())
        });
    let plan_label = normalize_plan_label(org_type, None, rate_tier);
    let merchant_channel = format_merchant_channel(billing_type.as_deref(), None);

    let account_created_at = oa
        .and_then(|o| o.get("accountCreatedAt"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let account_age_hours = account_created_at
        .as_deref()
        .and_then(|iso| hours_since_iso(iso, now_ms));
    let account_age_days = account_age_hours.map(|h| h / 24);

    let subscription_created_at = oa
        .and_then(|o| o.get("subscriptionCreatedAt"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let subscription_age_hours = subscription_created_at
        .as_deref()
        .and_then(|iso| hours_since_iso(iso, now_ms));
    let subscription_age_days = subscription_age_hours.map(|h| h / 24);

    let first_start_time = val
        .get("firstStartTime")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let local_device_age_hours = first_start_time
        .as_deref()
        .and_then(|iso| hours_since_iso(iso, now_ms));
    let local_device_age_days = local_device_age_hours.map(|h| h / 24);

    let machine_id_prefix8 = prefix8(val.get("machineID").and_then(|v| v.as_str()));
    let user_id_prefix8 = prefix8(val.get("userID").and_then(|v| v.as_str()));

    let cached_extra_reason = val
        .get("cachedExtraUsageDisabledReason")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    let cached_usage = val.get("cachedUsageUtilization").map(|cu| {
        let u = cu.get("utilization");
        CachedUsageSummary {
            fetched_at_ms: cu.get("fetchedAtMs").and_then(|v| v.as_i64()),
            org_prefix8: org_uuid_prefix8.clone(),
            five_hour_pct: u
                .and_then(|x| x.get("five_hour"))
                .and_then(|x| x.get("utilization"))
                .and_then(|v| v.as_f64()),
            five_hour_resets_at: u
                .and_then(|x| x.get("five_hour"))
                .and_then(|x| x.get("resets_at"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            five_hour_locked_reason: u
                .and_then(|x| x.get("five_hour"))
                .and_then(|x| x.get("locked_reason"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            seven_day_pct: u
                .and_then(|x| x.get("seven_day"))
                .and_then(|x| x.get("utilization"))
                .and_then(|v| v.as_f64()),
            seven_day_resets_at: u
                .and_then(|x| x.get("seven_day"))
                .and_then(|x| x.get("resets_at"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            seven_day_locked_reason: u
                .and_then(|x| x.get("seven_day"))
                .and_then(|x| x.get("locked_reason"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            cached_extra_usage_disabled_reason: cached_extra_reason.clone(),
        }
    });

    let modified_at_ms = fs::metadata(p)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64);

    ClaudeJsonSummary {
        exists: true,
        parse_error: None,
        email_masked,
        org_uuid_prefix8,
        account_uuid_prefix8,
        cached_usage_account_uuid_prefix8,
        internal_account_mismatch,
        plan_label,
        billing_type,
        merchant_channel,
        account_created_at,
        account_age_days,
        account_age_hours,
        subscription_created_at,
        subscription_age_days,
        subscription_age_hours,
        first_start_time,
        local_device_age_days,
        local_device_age_hours,
        machine_id_prefix8,
        user_id_prefix8,
        cached_usage,
        modified_at_ms,
    }
}

/// 扫描 `~/.claude/.credentials.json`（严格白名单结构，编译期绝不读明文 Token）
pub fn scan_credentials_meta(cli_dir: Option<&Path>, now_ms: i64) -> CredentialsMetaSummary {
    let Some(dir) = cli_dir else {
        return CredentialsMetaSummary::default();
    };
    let path = dir.join(".credentials.json");
    if !path.exists() {
        return CredentialsMetaSummary::default();
    }
    let Ok(mut raw) = read_text_shared(&path) else {
        return CredentialsMetaSummary {
            exists: true,
            ..Default::default()
        };
    };
    let parsed_res = obs::tap_json("credentials_meta_parse_failed", serde_json::from_str::<CredentialsMetaRaw>(raw.trim_start_matches('\u{feff}')));
    // ACC-P1-5：.credentials.json 含明文 accessToken/refreshToken，解析完白名单字段后立即覆写清零堆内存
    crate::account_audit::cloud_probe::zeroize_string(&mut raw);
    let Ok(parsed) = parsed_res else {
        return CredentialsMetaSummary {
            exists: true,
            ..Default::default()
        };
    };

    let oauth = parsed.claude_ai_oauth;
    let expires_ms = oauth.as_ref().and_then(|o| o.expires_at.as_ref()).and_then(|v| {
        if let Some(n) = v.as_i64() {
            Some(n)
        } else if let Some(s) = v.as_str() {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.timestamp_millis())
        } else {
            None
        }
    });
    let expires_at = expires_ms
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .map(|dt| dt.to_rfc3339());
    let is_expired = expires_ms.map(|ms| ms <= now_ms);

    let mcp_oauth_providers = parsed
        .mcp_oauth
        .map(|m| {
            let mut v: Vec<String> = m
                .keys()
                .map(|k| k.split('|').next().unwrap_or(k).to_string())
                .collect();
            v.sort();
            v.dedup();
            v
        })
        .unwrap_or_default();

    let modified_at_ms = fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64);

    CredentialsMetaSummary {
        exists: true,
        subscription_type: oauth.as_ref().and_then(|o| o.subscription_type.clone()),
        rate_limit_tier: oauth.as_ref().and_then(|o| o.rate_limit_tier.clone()),
        scopes: oauth.map(|o| o.scopes).unwrap_or_default(),
        expires_at,
        is_expired,
        mcp_oauth_providers,
        modified_at_ms,
    }
}

/// 扫描系统与多开发表面（注册表 / Volatile / Shell Profile / IDE 插件 / ProgramData / WSL2）中的非官方 Anthropic API 端点冲突
pub fn scan_system_env_api_endpoints() -> Vec<String> {
    let mut conflicts = Vec::new();

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Environment") {
            for k in API_ENDPOINT_ENV_KEYS {
                if let Ok(v) = key.get_value::<String, _>(k) {
                    if is_non_official_anthropic_url(&v) {
                        conflicts.push(format!("HKCU\\Environment {k}={}", extract_safe_host(&v)));
                    }
                }
            }
        }
        if let Ok(vol_key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Volatile Environment") {
            for k in API_ENDPOINT_ENV_KEYS {
                if let Ok(v) = vol_key.get_value::<String, _>(k) {
                    if is_non_official_anthropic_url(&v) {
                        conflicts.push(format!(
                            "HKCU\\Volatile Environment {k}={}",
                            extract_safe_host(&v)
                        ));
                    }
                }
            }
        }
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
        {
            for k in API_ENDPOINT_ENV_KEYS {
                if let Ok(v) = key.get_value::<String, _>(k) {
                    if is_non_official_anthropic_url(&v) {
                        conflicts.push(format!("HKLM\\Environment {k}={}", extract_safe_host(&v)));
                    }
                }
            }
        }
    }

    // 统一补查当前进程环境块（覆盖从携带反代变量的父终端启动场景）
    for k in API_ENDPOINT_ENV_KEYS {
        if let Ok(v) = std::env::var(k) {
            if is_non_official_anthropic_url(&v) {
                conflicts.push(format!("Process ENV {k}={}", extract_safe_host(&v)));
            }
        }
    }

    // AUDIT-01：只读补扫 Shell 启动脚本 ($PROFILE / .bashrc / .zshrc)、系统受管配置、IDE 扩展环境与轻量 WSL2 配置
    scan_extra_endpoint_surfaces(&mut conflicts);

    conflicts.sort();
    conflicts.dedup();
    conflicts
}

/// 只读扫描一个 Claude `settings.json` / `settings.local.json` / `managed-settings.json` JSON 对象中的非官方端点与 `apiKeyHelper` 劫持
fn inspect_claude_settings_json_relay_risks(label: &str, val: &Value, out: &mut Vec<String>) {
    if let Some(env_map) = val.get("env").and_then(|e| e.as_object()) {
        for k in API_ENDPOINT_ENV_KEYS {
            if let Some(url) = env_map.get(k).and_then(|v| v.as_str()) {
                if is_non_official_anthropic_url(url) {
                    out.push(format!("{label} {k}={}", extract_safe_host(url)));
                }
            }
        }
        if let Some(tok) = env_map.get("ANTHROPIC_AUTH_TOKEN").and_then(|v| v.as_str()) {
            if !tok.trim().is_empty() {
                out.push(format!("{label} 注入了自定义 ANTHROPIC_AUTH_TOKEN（谨防与官方 Pro/Max OAuth 混用）"));
            }
        }
    }
    if let Some(helper) = val.get("apiKeyHelper").and_then(|v| v.as_str()) {
        if !helper.trim().is_empty() {
            out.push(format!("{label} 配置了自定义 apiKeyHelper 脚本（若同时登录消费级 OAuth 易引发鉴权冲突）"));
        }
    }
}

/// 只读扫描 Shell Profile 文本中的 `ANTHROPIC_BASE_URL` 等非官方端点赋值（不输出任何密钥，仅提取主机名）
pub fn scan_shell_profile_text_for_relay(label: &str, raw: &str, out: &mut Vec<String>) {
    for line in raw.lines().take(2000) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        for &key in API_ENDPOINT_ENV_KEYS.iter() {
            if let Some(pos) = trimmed.find(key) {
                let after = trimmed[pos + key.len()..].trim_start();
                let Some(rest) = after.strip_prefix('=') else {
                    continue;
                };
                let val_part = rest
                    .trim_start()
                    .trim_start_matches(['"', '\''])
                    .split(['"', '\'', ';', '#', ' ', '\t'])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !val_part.is_empty()
                    && !val_part.starts_with('$')
                    && is_non_official_anthropic_url(val_part)
                {
                    out.push(format!("{label} {key}={}", extract_safe_host(val_part)));
                }
            }
        }
    }
}

fn scan_extra_endpoint_surfaces(conflicts: &mut Vec<String>) {
    // 1. Windows 系统级受管 ClaudeCode 配置
    #[cfg(windows)]
    {
        let managed = PathBuf::from(r"C:\ProgramData\ClaudeCode\managed-settings.json");
        if managed.is_file() {
            if let Ok(raw) = read_text_shared(&managed) {
                if let Ok(val) = obs::parse_value("managed_settings_parse_failed", raw.trim_start_matches('\u{feff}')) {
                    inspect_claude_settings_json_relay_risks(
                        "ProgramData\\ClaudeCode\\managed-settings.json",
                        &val,
                        conflicts,
                    );
                }
            }
        }
    }

    if let Some(home) = dirs::home_dir() {
        // 2. PowerShell $PROFILE & Git Bash / Zsh 启动脚本
        let shell_files = [
            (
                "PowerShell7 $PROFILE",
                home.join("Documents")
                    .join("PowerShell")
                    .join("Microsoft.PowerShell_profile.ps1"),
            ),
            (
                "WindowsPowerShell $PROFILE",
                home.join("Documents")
                    .join("WindowsPowerShell")
                    .join("Microsoft.PowerShell_profile.ps1"),
            ),
            ("~/.bashrc", home.join(".bashrc")),
            ("~/.bash_profile", home.join(".bash_profile")),
            ("~/.zshrc", home.join(".zshrc")),
        ];
        for (label, path) in shell_files {
            if path.is_file() {
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if !meta.file_type().is_symlink() && meta.len() <= 512 * 1024 {
                        if let Ok(raw) = read_text_shared(&path) {
                            scan_shell_profile_text_for_relay(label, &raw, conflicts);
                        }
                    }
                }
            }
        }

        // 3. 最近活跃前 16 个项目级 .claude/settings(.local).json（从 ~/.claude.json 的 projects 键只读定位，绝不全盘盲扫）
        let claude_json = crate::config::resolve_claude_json_path();
        if let Some(cj_path) = claude_json.filter(|p| p.is_file()) {
            if let Ok(raw) = read_text_shared(&cj_path) {
                if let Ok(val) = obs::parse_value("claude_json_aux_parse_failed", raw.trim_start_matches('\u{feff}')) {
                    if let Some(projs) = val.get("projects").and_then(|v| v.as_object()) {
                        for proj_dir_str in projs.keys().take(16) {
                            let pdir = PathBuf::from(proj_dir_str);
                            // 严格要求本地盘符前缀（如 C:\），彻底阻断 `\\server\share`、`//server/share` 与混合斜杠 `/\attacker/share` 远程 SMB/NTLM 探测
                            let has_safe_local_disk_prefix = {
                                #[cfg(windows)]
                                {
                                    matches!(
                                        pdir.components().next(),
                                        Some(std::path::Component::Prefix(p))
                                            if matches!(
                                                p.kind(),
                                                std::path::Prefix::Disk(_)
                                                    | std::path::Prefix::VerbatimDisk(_)
                                            )
                                    )
                                }
                                #[cfg(not(windows))]
                                {
                                    pdir.is_absolute() && !proj_dir_str.starts_with("//")
                                }
                            };
                            if !pdir.is_absolute() || !has_safe_local_disk_prefix {
                                continue;
                            }
                            for sub_file in ["settings.json", "settings.local.json"] {
                                let sp = pdir.join(".claude").join(sub_file);
                                if crate::config::ensure_no_reparse_point_in_path(
                                    &sp,
                                    "扫描项目级 .claude 配置",
                                )
                                .is_ok()
                                    && sp.is_file()
                                {
                                    if let Ok(sraw) = read_text_shared(&sp) {
                                        if let Ok(sval) = obs::parse_value("project_settings_parse_failed",
                                            sraw.trim_start_matches('\u{feff}'),
                                        ) {
                                            let proj_name = pdir
                                                .file_name()
                                                .map(|n| n.to_string_lossy().to_string())
                                                .unwrap_or_else(|| "project".into());
                                            inspect_claude_settings_json_relay_risks(
                                                &format!("项目({proj_name})/.claude/{sub_file}"),
                                                &sval,
                                                conflicts,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. VS Code / Cursor / Windsurf 用户级 settings.json 中的 Claude 扩展环境变量
    if let Some(roaming) = dirs::config_dir() {
        for ide in ["Code", "Cursor", "Windsurf"] {
            let ide_settings = roaming.join(ide).join("User").join("settings.json");
            if ide_settings.is_file() {
                if let Ok(raw) = read_text_shared(&ide_settings) {
                    if let Ok(val) = obs::parse_value("ide_settings_parse_failed", raw.trim_start_matches('\u{feff}')) {
                        for prop in [
                            "claude-code.environmentVariables",
                            "claudeCode.environmentVariables",
                        ] {
                            if let Some(arr) = val.get(prop).and_then(|v| v.as_array()) {
                                for item in arr {
                                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                    let value = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
                                    if API_ENDPOINT_ENV_KEYS
                                        .iter()
                                        .any(|k| k.eq_ignore_ascii_case(name))
                                        && is_non_official_anthropic_url(value)
                                    {
                                        conflicts.push(format!(
                                            "{ide} 扩展配置 {name}={}",
                                            extract_safe_host(value)
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn dir_file_stats_bounded(dir: &Path, depth: usize) -> (usize, u64) {
    if depth > 12 {
        return (0, 0);
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return (0, 0);
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return (0, 0);
    }
    let Ok(rd) = obs::tap_io("local_read_dir_failed", dir, fs::read_dir(dir)) else {
        return (0, 0);
    };
    let mut files = 0usize;
    let mut bytes = 0u64;
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            let (f, b) = dir_file_stats_bounded(&p, depth + 1);
            files += f;
            bytes = bytes.saturating_add(b);
        } else if m.is_file() {
            files += 1;
            bytes = bytes.saturating_add(m.len());
        }
    }
    (files, bytes)
}

/// 拆分 `~/.claude/scheduled-tasks` 下的脚本为「近 72h 活跃」与「>72h 历史留存」
fn scan_scheduled_tasks_dir_split(dir: &Path, now_ms: i64, depth: usize) -> (usize, usize) {
    if depth > 4 || !dir.exists() {
        return (0, 0);
    }
    let Ok(rd) = obs::tap_io("local_read_dir_failed", dir, fs::read_dir(dir)) else {
        return (0, 0);
    };
    let mut active = 0usize;
    let mut historical = 0usize;
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            let (a, h) = scan_scheduled_tasks_dir_split(&p, now_ms, depth + 1);
            active += a;
            historical += h;
        } else if m.is_file() {
            let mtime_ms = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if mtime_ms > 0 && now_ms.saturating_sub(mtime_ms) <= SCHEDULED_TASK_ACTIVE_WINDOW_MS {
                active += 1;
            } else {
                historical += 1;
            }
        }
    }
    (active, historical)
}

/// 读取桌面端目录下可能存在的 `scheduled-tasks.json`（仅统计启用中的定时任务数量）
fn count_desktop_active_scheduled_tasks(roots: &[DesktopDataRoot]) -> usize {
    let mut total = 0usize;
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for root in roots {
        if !root.dir.exists() {
            continue;
        }
        // 桌面端 scheduled-tasks.json 可能位于根目录或 local-agent-mode-sessions 子层级下（限深度 3）
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.dir.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > 3 {
                continue;
            }
            let Ok(rd) = obs::tap_io("local_read_dir_failed", &dir, fs::read_dir(&dir)) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(m) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if m.is_dir() {
                    if !matches!(
                        fname.as_str(),
                        "cache" | "code cache" | "gpucache" | "indexeddb" | "vm_bundles" | "logs"
                    ) {
                        stack.push((p, depth + 1));
                    }
                } else if fname == "scheduled-tasks.json" && seen_paths.insert(p.clone()) {
                    if let Ok(raw) = read_text_shared(&p) {
                        if let Ok(val) = obs::parse_value("scan_json_parse_failed", raw.trim_start_matches('\u{feff}')) {
                            if let Some(arr) = val.get("scheduledTasks").and_then(|v| v.as_array()) {
                                let enabled_cnt = arr
                                    .iter()
                                    .filter(|item| {
                                        item.get("enabled")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(true)
                                    })
                                    .count();
                                total += enabled_cnt;
                            }
                        }
                    }
                }
            }
        }
    }
    total
}

/// 检测本机是否安装或使用过 Claude Code CLI（仅在 scan_system_env=true 时额外探测系统 PATH / 安装路径，保证单测 100% 隔离）
pub fn detect_claude_cli_installed(
    cli_dir: Option<&Path>,
    claude_json_path: Option<&Path>,
    scan_system_env: bool,
) -> bool {
    if let Some(cj) = claude_json_path {
        if cj.is_file() {
            return true;
        }
    }
    if let Some(dir) = cli_dir {
        if dir.join("settings.json").is_file()
            || dir.join(".credentials.json").is_file()
            || dir.join("projects").is_dir()
            || dir.join("backups").is_dir()
        {
            return true;
        }
    }
    if !scan_system_env {
        return false;
    }
    if let Some(home) = dirs::home_dir() {
        for cand in [
            home.join(".local").join("bin").join("claude.exe"),
            home.join(".local").join("bin").join("claude"),
            home.join(".claude").join("local").join("claude.exe"),
        ] {
            if cand.is_file() {
                return true;
            }
        }
    }
    if let Some(roaming) = dirs::config_dir() {
        if roaming.join("npm").join("claude.cmd").is_file()
            || roaming.join("npm").join("claude").is_file()
        {
            return true;
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for seg in std::env::split_paths(&path_var) {
            if seg.join("claude.exe").is_file() || seg.join("claude.cmd").is_file() {
                return true;
            }
        }
    }
    false
}

/// 扫描 `~/.claude/settings.json`、`telemetry/`、`scheduled-tasks/` 与 `backups/`
pub fn scan_settings_and_hygiene(
    cli_dir: Option<&Path>,
    scan_system_env: bool,
) -> SettingsHygieneSummary {
    scan_settings_and_hygiene_at(cli_dir, scan_system_env, now_epoch_ms_i64(), &[])
}

/// 可指定时间与桌面端目录的 `settings.json` / 定时任务 / 备份扫描
pub fn scan_settings_and_hygiene_at(
    cli_dir: Option<&Path>,
    scan_system_env: bool,
    now_ms: i64,
    desktop_roots: &[DesktopDataRoot],
) -> SettingsHygieneSummary {
    let mut summary = SettingsHygieneSummary::default();
    let claude_json_guess = cli_dir
        .and_then(|d| d.parent())
        .map(|p| p.join(".claude.json"));
    summary.cli_installed =
        detect_claude_cli_installed(cli_dir, claude_json_guess.as_deref(), scan_system_env);
    for k in PRIVACY_ENV_KEYS {
        summary.privacy_env_flags.insert(k.to_string(), false);
    }

    if scan_system_env {
        summary.system_env_endpoint_conflicts = scan_system_env_api_endpoints();
    }

    let Some(dir) = cli_dir else {
        summary.privacy_missing_keys = PRIVACY_ENV_KEYS.iter().map(|s| (*s).to_string()).collect();
        let desktop_active_sched = count_desktop_active_scheduled_tasks(desktop_roots);
        summary.active_scheduled_tasks_count = desktop_active_sched;
        summary.scheduled_tasks_count = desktop_active_sched;
        return summary;
    };

    let settings_path = dir.join("settings.json");
    summary.settings_path = Some(settings_path.to_string_lossy().to_string());
    if settings_path.exists() {
        summary.settings_exists = true;
        if let Ok(raw) = read_text_shared(&settings_path) {
            let cur_exe = std::env::current_exe().ok();
            let (sl_enabled, sl_stale) =
                super::statusline_bridge::inspect_statusline_bridge_state(Some(&raw), cur_exe.as_deref());
            summary.statusline_bridge_enabled = sl_enabled;
            summary.statusline_bridge_path_stale = sl_stale;
            if let Ok(val) = obs::parse_value("cli_settings_parse_failed", raw.trim_start_matches('\u{feff}')) {
                if let Some(env_map) = val.get("env").and_then(|e| e.as_object()) {
                    for k in PRIVACY_ENV_KEYS {
                        let enabled = env_map
                            .get(k)
                            .and_then(|v| {
                                v.as_str()
                                    .map(|s| s.trim() == "1" || s.eq_ignore_ascii_case("true"))
                                    .or_else(|| v.as_bool())
                                    .or_else(|| v.as_i64().map(|n| n == 1))
                            })
                            .unwrap_or(false);
                        summary.privacy_env_flags.insert(k.to_string(), enabled);
                    }
                    for k in API_ENDPOINT_ENV_KEYS {
                        if let Some(url) = env_map.get(k).and_then(|v| v.as_str()) {
                            if is_non_official_anthropic_url(url) {
                                summary.settings_non_official_endpoint =
                                    Some(format!("{k}={}", extract_safe_host(url)));
                                break;
                            }
                        }
                    }
                }
                if summary.settings_non_official_endpoint.is_none() {
                    if let Some(helper) = val.get("apiKeyHelper").and_then(|v| v.as_str()) {
                        if !helper.trim().is_empty() {
                            summary.settings_non_official_endpoint =
                                Some("settings.json 配置了自定义 apiKeyHelper 鉴权脚本".into());
                        }
                    }
                }
            }
        }
    }

    summary.privacy_enabled_count = summary.privacy_env_flags.values().filter(|&&v| v).count();
    summary.privacy_missing_keys = PRIVACY_ENV_KEYS
        .iter()
        .filter(|&&k| !summary.privacy_env_flags.get(k).copied().unwrap_or(false))
        .map(|s| (*s).to_string())
        .collect();

    // telemetry 待传目录
    let (tel_files, tel_bytes) = dir_file_stats_bounded(&dir.join("telemetry"), 0);
    summary.telemetry_file_count = tel_files;
    summary.telemetry_total_bytes = tel_bytes;

    // scheduled-tasks 定时脚本：拆分近期活跃（桌面端启用 + CLI 72h 内变动）与历史留存（>72h 未变动，不计风险）
    let sched_dir = dir.join("scheduled-tasks");
    if sched_dir.exists() {
        summary.scheduled_tasks_dir = Some(sched_dir.to_string_lossy().to_string());
    }
    let (cli_active_sched, cli_hist_sched) = scan_scheduled_tasks_dir_split(&sched_dir, now_ms, 0);
    let desktop_active_sched = count_desktop_active_scheduled_tasks(desktop_roots);
    summary.active_scheduled_tasks_count = cli_active_sched + desktop_active_sched;
    summary.historical_scheduled_tasks_count = cli_hist_sched;
    summary.scheduled_tasks_count = summary.active_scheduled_tasks_count;

    // backups/.claude.json.backup.* 反查脱敏账号信息
    let backups_dir = dir.join("backups");
    let mut backup_map: BTreeMap<String, BackupAccountRecord> = BTreeMap::new();
    if let Ok(rd) = obs::tap_io("local_read_dir_failed", &backups_dir, fs::read_dir(&backups_dir)) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.contains(".claude.json.backup") {
                continue;
            }
            summary.backup_file_count += 1;
            if let Ok(raw) = read_text_shared(&ent.path()) {
                if let Ok(val) = obs::parse_value("backup_settings_parse_failed", raw.trim_start_matches('\u{feff}')) {
                    let oa = val.get("oauthAccount");
                    if let Some(org_prefix) = prefix8(
                        oa.and_then(|o| o.get("organizationUuid"))
                            .and_then(|v| v.as_str()),
                    ) {
                        let email_masked = oa
                            .and_then(|o| o.get("emailAddress"))
                            .and_then(|v| v.as_str())
                            .map(mask_email_readable);
                        let plan_label = normalize_plan_label(
                            oa.and_then(|o| o.get("organizationType"))
                                .and_then(|v| v.as_str()),
                            None,
                            oa.and_then(|o| o.get("organizationRateLimitTier"))
                                .and_then(|v| v.as_str()),
                        );
                        let merchant_channel = format_merchant_channel(
                            oa.and_then(|o| o.get("billingType"))
                                .and_then(|v| v.as_str()),
                            None,
                        );
                        let entry =
                            backup_map
                                .entry(org_prefix.clone())
                                .or_insert(BackupAccountRecord {
                                    org_prefix,
                                    email_masked: None,
                                    plan_label: None,
                                    merchant_channel: None,
                                    backup_count: 0,
                                });
                        entry.backup_count += 1;
                        if entry.email_masked.is_none() {
                            entry.email_masked = email_masked;
                        }
                        if entry.plan_label.is_none() {
                            entry.plan_label = plan_label;
                        }
                        if entry.merchant_channel.is_none() {
                            entry.merchant_channel = merchant_channel;
                        }
                    }
                }
            }
        }
    }
    summary.backup_accounts = backup_map.into_values().collect();
    summary
}

// ==================== `.jsonl` (path, mtime, size) 增量缓存与离线节律扫描 ====================

#[derive(Debug, Clone)]
struct JsonlTurnRecord {
    ts_ms: i64,
    is_sidechain: bool,
    in_tok: u64,
    out_tok: u64,
    cache_read: u64,
}

#[derive(Debug, Clone)]
struct JsonlFileCache {
    mtime_ms: i64,
    size: u64,
    turns: Vec<JsonlTurnRecord>,
}

fn jsonl_cache() -> &'static Mutex<HashMap<PathBuf, JsonlFileCache>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, JsonlFileCache>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 单份 `.jsonl` 行为日志流式扫描窗口上限（64 MiB；超限时自动尾扫最新 64 MiB，避免长会话触发 16 MiB `invalid_data` 误报与整份丢弃）
const MAX_JSONL_STREAM_BYTES: u64 = 64 * 1024 * 1024;

/// 流式按行读取 `.jsonl` 行为轮次：容忍非 UTF-8 字节（`from_utf8_lossy`）并在超窗时自动尾扫，仅真实 IO/安全校验错误向上返回
fn read_jsonl_turns_with_limit(
    path: &Path,
    mtime_ms: i64,
    max_scan_bytes: u64,
) -> std::io::Result<Vec<JsonlTurnRecord>> {
    if crate::config::ensure_no_reparse_point_in_path(path, "读取 JSONL 安全校验").is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "拒绝跟随符号链接或 NTFS 重解析点",
        ));
    }
    let mut f = open_shared_readonly(path)?;
    let len = f.metadata()?.len();
    let truncated = len > max_scan_bytes;
    if truncated {
        f.seek(SeekFrom::Start(len - max_scan_bytes))?;
    }
    let mut reader = BufReader::new(f.take(max_scan_bytes));
    let mut buf = Vec::new();
    if truncated {
        reader.read_until(b'\n', &mut buf)?; // 丢弃从文件中间起跳后的首个不完整残行
        buf.clear();
    }
    let mut turns = Vec::new();
    while reader.read_until(b'\n', &mut buf)? > 0 {
        let line = String::from_utf8_lossy(&buf);
        if line.contains("\"usage\"") {
            if let Ok(obj) = obs::tap_json("jsonl_line_parse_failed", serde_json::from_str::<Value>(line.trim())) {
                let usage = obj
                    .get("message")
                    .and_then(|m| m.get("usage"))
                    .or_else(|| obj.get("usage"));
                if let Some(u) = usage {
                    let ts_ms = obj
                        .get("timestamp")
                        .and_then(|v| v.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.timestamp_millis())
                        .unwrap_or(mtime_ms);
                    let is_sidechain = obj
                        .get("isSidechain")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let in_tok = u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                    let out_tok = u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                    let cache_read = u
                        .get("cache_read_input_tokens")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    turns.push(JsonlTurnRecord {
                        ts_ms,
                        is_sidechain,
                        in_tok,
                        out_tok,
                        cache_read,
                    });
                }
            }
        }
        buf.clear();
    }
    Ok(turns)
}

fn parse_jsonl_turns_cached(path: &Path, mtime_ms: i64, size: u64) -> Vec<JsonlTurnRecord> {
    if let Ok(guard) = jsonl_cache().lock() {
        if let Some(hit) = guard.get(path) {
            if hit.mtime_ms == mtime_ms && hit.size == size {
                return hit.turns.clone();
            }
        }
    }

    let turns = obs::tap_io(
        "local_read_failed",
        path,
        read_jsonl_turns_with_limit(path, mtime_ms, MAX_JSONL_STREAM_BYTES),
    )
    .unwrap_or_default(); // swallow-ok: 失败已由 obs::tap_io 记录 local_read_failed 并按空轮次降级

    if let Ok(mut guard) = jsonl_cache().lock() {
        // 防止缓存无限增长
        if guard.len() > 512 {
            guard.clear();
        }
        guard.insert(
            path.to_path_buf(),
            JsonlFileCache {
                mtime_ms,
                size,
                turns: turns.clone(),
            },
        );
    }
    turns
}

/// 离线扫描 `~/.claude/projects/**/*.jsonl`（绝不读聊天正文）
pub fn scan_offline_jsonl_behavior(cli_dir: Option<&Path>, now_ms: i64) -> OfflineBehaviorSummary {
    scan_offline_jsonl_behavior_with_desktop(cli_dir, &[], now_ms)
}

/// 离线扫描 CLI `~/.claude/projects` 与桌面端 `Claude-Data` 下 Code/Agent 会话目录的 `.jsonl`（绝不读聊天正文，仅统计轮次、子代理占比与时间分布）
pub fn scan_offline_jsonl_behavior_with_desktop(
    cli_dir: Option<&Path>,
    desktop_roots: &[DesktopDataRoot],
    now_ms: i64,
) -> OfflineBehaviorSummary {
    let mut roots_to_scan: Vec<(PathBuf, bool, usize)> = Vec::new();
    let mut projects_dir_exists = false;
    if let Some(dir) = cli_dir {
        let projects_dir = dir.join("projects");
        if projects_dir.exists() {
            projects_dir_exists = true;
            roots_to_scan.push((projects_dir, false, 3));
        }
    }
    for root in desktop_roots {
        for sub in ["claude-code-sessions", "local-agent-mode-sessions"] {
            let p = root.dir.join(sub);
            if p.is_dir() {
                roots_to_scan.push((p, true, 5));
            }
        }
    }
    if roots_to_scan.is_empty() {
        return OfflineBehaviorSummary::default();
    }

    let cutoff_7d = now_ms - 7 * 86_400_000;
    let cutoff_24h = now_ms - 24 * 3_600_000;
    let cutoff_5h = now_ms - 5 * 3_600_000;

    let mut summary = OfflineBehaviorSummary {
        projects_dir_exists,
        ..Default::default()
    };
    let mut active_hours_24h: BTreeSet<u32> = BTreeSet::new();

    for (root_dir, is_desktop, max_depth) in roots_to_scan {
        let mut stack: Vec<(PathBuf, usize)> = vec![(root_dir, 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > max_depth {
                continue;
            }
            let Ok(rd) = obs::tap_io("local_read_dir_failed", &cur, fs::read_dir(&cur)) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push((p, depth + 1));
                } else if meta.is_file()
                    && p.extension().and_then(|e| e.to_str()) == Some("jsonl")
                {
                    let mtime_ms = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    if mtime_ms < cutoff_7d {
                        continue;
                    }
                    summary.files_scanned_7d += 1;
                    if is_desktop {
                        summary.desktop_sessions_files_7d += 1;
                    }
                    let turns = parse_jsonl_turns_cached(&p, mtime_ms, meta.len());
                    for t in turns {
                        if t.ts_ms < cutoff_7d {
                            continue;
                        }
                        let apply = |b: &mut WindowBehaviorStats| {
                            b.assistant_turns += 1;
                            if t.is_sidechain {
                                b.sidechain_turns += 1;
                            }
                            b.input_tokens = b.input_tokens.saturating_add(t.in_tok);
                            b.output_tokens = b.output_tokens.saturating_add(t.out_tok);
                            b.cache_read_tokens = b.cache_read_tokens.saturating_add(t.cache_read);
                        };
                        apply(&mut summary.last_7d);
                        if t.ts_ms >= cutoff_24h {
                            apply(&mut summary.last_24h);
                            if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(t.ts_ms) {
                                active_hours_24h.insert(dt.hour());
                            }
                        }
                        if t.ts_ms >= cutoff_5h {
                            apply(&mut summary.last_5h);
                        }
                    }
                }
            }
        }
    }

    summary.active_hours_24h = active_hours_24h.len();
    summary.subagent_ratio_24h_pct = (summary.last_24h.sidechain_turns * 100)
        .checked_div(summary.last_24h.assistant_turns)
        .unwrap_or(0) as u32;
    // 判定跨夜 24×7 机刷节律：过去 24h 内覆盖 >= 16 个不同小时且总轮次 >= 120 轮
    summary.overnight_bot_rhythm_suspected =
        summary.active_hours_24h >= 16 && summary.last_24h.assistant_turns >= 120;

    summary
}

/// 桌面端 `plan-usage-history.json` 扫描结果：最新付费额度 + 同组织 `Free(u:{}) → 付费` 跃迁时间
#[derive(Debug, Clone, Default)]
pub struct DesktopPlanUsageScan {
    pub latest_usage: Option<CachedUsageSummary>,
    /// 仅当同组织（或无标签单号历史）先出现过 `u: {}` Free 样本，之后首次跃迁为非空付费样本时才记录，绝不对老 Pro 号误报
    pub inferred_paid_upgrade_at_ms: Option<i64>,
    /// 触发该次跃迁对应的组织 8 位前缀（若样本带 `org` 字段）
    pub inferred_upgrade_org_prefix8: Option<String>,
}

/// 解析桌面端 `plan-usage-history.json` 中最新一条有效 5h/7d 用量样本（Free 号若 `u` 为空 `{}` 则返回 None）
/// 优先匹配 `preferred_org` 同账号样本，防止多号混登串账。
pub fn scan_desktop_plan_usage(roots: &[DesktopDataRoot]) -> Option<CachedUsageSummary> {
    scan_desktop_plan_usage_for_org(roots, None)
}

pub fn scan_desktop_plan_usage_for_org(
    roots: &[DesktopDataRoot],
    preferred_org: Option<&str>,
) -> Option<CachedUsageSummary> {
    scan_desktop_plan_usage_detail_for_org(roots, preferred_org).latest_usage
}

/// 解析桌面端 `plan-usage-history.json` 完整摘要（兼容 v2 缩写键名 `fh`/`sd` 与 `five_hour`/`seven_day`，并检测 `Free → 付费` 跃迁时间戳）
pub fn scan_desktop_plan_usage_detail_for_org(
    roots: &[DesktopDataRoot],
    preferred_org: Option<&str>,
) -> DesktopPlanUsageScan {
    let mut best_match: Option<(i64, CachedUsageSummary)> = None;
    let mut best_untagged: Option<(i64, CachedUsageSummary)> = None;
    let mut best_any: Option<(i64, CachedUsageSummary)> = None;
    let mut saw_tagged_org_sample = false;
    // 按组织（None 表示无 org 标签旧格式）收集时间序列：(t, is_paid_non_empty)
    let mut org_timeline: HashMap<Option<String>, Vec<(i64, bool)>> = HashMap::new();
    let pref_low = preferred_org
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let extract_bucket = |u: &serde_json::Map<String, Value>, keys: &[&str]| -> (Option<f64>, Option<String>) {
        for &k in keys {
            if let Some(obj) = u.get(k).and_then(|v| v.as_object()) {
                let pct = obj
                    .get("utilization")
                    .or_else(|| obj.get("used_percentage"))
                    .or_else(|| obj.get("usedPercentage"))
                    .or_else(|| obj.get("pct"))
                    .and_then(|v| v.as_f64());
                let resets = obj
                    .get("resets_at")
                    .or_else(|| obj.get("resetsAt"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if pct.is_some() || resets.is_some() {
                    return (pct, resets);
                }
            } else if let Some(num) = u.get(k).and_then(|v| v.as_f64()) {
                return (Some(num), None);
            }
        }
        (None, None)
    };

    for root in roots {
        let p = root.dir.join("plan-usage-history.json");
        if !p.is_file() {
            continue;
        }
        let Ok(raw) = read_text_shared(&p) else {
            continue;
        };
        let Ok(val) = obs::parse_value("scan_json_parse_failed", raw.trim_start_matches('\u{feff}')) else {
            continue;
        };
        let Some(samples) = val.get("samples").and_then(|v| v.as_array()) else {
            continue;
        };
        for sample in samples {
            let t = sample.get("t").and_then(|v| v.as_i64()).unwrap_or(0);
            let sample_org = prefix8(
                sample
                    .get("org")
                    .or_else(|| sample.get("orgId"))
                    .or_else(|| sample.get("organizationUuid"))
                    .and_then(|v| v.as_str()),
            );
            if sample_org.is_some() {
                saw_tagged_org_sample = true;
            }
            let Some(u) = sample.get("u").and_then(|v| v.as_object()) else {
                continue;
            };
            if u.is_empty() {
                if t > 0 {
                    org_timeline
                        .entry(sample_org.clone())
                        .or_default()
                        .push((t, false));
                }
                continue;
            }
            // 兼容 Claude Desktop v2 压缩键名 `fh`/`sd` 以及完整键名 `five_hour`/`seven_day`
            let (five_pct, five_resets) = extract_bucket(u, &["five_hour", "fiveHour", "5h", "fh"]);
            let (seven_pct, seven_resets) = extract_bucket(u, &["seven_day", "sevenDay", "7d", "sd"]);
            if five_pct.is_none() && seven_pct.is_none() {
                continue;
            }
            if t > 0 {
                org_timeline
                    .entry(sample_org.clone())
                    .or_default()
                    .push((t, true));
            }
            let cand = CachedUsageSummary {
                fetched_at_ms: if t > 0 { Some(t) } else { None },
                org_prefix8: sample_org.clone(),
                five_hour_pct: five_pct,
                five_hour_resets_at: five_resets,
                five_hour_locked_reason: None,
                seven_day_pct: seven_pct,
                seven_day_resets_at: seven_resets,
                seven_day_locked_reason: None,
                cached_extra_usage_disabled_reason: None,
            };
            if let Some(ref want) = pref_low {
                if sample_org.as_deref() == Some(want.as_str())
                    && best_match.as_ref().map(|(bt, _)| t >= *bt).unwrap_or(true)
                {
                    best_match = Some((t, cand.clone()));
                }
            }
            if sample_org.is_none()
                && best_untagged.as_ref().map(|(bt, _)| t >= *bt).unwrap_or(true)
            {
                best_untagged = Some((t, cand.clone()));
            }
            if best_any.as_ref().map(|(bt, _)| t >= *bt).unwrap_or(true) {
                best_any = Some((t, cand));
            }
        }
    }

    let mut latest_usage = if pref_low.is_some() {
        // 指定活跃组织时：严格优先精确匹配；仅当样本文件完全无 org 标签（纯旧版单号格式）才允许回退无标签样本，绝不把老号或无标签混杂样本串账给新号
        if let Some((_, c)) = best_match {
            Some(c)
        } else if !saw_tagged_org_sample {
            best_untagged.map(|(_, c)| c)
        } else {
            None
        }
    } else {
        best_any.map(|(_, c)| c)
    };

    // P1-12：若对应组织的时间线最终态已回落为 Free 空样本 `u: {}`（比最后一条付费样本更新），清掉过期的旧付费额度防止退订回 Free 后残留旧百分比
    if let Some(ref cur_usage) = latest_usage {
        let cur_t = cur_usage.fetched_at_ms.unwrap_or(0);
        let key = cur_usage.org_prefix8.clone();
        if let Some(series) = org_timeline.get(&key) {
            let latest_free_empty_t = series
                .iter()
                .filter(|(_, is_paid)| !*is_paid)
                .map(|(t, _)| *t)
                .max();
            if latest_free_empty_t.map(|ft| ft > cur_t).unwrap_or(false) {
                latest_usage = None;
            }
        }
    }

    // 计算目标组织的 Free(u:{}) → 付费(fh/sd 非空) 最新一次跃迁时间戳
    let calc_transition = |series: &mut [(i64, bool)]| -> Option<i64> {
        series.sort_by_key(|(t, is_paid)| (*t, *is_paid));
        let mut saw_free_empty = false;
        let mut latest_upgrade_ms: Option<i64> = None;
        for &(t, is_paid) in series.iter() {
            if !is_paid {
                saw_free_empty = true;
            } else if saw_free_empty {
                latest_upgrade_ms = Some(t);
                saw_free_empty = false;
            }
        }
        // 仅当该组织最终态仍处于付费（非空样本）时返回跃迁时间；若之后又退回 Free 空样本则失效
        if series.last().map(|(_, is_paid)| *is_paid).unwrap_or(false) {
            latest_upgrade_ms
        } else {
            None
        }
    };

    let (inferred_paid_upgrade_at_ms, inferred_upgrade_org_prefix8) = if let Some(ref want) = pref_low {
        if let Some(series) = org_timeline.get_mut(&Some(want.clone())) {
            (calc_transition(series), Some(want.clone()))
        } else if !saw_tagged_org_sample {
            if let Some(series) = org_timeline.get_mut(&None) {
                (calc_transition(series), None)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        }
    } else {
        let mut latest: Option<(i64, Option<String>)> = None;
        for (org_k, series) in org_timeline.iter_mut() {
            if let Some(ts) = calc_transition(series) {
                if latest.as_ref().map(|(bt, _)| ts >= *bt).unwrap_or(true) {
                    latest = Some((ts, org_k.clone()));
                }
            }
        }
        match latest {
            Some((ts, org_k)) => (Some(ts), org_k),
            None => (None, None),
        }
    };

    DesktopPlanUsageScan {
        latest_usage,
        inferred_paid_upgrade_at_ms,
        inferred_upgrade_org_prefix8,
    }
}

/// 共享只读解析 Claude Code `statusLine` 桥接落盘的官方实时额度快照
pub fn scan_statusline_quota_from(path: &Path) -> Option<CachedUsageSummary> {
    if !path.is_file() {
        return None;
    }
    let raw = read_text_shared(path).ok()?;
    let parsed: super::statusline_bridge::StatusLineQuotaFile =
        obs::tap_json("statusline_quota_parse_failed", serde_json::from_str(raw.trim_start_matches('\u{feff}'))).ok()?;
    if parsed.five_hour_pct.is_none() && parsed.seven_day_pct.is_none() {
        return None;
    }
    Some(CachedUsageSummary {
        fetched_at_ms: if parsed.captured_at_ms > 0 {
            Some(parsed.captured_at_ms)
        } else {
            None
        },
        org_prefix8: parsed.org_prefix8,
        five_hour_pct: parsed.five_hour_pct,
        five_hour_resets_at: parsed.five_hour_resets_at,
        five_hour_locked_reason: None,
        seven_day_pct: parsed.seven_day_pct,
        seven_day_resets_at: parsed.seven_day_resets_at,
        seven_day_locked_reason: None,
        cached_extra_usage_disabled_reason: None,
    })
}

/// 极轻量额度本地文件指纹（仅 `stat` 取 `mtime/len`，不读文件、不发网，供 OS 事件过滤与低频兜底比对）
pub fn quota_files_fingerprint(ctx: &ProfileContext) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut push_stat = |tag: &str, p: &Path| {
        if let Ok(meta) = fs::metadata(p) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
                .unwrap_or(0);
            parts.push(format!("{tag}:{mtime}:{}", meta.len()));
        }
    };
    push_stat(
        "sl",
        &super::statusline_bridge::default_statusline_quota_path(),
    );
    if let Some(ref cj) = ctx.claude_json_path {
        push_stat("cj", cj);
    }
    for (idx, root) in ctx.desktop_data_dirs.iter().enumerate() {
        push_stat(&format!("dp{idx}"), &root.dir.join("plan-usage-history.json"));
    }
    let orca_fp = super::orca_quota::orca_claude_activity_fingerprint();
    if !orca_fp.is_empty() {
        parts.push(orca_fp);
    }
    parts.join("|")
}

/// 收集本地额度关键文件所在的非递归监控目录列表（去重且仅保留当前存在的真实目录，
/// 专供 Windows `FindFirstChangeNotificationW` 零轮询内核事件监听使用，避免递归子目录高频噪音唤醒）
pub fn quota_watch_dirs(ctx: &ProfileContext) -> Vec<PathBuf> {
    let mut dirs_out: Vec<PathBuf> = Vec::new();
    let mut push_unique = |dir: &Path| {
        if !dir.is_dir() {
            return;
        }
        let norm = dir
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        let exists = dirs_out.iter().any(|existing| {
            existing
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .eq_ignore_ascii_case(&norm)
        });
        if !exists {
            dirs_out.push(dir.to_path_buf());
        }
    };

    if let Some(sl_dir) = super::statusline_bridge::default_statusline_quota_path().parent() {
        push_unique(sl_dir);
    }
    if let Some(cj_dir) = ctx.claude_json_path.as_deref().and_then(Path::parent) {
        push_unique(cj_dir);
    }
    for root in &ctx.desktop_data_dirs {
        push_unique(&root.dir);
    }
    for dir in super::orca_quota::collect_orca_claude_watch_dirs() {
        push_unique(&dir);
    }
    dirs_out
}

/// R2-P0-4：解析日志行首时间戳为 epoch 毫秒（委托 `log_line_classifier::parse_claude_log_timestamp`）
pub fn parse_local_log_ts_ms(ts: &str) -> Option<i64> {
    super::log_line_classifier::parse_claude_log_timestamp(ts).and_then(|(_, ms)| ms)
}

/// R2-P0-4 / FIX-03：统一复用 `log_line_classifier::parse_claude_log_timestamp`，根除 UTC 日志 8h 偏移
pub fn extract_log_line_timestamp(trimmed: &str) -> Option<(String, Option<i64>)> {
    super::log_line_classifier::parse_claude_log_timestamp(trimmed)
}

fn collect_root_session_dirs_and_config_orgs(
    root_dir: &Path,
    session_dir_set: &mut BTreeSet<String>,
    org_set: &mut BTreeSet<String>,
    account_set: &mut BTreeSet<String>,
    config_active_org: &mut Option<String>,
) {
    let is_uuid_like = |s: &str| -> bool {
        s.len() >= 32
            && s.contains('-')
            && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    };
    for sub_rel in [
        &["local-agent-mode-sessions", "skills-plugin"][..],
        &["local-agent-mode-sessions"][..],
        &["claude-code-sessions"][..],
    ] {
        let mut dir_p = root_dir.to_path_buf();
        for seg in sub_rel {
            dir_p.push(seg);
        }
        if let Ok(rd) = obs::tap_io("local_read_dir_failed", &dir_p, fs::read_dir(&dir_p)) {
            for ent in rd.flatten() {
                if ent.path().is_dir() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if is_uuid_like(&name) {
                        if let Some(p8) = prefix8(Some(&name)) {
                            session_dir_set.insert(p8);
                        }
                    }
                }
            }
        }
    }

    let desktop_cfg = root_dir.join("config.json");
    if desktop_cfg.is_file() {
        if let Ok(raw) = read_text_shared(&desktop_cfg) {
            if let Ok(val) = obs::parse_value("desktop_config_parse_failed", raw.trim_start_matches('\u{feff}')) {
                if let Some(obj) = val.as_object() {
                    for (k, v) in obj {
                        if let Some(rest) = k.strip_prefix("dxt:allowlistEnabled:") {
                            if let Some(p8) = prefix8(Some(rest)) {
                                org_set.insert(p8);
                            }
                        }
                        if k == "accountUuid" || k == "account_uuid" {
                            if let Some(p8) = prefix8(v.as_str()) {
                                account_set.insert(p8);
                            }
                        }
                        if k == "orgUuid" || k == "lastActiveOrg" {
                            if let Some(p8) = prefix8(v.as_str()) {
                                org_set.insert(p8.clone());
                                if k == "lastActiveOrg" || config_active_org.is_none() {
                                    *config_active_org = Some(p8);
                                }
                            }
                        }
                    }
                    if let Some(tc) = obj.get("oauth:tokenCache").and_then(|v| v.as_object()) {
                        for sub in tc.values() {
                            if let Some(p8) = prefix8(
                                sub.get("orgUuid")
                                    .or_else(|| sub.get("organizationUuid"))
                                    .and_then(|x| x.as_str()),
                            ) {
                                org_set.insert(p8);
                            }
                            if let Some(a8) = prefix8(
                                sub.get("accountUuid")
                                    .or_else(|| sub.get("account_uuid"))
                                    .and_then(|x| x.as_str()),
                            ) {
                                account_set.insert(a8);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn collect_non_mcp_log_orgs_and_accounts(
    text: &str,
    re_org: &Regex,
    org_set: &mut BTreeSet<String>,
    account_set: &mut BTreeSet<String>,
) {
    static RE_ACCT: OnceLock<Regex> = OnceLock::new();
    let re_acct = RE_ACCT.get_or_init(|| {
        Regex::new(r#"(?i)(?:accountId|account_uuid|accountUuid)["'=:\s]+([a-z0-9_-]{8,64})"#)
            .unwrap()
    });
    for caps in re_org.captures_iter(text) {
        if let Some(m) = caps.get(1) {
            let p8: String = m.as_str().chars().take(8).collect();
            if p8.len() == 8 {
                org_set.insert(p8.to_ascii_lowercase());
            }
        }
    }
    for caps in re_acct.captures_iter(text) {
        if let Some(m) = caps.get(1) {
            let p8: String = m.as_str().chars().take(8).collect();
            if p8.len() >= 4 {
                account_set.insert(p8.to_ascii_lowercase());
            }
        }
    }
}

/// 扫描桌面端日志（单文件尾读 <= 2MB，共享只读）
pub fn scan_desktop_logs(roots: &[DesktopDataRoot]) -> DesktopLogsSummary {
    static RE_ORG: OnceLock<Regex> = OnceLock::new();
    static RE_429: OnceLock<Regex> = OnceLock::new();
    static RE_SIDE: OnceLock<Regex> = OnceLock::new();
    static RE_SIGNED_PLAN: OnceLock<Regex> = OnceLock::new();

    let re_org = RE_ORG.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:orgId|organization_uuid|organizationId|[?&]org)["'=:\s]+|/organizations/)([a-f0-9-]{8,36})"#,
        )
        .unwrap()
    });
    let re_429 = RE_429
        .get_or_init(|| Regex::new(r#"(?i)(?:http[/\s]+|status[_\s:=]+["']?)429\b"#).unwrap());
    let re_side = RE_SIDE.get_or_init(|| Regex::new(r"(?i)sidesessions?\s*[:=]\s*(\d+)").unwrap());
    let re_signed_plan = RE_SIGNED_PLAN.get_or_init(|| {
        Regex::new(r"(?i)the signed-in plan\s*\(\s*([a-z0-9_ -]{2,32}?)\s*\)").unwrap()
    });

    let mut summary = DesktopLogsSummary::default();
    let mut org_set: BTreeSet<String> = BTreeSet::new();
    let mut account_set: BTreeSet<String> = BTreeSet::new();
    let mut config_active_org: Option<String> = None;
    // P1-C1：严格使用 epoch_ms (i64) 比较时序，彻底禁止截断去时区的字符串比较导致 UTC+8 倒退 8 小时
    let mut latest_log_org: Option<(i64, String)> = None; // (epoch_ms, org_prefix8)
    let mut latest_signed_plan: Option<(i64, String)> = None; // (epoch_ms, plan_label)
    let mut session_dir_set: BTreeSet<String> = BTreeSet::new();
    let mut sample_map: BTreeMap<String, LocalLogSample> = BTreeMap::new();

    for root in roots {
        if !root.dir.exists() {
            continue;
        }
        summary.discovered_dirs.push(root.kind.clone());
        collect_root_session_dirs_and_config_orgs(
            &root.dir,
            &mut session_dir_set,
            &mut org_set,
            &mut account_set,
            &mut config_active_org,
        );

        let logs_dir = root.dir.join("logs");
        let Ok(rd) = obs::tap_io("local_read_dir_failed", &logs_dir, fs::read_dir(&logs_dir)) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("log") {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().to_string();
            let fname_low = fname.to_ascii_lowercase();
            // 记录 Desktop 主会话日志最近修改时间（供跨端防误归零校正）
            if fname_low == "main.log"
                || fname_low.contains("claude.ai-web")
                || fname_low.contains("cowork")
            {
                if let Ok(meta) = fs::metadata(&p) {
                    if let Ok(mod_time) = meta.modified() {
                        if let Ok(dur) = mod_time.duration_since(UNIX_EPOCH) {
                            let m_ms = dur.as_millis() as i64;
                            if summary.last_active_ms.map(|prev| m_ms > prev).unwrap_or(true) {
                                summary.last_active_ms = Some(m_ms);
                            }
                        }
                    }
                }
            }
            let is_mcp_log = super::log_line_classifier::is_mcp_log_filename(&fname);
            let Ok(text) = obs::read_tail(&p, MAX_LOG_TAIL_BYTES) else {
                continue;
            };
            summary.scanned_log_files += 1;

            // FIX-03 + P1-1：必须在 !is_mcp_log 守卫下才提取 orgId 与 accountId，防止 mcp-server.log 中的第三方标识污染本机账号集合
            if !is_mcp_log {
                collect_non_mcp_log_orgs_and_accounts(&text, re_org, &mut org_set, &mut account_set);
            }
            let mut last_ts = String::new();
            let mut last_ts_ms: Option<i64> = None;
            let mut lines_since_ts: usize = 0;
            let mut preview_tracker = crate::watchdog::LocalPreviewBlockTracker::default();
            // 暂存 `[remote-tools-device] socket closed: 1006`，若 30s 内出现 authenticated 且期间无 403 则自动降级不计入 disconnect_hits
            let mut pending_ws_1006: Vec<(Option<i64>, String, usize, String, bool)> = Vec::new();
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                let extracted_ts = extract_log_line_timestamp(trimmed);
                let has_line_ts = extracted_ts.is_some();
                if let Some((disp, ms)) = extracted_ts {
                    last_ts = disp;
                    last_ts_ms = ms;
                    lines_since_ts = 0;
                } else {
                    lines_since_ts = lines_since_ts.saturating_add(1);
                    // 仅允许紧邻的最多 8 行堆栈/续行沿用上一行时间戳，避免无时间戳大段日志污染精准时序
                    if lines_since_ts > 8 {
                        last_ts_ms = None;
                    }
                }
                let in_local_preview_ctx =
                    preview_tracker.observe_line(trimmed, &lower, has_line_ts);
                let line_no = idx + 1;

                // P1-C4：第三方 MCP 插件日志严格隔离，只统计 mcp_error_hits，绝不污染主账号封禁/Portal/403/429 判定
                if is_mcp_log {
                    if lower.contains("[error]") || lower.contains("error:") {
                        summary.mcp_error_hits += 1;
                    }
                    continue;
                }

                // 跟踪日志中最晚出现且非 Portal 历史跳转的活跃 orgId（按 epoch_ms 精确比对）
                if !lower.contains("portal.anthropic.com/verify") {
                    for caps in re_org.captures_iter(trimmed) {
                        if let Some(m) = caps.get(1) {
                            let p8: String = m.as_str().chars().take(8).collect();
                            let p8_low = p8.to_ascii_lowercase();
                            if p8_low.len() == 8 {
                                let ts_val = last_ts_ms.unwrap_or(0);
                                let should_update = latest_log_org
                                    .as_ref()
                                    .map(|(prev_ms, _)| ts_val >= *prev_ms)
                                    .unwrap_or(true);
                                if should_update {
                                    latest_log_org = Some((ts_val, p8_low));
                                }
                            }
                        }
                    }
                }

                let mut push_sample = |cat: &str, sample_line: &str| {
                    let key = format!("{cat}:{fname}");
                    let sanitized = crate::maintenance::sanitize_sensitive_text(sample_line);
                    let entry = sample_map.entry(key.clone()).or_insert(LocalLogSample {
                        id: format!("audit-sample-{cat}-{fname}"),
                        category: cat.to_string(),
                        time: if last_ts.is_empty() {
                            "近期".into()
                        } else {
                            last_ts.clone()
                        },
                        file_ref: format!("{fname}:{line_no}"),
                        raw_sanitized: sanitized.clone(),
                        count: 0,
                    });
                    entry.count += 1;
                    // P2-4：同文件同类事件保留最新命中的日志正文与行号，避免旧行盖住最新实锤
                    entry.raw_sanitized = sanitized;
                    if !last_ts.is_empty() {
                        entry.time = last_ts.clone();
                    }
                    entry.file_ref = format!("{fname}:{line_no}");
                };

                // ACC-P1-1 + FIX-03：统一调用单行词法分类器（排除布尔 false、成功续期、len=1300 与单独 400 invalid_grant），并精确按行内 orgId 归属封号主体
                let line_cls = super::log_line_classifier::classify_claude_log_line(trimmed);
                if line_cls.is_confirmed_account_ban {
                    summary.account_banned_hits += 1;
                    if line_cls.is_organization_disabled {
                        summary.organization_disabled_hits += 1;
                    }
                    let line_orgs = super::log_line_classifier::extract_line_org_prefixes8(trimmed);
                    if line_orgs.is_empty() {
                        summary.unattributed_ban_hits += 1;
                    } else {
                        let hit_ts = last_ts_ms.unwrap_or(0);
                        for org_p8 in line_orgs {
                            summary
                                .banned_org_hits
                                .entry(org_p8)
                                .and_modify(|prev| {
                                    if (*prev <= 0 && hit_ts > 0)
                                        || (hit_ts > 0 && hit_ts < *prev)
                                    {
                                        *prev = hit_ts;
                                    }
                                })
                                .or_insert(hit_ts);
                        }
                    }
                    push_sample("account_banned", trimmed);
                }
                if !line_cls.verify_confirmed_tags.is_empty() {
                    summary.portal_verify_hits += 1;
                    let hit_ts_ms = last_ts_ms;
                    if let Some(ts_ms) = hit_ts_ms {
                        if summary
                            .portal_latest_at_ms
                            .map(|prev| ts_ms > prev)
                            .unwrap_or(true)
                        {
                            summary.portal_latest_at_ms = Some(ts_ms);
                        }
                    } else {
                        summary.portal_has_unparsed_ts = true;
                    }
                    for caps in re_org.captures_iter(trimmed) {
                        if let Some(m) = caps.get(1) {
                            let p8: String = m.as_str().chars().take(8).collect();
                            let p8_low = p8.to_ascii_lowercase();
                            if p8_low.len() == 8 {
                                if !summary.portal_org_prefixes.contains(&p8_low) {
                                    summary.portal_org_prefixes.push(p8_low.clone());
                                }
                                if let Some(ts_ms) = hit_ts_ms {
                                    let prev = summary
                                        .portal_org_latest_at_ms
                                        .get(&p8_low)
                                        .copied()
                                        .unwrap_or(0);
                                    if ts_ms > prev {
                                        summary.portal_org_latest_at_ms.insert(p8_low, ts_ms);
                                    }
                                } else if !summary.portal_org_unparsed_ts.contains(&p8_low) {
                                    summary.portal_org_unparsed_ts.push(p8_low);
                                }
                            }
                        }
                    }
                    push_sample("portal_verify", trimmed);
                }
                if (lower.contains("orgid") && lower.contains("404"))
                    || lower.contains("sessionkey names a different account")
                {
                    summary.cross_org_404_hits += 1;
                    push_sample("cross_org_404", trimmed);
                }
                if ((lower.contains("authorize returned 403") || lower.contains("oauth failed"))
                    && super::log_line_classifier::has_affirmative_keyword(&lower, "permission_error"))
                    || (super::log_line_classifier::has_affirmative_keyword(&lower, "permission_error")
                        && (super::log_line_classifier::has_exact_len_token(&lower, 164)
                            || super::log_line_classifier::has_exact_len_token(&lower, 156)))
                {
                    summary.oauth_403_hits += 1;
                    push_sample("oauth_403", trimmed);
                }
                if crate::account_audit::disambiguate::is_credentialed_403_log_line(&lower)
                    && !lower.contains("credential: none")
                {
                    for item in &mut pending_ws_1006 {
                        item.4 = true;
                    }
                    summary.cookie_403_hits += 1;
                    push_sample("cookie_403", trimmed);
                }
                if lower.contains("navigation to https://claude.ai/ failed with status code 403") {
                    for item in &mut pending_ws_1006 {
                        item.4 = true;
                    }
                    summary.cf_shield_403_hits += 1;
                    push_sample("cf_403", trimmed);
                }
                if re_429.is_match(&lower) || lower.contains("rate_limit_error") {
                    summary.rate_limit_429_hits += 1;
                    push_sample("rate_429", trimmed);
                }
                if lower.contains("plan_changed") {
                    summary.plan_changed_hits += 1;
                }
                if let Some(caps) = re_signed_plan.captures(trimmed) {
                    if let Some(raw_plan) = caps.get(1).map(|m| m.as_str()) {
                        if let Some(norm_plan) = normalize_plan_label(Some(raw_plan), None, None) {
                            let ts_val = last_ts_ms.unwrap_or(0);
                            let should_update = latest_signed_plan
                                .as_ref()
                                .map(|(prev_ms, _)| ts_val >= *prev_ms)
                                .unwrap_or(true);
                            if should_update {
                                latest_signed_plan = Some((ts_val, norm_plan));
                            }
                        }
                    }
                }
                if lower.contains("5-hour limit") || lower.contains("hit your 5-hour") {
                    summary.five_hour_soft_lock_hits += 1;
                }
                if crate::watchdog::is_remote_tools_ws_authenticated_line(&lower) {
                    if let Some(rec_ms) = last_ts_ms {
                        pending_ws_1006.retain(|(prev_ms, _, _, _, had_403)| {
                            if *had_403 {
                                return true;
                            }
                            match prev_ms {
                                Some(p_ms) => {
                                    let delta = rec_ms - *p_ms;
                                    !(0..=30_000).contains(&delta)
                                }
                                None => true,
                            }
                        });
                    }
                }
                if (lower.contains("err_connection_closed")
                    || lower.contains("err_connection_reset")
                    || lower.contains("socket closed: 1006"))
                    && !crate::watchdog::is_local_preview_disconnect_line(
                        &lower,
                        in_local_preview_ctx,
                    )
                {
                    if crate::watchdog::is_remote_tools_ws_1006_line(&lower) {
                        pending_ws_1006.push((
                            last_ts_ms,
                            if last_ts.is_empty() {
                                "近期".into()
                            } else {
                                last_ts.clone()
                            },
                            line_no,
                            trimmed.to_string(),
                            false,
                        ));
                    } else {
                        summary.disconnect_hits += 1;
                        push_sample("disconnect", trimmed);
                    }
                }
                if let Some(caps) = re_side.captures(&lower) {
                    if let Some(n) = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) {
                        if n > summary.max_side_sessions_seen {
                            summary.max_side_sessions_seen = n;
                        }
                        if n >= 3 {
                            summary.high_side_session_hits += 1;
                        }
                    }
                }
                if is_mcp_log && (lower.contains("[error]") || lower.contains("error:")) {
                    summary.mcp_error_hits += 1;
                }
            }
            // 将本文件中未在 30s 内自愈（或伴随 403）的 1006 断连回写进 disconnect_hits 与样本，绝不漏报真实未恢复断连
            for (_, disp_ts, ln, raw_line, _) in pending_ws_1006 {
                summary.disconnect_hits += 1;
                let key = format!("disconnect:{fname}");
                let sanitized = crate::maintenance::sanitize_sensitive_text(&raw_line);
                let entry = sample_map.entry(key).or_insert(LocalLogSample {
                    id: format!("audit-sample-disconnect-{fname}"),
                    category: "disconnect".into(),
                    time: disp_ts.clone(),
                    file_ref: format!("{fname}:{ln}"),
                    raw_sanitized: sanitized.clone(),
                    count: 0,
                });
                entry.count += 1;
                entry.raw_sanitized = sanitized;
                entry.time = disp_ts;
                entry.file_ref = format!("{fname}:{ln}");
            }
        }
    }

    summary.mcp_error_storm = summary.mcp_error_hits >= MCP_STORM_THRESHOLD;
    if summary.mcp_error_storm {
        sample_map.insert(
            "mcp_storm".into(),
            LocalLogSample {
                id: "audit-sample-mcp-storm".into(),
                category: "mcp_storm".into(),
                time: "近期".into(),
                file_ref: "mcp.log".into(),
                raw_sanitized: format!(
                    "mcp.log 捕获 {} 条高频循环错误（>= {} 条阈值），建议检查异常 MCP 插件进程",
                    summary.mcp_error_hits, MCP_STORM_THRESHOLD
                ),
                count: summary.mcp_error_hits,
            },
        );
    }

    summary.org_id_prefixes = org_set.into_iter().collect();
    summary.account_id_prefixes = account_set.into_iter().collect();
    summary.latest_active_org_prefix = latest_log_org
        .map(|(_, o)| o)
        .or(config_active_org)
        .or_else(|| summary.org_id_prefixes.first().cloned());
    summary.session_dir_org_prefixes = session_dir_set.into_iter().collect();
    if let Some((plan_ts_ms, plan_label)) = latest_signed_plan {
        summary.detected_plan = Some(plan_label);
        summary.detected_plan_at_ms = (plan_ts_ms > 0).then_some(plan_ts_ms);
    }
    let usage_detail =
        scan_desktop_plan_usage_detail_for_org(roots, summary.latest_active_org_prefix.as_deref());
    summary.cached_usage = usage_detail.latest_usage;
    summary.inferred_paid_upgrade_at_ms = usage_detail.inferred_paid_upgrade_at_ms;
    summary.inferred_upgrade_org_prefix8 = usage_detail.inferred_upgrade_org_prefix8;
    summary.recent_samples = sample_map.into_values().collect();
    summary
}

/// 执行完整的本地非侵入只读扫描（统一入口，严格使用 `ProfileContext` 路径）
pub fn scan_local_profile(ctx: &ProfileContext) -> LocalAccountAudit {
    let now_ms = now_epoch_ms_i64();
    scan_local_profile_at(ctx, now_ms)
}

/// 可指定时间戳的本地扫描（方便确定性单元测试）
pub fn scan_local_profile_at(ctx: &ProfileContext, now_ms: i64) -> LocalAccountAudit {
    let claude_json = scan_claude_json(ctx.claude_json_path.as_deref(), now_ms);
    let credentials = scan_credentials_meta(ctx.cli_config_dir.as_deref(), now_ms);
    let mut hygiene = scan_settings_and_hygiene_at(
        ctx.cli_config_dir.as_deref(),
        ctx.scan_system_env,
        now_ms,
        &ctx.desktop_data_dirs,
    );
    if !hygiene.cli_installed {
        hygiene.cli_installed = detect_claude_cli_installed(
            ctx.cli_config_dir.as_deref(),
            ctx.claude_json_path.as_deref(),
            ctx.scan_system_env,
        );
    }
    let behavior = scan_offline_jsonl_behavior_with_desktop(
        ctx.cli_config_dir.as_deref(),
        &ctx.desktop_data_dirs,
        now_ms,
    );
    let desktop = scan_desktop_logs(&ctx.desktop_data_dirs);
    let statusline_usage = if ctx.scan_system_env {
        scan_statusline_quota_from(&super::statusline_bridge::default_statusline_quota_path())
    } else {
        None
    };
    let orca_usage = if ctx.scan_system_env {
        let active_org = desktop.latest_active_org_prefix.as_deref().or_else(|| desktop.org_id_prefixes.first().map(String::as_str)).or(claude_json.org_uuid_prefix8.as_deref());
        super::orca_quota::probe_orca_claude_usage_for_org(active_org, ctx.claude_json_path.as_deref())
    } else { None };

    let cli_org = claude_json.org_uuid_prefix8.as_deref();
    let cross_client_org_mismatch = match cli_org {
        Some(cli) if !desktop.org_id_prefixes.is_empty() => {
            desktop.org_id_prefixes.iter().any(|d| d != cli)
        }
        _ => false,
    };

    let mut all_orgs: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = cli_org {
        all_orgs.insert(c.to_string());
    }
    for d in &desktop.org_id_prefixes {
        all_orgs.insert(d.clone());
    }
    for b in &hygiene.backup_accounts {
        all_orgs.insert(b.org_prefix.clone());
    }

    LocalAccountAudit {
        profile_id: ctx.profile_id.clone(),
        scanned_at_ms: now_ms,
        claude_json,
        credentials,
        hygiene,
        behavior,
        desktop,
        statusline_usage,
        orca_usage,
        cross_client_org_mismatch,
        all_observed_org_prefixes: all_orgs.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn profile_context_scans_cli_desktop_mismatch_and_4_privacy_keys() {
        let dir = tempdir().unwrap();
        let claude_json = dir.path().join(".claude.json");
        let cli_dir = dir.path().join(".claude");
        let desktop_dir = dir.path().join("ClaudeDesktop");
        fs::create_dir_all(cli_dir.join("backups")).unwrap();
        fs::create_dir_all(cli_dir.join("telemetry")).unwrap();
        fs::create_dir_all(desktop_dir.join("logs")).unwrap();

        fs::write(
            &claude_json,
            r#"{
              "oauthAccount": {
                "emailAddress": "steven.chen88@gmail.com",
                "organizationUuid": "7aacf131-1111-2222-3333-444455556666",
                "organizationType": "claude_pro",
                "billingType": "stripe_subscription",
                "accountCreatedAt": "2026-10-24T00:00:00Z",
                "subscriptionCreatedAt": "2026-10-24T00:00:00Z"
              },
              "machineID": "4cfdc2d2-aaaa-bbbb-cccc-dddddddddddd",
              "userID": "e084f6b6-1111-2222-3333-444455556666",
              "cachedExtraUsageDisabledReason": "org_level_disabled",
              "cachedUsageUtilization": {
                "fetchedAtMs": 1794800000000,
                "utilization": {
                  "five_hour": { "utilization": 22.0 },
                  "seven_day": { "utilization": 72.0 }
                }
              }
            }"#,
        )
        .unwrap();

        // 白名单凭据解析：即使包含敏感 accessToken / refreshToken，结构体也绝不读取
        fs::write(
            cli_dir.join(".credentials.json"),
            r#"{
              "claudeAiOauth": {
                "accessToken": "sk-ant-oat01-SUPER-SECRET-NEVER-READ",
                "refreshToken": "sk-ant-ort01-SUPER-SECRET-NEVER-READ",
                "subscriptionType": "pro",
                "rateLimitTier": "default_claude_pro",
                "scopes": ["user:inference"],
                "expiresAt": 1900000000000
              }
            }"#,
        )
        .unwrap();

        // 仅开启 2/4 降噪开关（复现真实本机 Bug）
        fs::write(
            cli_dir.join("settings.json"),
            r#"{
              "env": {
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_ERROR_REPORTING": "1"
              },
              "permissions": { "allow": ["Bash(git status)"] }
            }"#,
        )
        .unwrap();

        // 桌面端日志出现不同 orgId a4722ea6 + 1 次 CF 盾 + 2 次 OAuth 403
        fs::write(
            desktop_dir.join("logs").join("main.log"),
            "2026-11-25 19:41:18 orgId=a4722ea6-9999-8888-7777-666655554444\n\
             2026-11-25 19:41:19 navigation to https://claude.ai/ failed with status code 403\n\
             2026-11-25 19:41:20 authorize returned 403 permission_error (len=164)\n\
             2026-11-25 19:41:21 authorize returned 403 permission_error (len=156)\n",
        )
        .unwrap();

        let ctx = ProfileContext {
            profile_id: "default".into(),
            cli_config_dir: Some(cli_dir),
            claude_json_path: Some(claude_json),
            desktop_data_dirs: vec![DesktopDataRoot {
                kind: "TestDesktop".into(),
                dir: desktop_dir,
            }],
            expected_geo: None,
            bound_proxy_port: None,
            scan_system_env: false,
        };

        let now_ms = DateTime::parse_from_rfc3339("2026-11-26T00:00:00Z")
            .unwrap()
            .timestamp_millis();
        let report = scan_local_profile_at(&ctx, now_ms);

        assert_eq!(
            report.claude_json.email_masked.as_deref(),
            Some("stev***88@gmail.com")
        );
        assert_eq!(
            report.claude_json.org_uuid_prefix8.as_deref(),
            Some("7aacf131")
        );
        assert_eq!(report.claude_json.plan_label.as_deref(), Some("Pro"));
        assert_eq!(report.claude_json.account_age_days, Some(33));
        assert!(report.cross_client_org_mismatch);
        assert_eq!(report.hygiene.privacy_enabled_count, 2);
        assert_eq!(report.hygiene.privacy_missing_keys.len(), 2);
        assert!(report
            .hygiene
            .privacy_missing_keys
            .contains(&"DISABLE_TELEMETRY".to_string()));
        assert!(report
            .hygiene
            .privacy_missing_keys
            .contains(&"DISABLE_BUG_COMMAND".to_string()));
        assert_eq!(report.desktop.cf_shield_403_hits, 1);
        assert_eq!(report.desktop.oauth_403_hits, 2);

        // 断言序列化结果中绝不泄露明文 Token 或真实邮箱
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("SUPER-SECRET"));
        assert!(!serialized.contains("steven.chen88@gmail.com"));
    }

    #[test]
    fn jsonl_scan_tolerates_non_utf8_bytes_and_large_file_tail_window() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("projects").join("demo");
        fs::create_dir_all(&proj).unwrap();
        let jsonl = proj.join("session.jsonl");
        let now_ms = now_epoch_ms_i64();
        let ts1 = DateTime::<Utc>::from_timestamp_millis(now_ms - 600_000).unwrap().to_rfc3339();
        let ts2 = DateTime::<Utc>::from_timestamp_millis(now_ms - 300_000).unwrap().to_rfc3339();
        let line1 = format!(
            "{{\"timestamp\":\"{ts1}\",\"message\":{{\"usage\":{{\"input_tokens\":120,\"output_tokens\":30,\"cache_read_input_tokens\":50}}}}}}\n"
        );
        let line3_prefix = format!("{{\"timestamp\":\"{ts2}\",\"note\":\"bad-");
        let line3_suffix = "-utf8\",\"isSidechain\":true,\"message\":{\"usage\":{\"input_tokens\":200,\"output_tokens\":40,\"cache_read_input_tokens\":10}}}\n";
        let mut raw = Vec::new();
        raw.extend_from_slice(line1.as_bytes());
        raw.extend_from_slice(b"binary-noise-\xff\xfe-not-utf8\n");
        raw.extend_from_slice(line3_prefix.as_bytes());
        raw.extend_from_slice(&[0xff, 0xfe]);
        raw.extend_from_slice(line3_suffix.as_bytes());
        fs::write(&jsonl, &raw).unwrap();

        let turns = read_jsonl_turns_with_limit(&jsonl, now_ms, MAX_JSONL_STREAM_BYTES)
            .expect("含非 UTF-8 字节的 .jsonl 不应触发 local_read_failed");
        assert_eq!(turns.len(), 2);
        assert_eq!(turns[0].in_tok, 120);
        assert_eq!(turns[1].in_tok, 200);
        assert!(turns[1].is_sidechain);

        let behavior = scan_offline_jsonl_behavior(Some(dir.path()), now_ms);
        assert_eq!(behavior.last_24h.assistant_turns, 2);
        assert_eq!(behavior.last_24h.sidechain_turns, 1);

        // 超出流式窗口上限时自动尾扫最新窗口，绝不返回 InvalidData
        let tail_limit = (line3_prefix.len() + 2 + line3_suffix.len() + 40) as u64;
        let tail_turns = read_jsonl_turns_with_limit(&jsonl, now_ms, tail_limit)
            .expect("超限大 .jsonl 必须尾扫降级而非返回 InvalidData");
        assert_eq!(tail_turns.len(), 1);
        assert_eq!(tail_turns[0].in_tok, 200);
    }
}

#[cfg(test)]
#[path = "local_scan_tail_tests.rs"]
mod local_scan_tail_tests;
